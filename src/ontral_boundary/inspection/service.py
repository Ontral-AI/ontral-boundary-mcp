"""``InspectionService``: read-only inspection of one environment (Workflow A).

``inspect`` composes, in order:

1. BM-01: ``SafePath.resolve`` of the requested path inside the caller's approved roots, then
   ``bounded_walk`` (no links followed, walk limits enforced);
2. BM-04: ``registry.resolve`` of the adapter and its static ``describe``; the description's
   base fields are re-validated from plain data before use (:func:`_checked`);
3. BM-02: ``identity.hash_tree`` through :class:`.source.WorkspaceTreeSource`, with the store's
   stat cache, for the ``environment_id`` and component digests. Grader, tests, task-definition
   and instruction files that the cache served are then hashed again; if any differs (an edit
   that kept size, mtime and file ID), the whole tree is re-hashed without the cache and the
   affected cache rows are replaced (:meth:`InspectionService._reverify`);
4. BM-06: static facts (:mod:`.facts`), observation rules (:mod:`.observations`), the manifest
   (:mod:`.manifest`), next actions and a bounded summary (:mod:`.summary`);
5. BM-02 again: the identity record in ``store.identities`` and the manifest in
   ``store.environments`` (MAC-protected rows).

Credential-looking text from the environment is masked (BM-00 ``mask_credentials``) before
anything is persisted or returned: the manifest, the file listing and the Dockerfile facts.

Nothing is executed, built, pulled or fetched: no subprocess, no socket, no Docker. Inspection
never creates findings, audits, verdicts or approvals; the only rows it writes are the identity
record, the manifest and stat-cache entries. Every public method raises only ``BoundaryError``.
"""

from __future__ import annotations

import logging
import re
import time
from collections.abc import Sequence
from decimal import ROUND_DOWN, Decimal
from typing import Annotated, Final

from pydantic import BaseModel, ConfigDict, Field, ValidationError

import ontral_boundary
from ontral_boundary.adapters import registry
from ontral_boundary.adapters.base import capability_map, display
from ontral_boundary.adapters.harbor import HarborDescription
from ontral_boundary.contracts.engine import CallContext, InspectRequest, InspectResult, SpecPresence
from ontral_boundary.contracts.enums import ComponentClass, SpecStatus
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode, invalid_argument_from, wrap_exception
from ontral_boundary.contracts.ids import ENVIRONMENT_ID_PATTERN, IdentityFile
from ontral_boundary.contracts.ports import AdapterDescription, EnvironmentAdapter
from ontral_boundary.contracts.records import EnvironmentManifest, SubjectSummary, UntrustedText
from ontral_boundary.store.identity import EnvironmentIdentity, hash_tree
from ontral_boundary.store.models import StatRecord
from ontral_boundary.store.store import Store
from ontral_boundary.workspace.safepath import SafePath
from ontral_boundary.workspace.scope import RootScope, WalkLimits
from ontral_boundary.workspace.walk import bounded_walk

from ._log import emit
from ._mask import markers, mask_json, masked
from .dockerfile import DockerfileFacts
from .facts import SPEC_FILE, gather
from .manifest import build_manifest, known_unknowns, manifest_bytes
from .observations import evaluate, not_evaluated, screen
from .source import WorkspaceTreeSource
from .summary import MAX_SUMMARY_CHARS, next_actions, summarize

RESOURCE_PREFIX: Final = "boundary://environment/"
LISTED_NAME_CHARS: Final = 256
REVERIFIED_CLASSES: Final = frozenset(
    {ComponentClass.GRADER, ComponentClass.TESTS, ComponentClass.TASK_DEFINITION, ComponentClass.INSTRUCTION}
)
"""Classes whose cache-served digests are re-checked on every inspection."""
MAX_REVERIFY_FILES: Final = 256
MAX_REVERIFY_BYTES: Final = 32 * 1024 * 1024
STAT_CACHE_NOTE: Final = (
    "identity uses BM-02's stat cache: grader, tests, task-definition and instruction files are re-hashed "
    "on every inspection, other files only when their size, mtime or file ID changed; audits must re-hash "
    "every file (BM-02 ensure_current)"
)
"""Present whenever the stat cache is in use (both on a first and on a cached inspection)."""


class _Record(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)


class ListedFile(_Record):
    """One file of the listing; ``path`` is environment text, so it is labelled untrusted."""

    path: UntrustedText
    component_class: ComponentClass
    size: Annotated[int, Field(ge=0)]


class FileListing(_Record):
    """At most ``max_items`` files (identity order); the full manifest is at ``manifest_uri``."""

    entries: tuple[ListedFile, ...] = Field(max_length=500)
    total: Annotated[int, Field(ge=0)]
    truncated: bool
    manifest_uri: str


class InspectStats(_Record):
    """Measured counts of one inspection (``cache_hit_ratio`` is a decimal string)."""

    files: int
    bytes_total: int
    digests_computed: int
    bytes_hashed: int
    cache_hits: int
    cache_misses: int
    cache_hit_ratio: str
    reverified_files: int = 0
    reverified_bytes: int = 0
    stale_cache_entries: int = 0
    duration_ms: int
    verified: bool


class InspectionReport(_Record):
    """Everything one inspection produced. ``result`` is the ``boundary_inspect`` contract object;
    the rest (manifest, summary, file listing, statistics) has no field in the frozen tool output."""

    result: InspectResult
    manifest: EnvironmentManifest
    summary: Annotated[str, Field(max_length=MAX_SUMMARY_CHARS)]
    files: FileListing | None = None
    stats: InspectStats
    dockerfiles: tuple[DockerfileFacts, ...] = ()
    masked_values: int = 0

    def manifest_bytes(self) -> bytes:
        """Canonical JSON bytes of the manifest."""
        return manifest_bytes(self.manifest)


def masked_error(error: BoundaryError) -> BoundaryError:
    """``error`` itself when its detail holds nothing credential-like; otherwise a masked copy.

    Errors raised through ``inspect`` can come from BM-01 (an unknown or out-of-scope path) or BM-04
    (no adapter recognises the directory) and name a path that may be credential-shaped (Phase D
    S5). The copy keeps the code, fields, next actions and correlation ID; only the detail is masked,
    as a whole. A path that BM-01 already cut before it reached BM-06 can only be masked as cut.
    """
    detail = masked(error.detail)
    if detail == error.detail:
        return error
    return BoundaryError(
        error.code,
        detail,
        next_actions=error.next_actions,
        fields=error.fields,
        correlation_id=error.correlation_id,
    )


def _ratio(hits: int, total: int) -> str:
    if total == 0:
        return "0.000"
    return str((Decimal(hits) / Decimal(total)).quantize(Decimal("0.001"), rounding=ROUND_DOWN))


def _checked(raw: AdapterDescription) -> tuple[AdapterDescription, list[str]]:
    """The description's base fields re-validated from plain data, and notes on dropped observations.

    Observations are screened one by one (:func:`.observations.screen`); any other base field that
    fails validation means the adapter broke its contract, which fails the inspection closed.
    """
    names = set(AdapterDescription.model_fields) - {"observations"}
    data = raw.model_dump(mode="json", include=names, warnings=False)
    kept, notes = screen(tuple(getattr(raw, "observations", ()) or ()))
    try:
        base = AdapterDescription.model_validate({**data, "observations": [o.model_dump(mode="json") for o in kept]})
    except ValidationError:
        raise BoundaryError(
            ErrorCode.INTERNAL_ERROR,
            f"adapter {display(str(getattr(raw, 'adapter', '?')), 32)} returned an invalid description",
        ) from None
    return base, notes


def _scope(ctx: CallContext) -> RootScope:
    if not isinstance(ctx.roots, RootScope):
        raise BoundaryError(ErrorCode.INTERNAL_ERROR, "inspection needs the approved roots as a BM-01 RootScope")
    return ctx.roots


class InspectionService:
    """Stateless read-only inspection over an injected store (see the module docstring).

    ``adapters`` replaces the installed adapter set (tests, or a composition root that injects its
    own). ``limits`` bound the walk and each file hashed (default ``WalkLimits()``). ``exclusions``
    come from user authority only and are passed to BM-02's identity. ``use_stat_cache=False``
    re-hashes every file (identity is then ``verified``).
    """

    def __init__(
        self,
        store: Store,
        *,
        adapters: Sequence[EnvironmentAdapter] | None = None,
        limits: WalkLimits | None = None,
        exclusions: Sequence[str] = (),
        use_stat_cache: bool = True,
    ) -> None:
        self._store = store
        self._adapters = tuple(adapters) if adapters is not None else None
        self._limits = limits or WalkLimits()
        self._exclusions = tuple(exclusions)
        self._use_cache = use_stat_cache

    # ------------------------------------------------------------------ public API
    def inspect(
        self,
        path: str,
        adapter: str = "auto",
        include_files: bool = False,
        max_items: int = 100,
        *,
        ctx: CallContext,
    ) -> InspectResult:
        """Inspect ``path`` and return the ``boundary_inspect`` result (see :meth:`inspect_report`)."""
        return self.inspect_report(path, adapter, include_files, max_items, ctx=ctx).result

    def inspect_report(
        self,
        path: str,
        adapter: str = "auto",
        include_files: bool = False,
        max_items: int = 100,
        *,
        ctx: CallContext,
    ) -> InspectionReport:
        """Inspect ``path`` (inside ``ctx.roots``) without executing anything; persist and report.

        Raises ``BoundaryError``: INVALID_ARGUMENT for bad arguments or a path that is not a
        directory; SCOPE_VIOLATION for a path outside the approved roots (BM-01); NOT_FOUND for a
        missing path; UNSUPPORTED_ENVIRONMENT when no adapter (or not the named one) recognizes
        it, naming what was looked for (BM-04); INPUT_TOO_LARGE with the limit's name (BM-01
        walk limits); AUDIT_CANCELLED when ``ctx.cancel`` fires (nothing is persisted);
        INTERNAL_ERROR with a correlation ID for anything unexpected.
        """
        started = time.monotonic()
        try:
            report = self._inspect(path, adapter, include_files, max_items, ctx=ctx, started=started)
        except BaseException as exc:
            error = wrap_exception(exc) if isinstance(exc, Exception) else None
            if error is None:
                raise
            emit(logging.WARNING, "inspect.failed", code=error.code.value, correlation_id=error.correlation_id)
            shown_error = masked_error(error)
            if shown_error is exc:
                raise
            raise shown_error from exc
        stats = report.stats
        emit(
            logging.INFO,
            "inspect.done",
            environment_id=report.result.environment_id,
            adapter=report.manifest.adapter,
            files=stats.files,
            bytes_hashed=stats.bytes_hashed,
            cache_hits=stats.cache_hits,
            cache_misses=stats.cache_misses,
            cache_hit_ratio=stats.cache_hit_ratio,
            reverified_files=stats.reverified_files,
            stale_cache_entries=stats.stale_cache_entries,
            duration_ms=stats.duration_ms,
        )
        return report

    def get(self, environment_id: str, ctx: CallContext) -> EnvironmentManifest:
        """The persisted manifest of ``environment_id``, MAC-verified by the store.

        Raises INVALID_ARGUMENT for a malformed ID, NOT_FOUND when absent and
        STORE_INTEGRITY_ERROR when the stored row fails verification.
        """
        del ctx
        if re.fullmatch(ENVIRONMENT_ID_PATTERN, environment_id) is None:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "environment_id must look like env_<16 hex>")
        try:
            return self._store.environments.get(environment_id)
        except BoundaryError as exc:
            shown_error = masked_error(exc)
            if shown_error is exc:
                raise
            raise shown_error from exc
        except Exception as exc:
            raise wrap_exception(exc) from exc

    # ------------------------------------------------------------------ implementation
    def _inspect(
        self, path: str, adapter: str, include_files: bool, max_items: int, *, ctx: CallContext, started: float
    ) -> InspectionReport:
        try:
            request = InspectRequest.model_validate(
                {"path": path, "adapter": adapter, "include_files": include_files, "max_items": max_items}
            )
        except ValidationError as exc:
            raise invalid_argument_from(exc, what="inspect arguments") from None
        scope = _scope(ctx)
        ctx.cancel.raise_if_cancelled()
        root = SafePath.resolve(scope, request.path)
        walk = [entry.as_port_entry() for entry in bounded_walk(root, self._limits, cancel=ctx.cancel)]
        chosen = registry.resolve(root, request.adapter, adapters=self._adapters)
        raw = chosen.describe(root, walk)
        base, screened = _checked(raw)
        classes = {f.rel_path: f.component_class for f in base.files}
        source = WorkspaceTreeSource(root, max_file_bytes=self._limits.max_total_bytes, cancel=ctx.cancel)
        fmt = base.format_version or base.adapter_version

        def classify(rel: str) -> ComponentClass:
            return classes.get(rel, ComponentClass.OTHER)

        cache = self._store.stat_cache if self._use_cache else None
        identity = hash_tree(
            walk,
            classify,
            source=source,
            adapter=base.adapter,
            adapter_format_version=fmt,
            cache=cache,
            exclusions=self._exclusions,
        )
        cache_notes: list[str] = []
        stale = 0
        if cache is not None:
            links = {entry.rel_path for entry in walk if entry.kind == "symlink"}
            stale, bound_note = self._reverify(identity, source, links)
            cache_notes = [STAT_CACHE_NOTE, *([bound_note] if bound_note else [])]
            if stale:
                emit(logging.WARNING, "inspect.stale_cache", files=stale)
                identity = hash_tree(
                    walk,
                    classify,
                    source=source,
                    adapter=base.adapter,
                    adapter_format_version=fmt,
                    cache=None,
                    exclusions=self._exclusions,
                )
        capabilities = capability_map(chosen.capabilities(raw))
        detailed = raw if isinstance(raw, HarborDescription) else base
        facts = gather(
            root,
            detailed,
            identity.files,
            instruction_digest=identity.component_digests.get(ComponentClass.INSTRUCTION),
        )
        observations = evaluate(base, identity.files, facts=facts)
        own = [*cache_notes, *screened, *facts.notes, *not_evaluated(facts), *identity.warnings]
        manifest = build_manifest(
            description=base,
            identity=identity,
            capabilities=capabilities,
            facts=facts,
            observations=observations,
            unknowns=known_unknowns(base.known_unknowns, own),
        )
        ctx.cancel.raise_if_cancelled()
        self._store.identities.put(identity.to_record())
        self._store.environments.put(manifest)
        spec = SpecPresence(
            found=facts.spec_found,
            path=SPEC_FILE if facts.spec_found else None,
            status=SpecStatus.DRAFT if facts.spec_found else SpecStatus.ABSENT,
        )
        actions = next_actions(manifest.environment_id, spec)
        result = InspectResult(
            environment_id=manifest.environment_id,
            subject=SubjectSummary(
                environment_id=manifest.environment_id,
                spec_status=spec.status,
                adapter=manifest.adapter,
                adapter_version=manifest.adapter_version,
                boundary_version=ontral_boundary.__version__,
                task_ids=manifest.task_ids,
            ),
            components=manifest.components,
            capabilities=manifest.capabilities,
            known_unknowns=manifest.known_unknowns,
            spec=spec,
            next_actions=actions,
            resources=(RESOURCE_PREFIX + manifest.environment_id,),
        )
        listing = _listing(identity, request.max_items, manifest.environment_id) if request.include_files else None
        dockerfiles = tuple(
            DockerfileFacts.model_validate(mask_json(d.model_dump(mode="json"))) for d in facts.dockerfiles
        )
        return InspectionReport(
            result=result,
            manifest=manifest,
            summary=summarize(manifest, spec, actions, instruction_chars=facts.instruction_chars),
            files=listing,
            stats=_stats(identity, source, started, stale),
            dockerfiles=dockerfiles,
            masked_values=markers(manifest.model_dump(mode="json"))
            + (markers(listing.model_dump(mode="json")) if listing else 0),
        )

    def _reverify(
        self, identity: EnvironmentIdentity, source: WorkspaceTreeSource, links: set[str]
    ) -> tuple[int, str | None]:
        """Hash again the grader, tests, task-definition and instruction files the cache served.

        Returns how many differed from their cached digest and, when the tree has more such files
        than the bound allows, a known unknown naming how many were left to the cache (that note
        depends only on the tree, so manifests stay deterministic). A differing file's cache row
        is replaced when its stat did not change while it was hashed.
        """
        targets = [f for f in identity.files if f.component_class in REVERIFIED_CLASSES and f.rel_path not in links]
        chosen: list[IdentityFile] = []
        total = 0
        for item in targets:
            if len(chosen) >= MAX_REVERIFY_FILES or total + item.size > MAX_REVERIFY_BYTES:
                break
            chosen.append(item)
            total += item.size
        note = None
        if len(chosen) < len(targets):
            note = (
                f"{len(targets) - len(chosen)} grader, tests, task-definition or instruction files lie past the "
                f"re-verification bound ({MAX_REVERIFY_FILES} files, {MAX_REVERIFY_BYTES} bytes) and are re-hashed "
                "only when their size, mtime or file ID changed"
            )
        stale = 0
        fresh: list[StatRecord] = []
        for item in chosen:
            if item.rel_path in source.digested:
                continue
            before = source.stat(item.rel_path)
            digest, size = source.reverify(item.rel_path)
            after = source.stat(item.rel_path)
            if digest == item.sha256:
                continue
            stale += 1
            if before == after and size == before.size:
                fresh.append(
                    StatRecord(
                        rel_path=item.rel_path,
                        size=size,
                        mtime_ns=str(before.mtime_ns),
                        file_id=before.file_id[:128],
                        sha256=digest,
                    )
                )
        if fresh:
            self._store.stat_cache.store(source.namespace, fresh)
        return stale, note


def _listing(identity: EnvironmentIdentity, max_items: int, environment_id: str) -> FileListing:
    entries = tuple(
        ListedFile(
            path=UntrustedText(untrusted=True, text=display(masked(f.rel_path), LISTED_NAME_CHARS)),
            component_class=f.component_class,
            size=f.size,
        )
        for f in identity.files[:max_items]
    )
    return FileListing(
        entries=entries,
        total=len(identity.files),
        truncated=len(identity.files) > max_items,
        manifest_uri=RESOURCE_PREFIX + environment_id,
    )


def _stats(identity: EnvironmentIdentity, source: WorkspaceTreeSource, started: float, stale: int) -> InspectStats:
    hashed = identity.cache_hits + identity.cache_misses
    return InspectStats(
        files=len(identity.files),
        bytes_total=sum(f.size for f in identity.files),
        digests_computed=source.digests_computed,
        bytes_hashed=source.bytes_digested,
        cache_hits=identity.cache_hits,
        cache_misses=identity.cache_misses,
        cache_hit_ratio=_ratio(identity.cache_hits, hashed),
        reverified_files=source.reverified_files,
        reverified_bytes=source.reverified_bytes,
        stale_cache_entries=stale,
        duration_ms=int((time.monotonic() - started) * 1000),
        verified=identity.verified,
    )


__all__ = [
    "MAX_REVERIFY_BYTES",
    "MAX_REVERIFY_FILES",
    "RESOURCE_PREFIX",
    "REVERIFIED_CLASSES",
    "STAT_CACHE_NOTE",
    "FileListing",
    "InspectStats",
    "InspectionReport",
    "InspectionService",
    "ListedFile",
]
