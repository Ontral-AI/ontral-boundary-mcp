"""``Engine``: the one ``EngineAPI`` implementation, delegating to the composed services.

Every surface (MCP through BM-14, the ``boundary`` CLI, the ``Boundary`` Python API) calls these
methods, so their structured results are identical apart from presentation.

Routing:

* ``inspect``: BM-06 ``InspectionService``, then BM-03 adds the spec status to ``spec`` (BM-06 only
  reports presence); the environment's path and spec owner go into the :class:`LocationIndex`.
* ``spec_*``: BM-03 ``SpecService`` of the located environment.
* ``audit_start``: BM-08 ``AuditEngine``; ``audit_wait``/``audit_status``/``cancel`` go to BM-08,
  or to BM-11's ``ConfirmationRuns`` for audits of kind ``confirmation``.
* ``confirm_start``: BM-11 ``ConfirmationRuns`` (and :meth:`Engine.confirm_replay`, the interim
  cross-version replay of OCR-BM11-1).
* ``diff``: BM-12 ``DiffService(store, inspection=InspectionService(store, use_stat_cache=False))``.
* ``evidence_build``/``verify``: BM-13 ``EvidenceService``.
* ``get``/``read_resource``: BM-02 records, BM-11 witness bundles and BM-13 reports.
* ``deep_consent_request``/``deep_consent`` (BM-00 ``DeepConsentAPI``, OCR-BM00-6): the subject from
  :class:`~ontral_boundary.app.consent.DeepConsentSubjects` (BM-08's own resolution), the request
  and decisions in the :class:`~ontral_boundary.app.consent.StateDeepConsentLedger`. The engine's
  ``clock`` is the one ``boundary mcp serve`` gives BM-14's ``ServerSettings.clock``.

Remote principals (OCR-BM16-4; BM-02 ``HandleRegistry``). Every public operation carries
:func:`_remote_rules`, which names the operation's inbound IDs and outbound IDs
(:data:`REMOTE_ID_RULES`) and the IDs it reads from a file or payload (:data:`REMOTE_PAYLOAD_RULES`).
For a caller whose ``ctx.principal`` is ``remote``:

1. **one choke point**: :meth:`Engine._admit` runs ``handles.check_access(ctx.principal, id)`` for
   every inbound ID (request fields, nested ``DiffBaseRef`` IDs, the ID inside a ``boundary://``
   URI) and then for every payload-carried ID (the subject of a witness bundle, given by path or by
   ID, and the environment of a finding to confirm), before the operation's body or any owner
   module runs. A foreign ID and a random unknown ID get the same NOT_FOUND (BM-02's handle model);
2. **resolution in the caller's own scope**: content IDs (``env_``, ``spec_``) are shared by
   byte-identical copies, so the whole operation runs inside the caller's own location view
   (:meth:`LocationIndex.scoped`): an environment resolves only to the copy *this caller*
   inspected, and a remote call never rewrites what another principal or the local operator
   resolves. Work BM-08 runs on its own driver thread resolves through the audit handle's
   principal (:meth:`LocationIndex.locate_run`). Content-addressed *queries* are restricted too: a
   remote diff against ``base.environment_id`` is refused, because BM-12 would merge every stored
   packet of that environment, whoever produced it (diff ``base.audit_id`` instead);
3. every outbound ID is bound to the caller with ``store.handles.bind``: inspected environment and
   spec IDs, draft spec IDs, every finding (and its witness) of an audit it may read, the finding
   and witness a confirmation run reports, packet, diff and confirmation-run IDs. ``audit_start``'s
   audit ID is bound by BM-08 when it is created and is never bound here (an idempotent replay must
   not hand over another audit);
4. a remote ``audit_start`` in deep mode starts only on that principal's own recorded consent:
   BM-08 enforces it (OCR-BM00-7) with the composition's ``DeepConsentSubjects``, ledger and clock
   (BM15C8), whatever the operator's ``[model_audit] require_consent`` (a remote principal always
   needs its own consent, BM-00 rule 1). A remote ``spec_approve`` is refused: BM-03's approvals
   belong to the spec's content, so one principal's approval would also approve another's
   byte-identical copy (OCR-BM15-13);
5. the request-state key and nonce store replicas share come from the state directory
   (:mod:`ontral_boundary.app.request_state`, wired by ``boundary mcp serve --http``).

A local caller (stdio, CLI, Python API) is the store's own OS user: none of this applies to it.

Each call opens its own short-lived BM-02 store (connections are per thread). Every public method
raises only ``BoundaryError``; anything unexpected becomes ``INTERNAL_ERROR`` with a correlation ID
and is logged locally with the traceback (never returned).
"""

from __future__ import annotations

import dataclasses
import functools
import inspect as pyinspect
import json
import logging
import re
import secrets
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Concatenate, Final, Literal, ParamSpec, TypeVar

from ontral_boundary.contracts.canonical import canonical_json
from ontral_boundary.contracts.consent import (
    DEEP_CONSENT_UNSUPPORTED,
    DEEP_CONSENT_USE_TTL_S,
    DeepConsent,
    DeepConsentRequest,
    DeepConsentResult,
    deep_consent_request_for,
    record_deep_consent,
)
from ontral_boundary.contracts.engine import (
    ApprovalRequest,
    AuditHandle,
    AuditRequest,
    CallContext,
    CancelResult,
    CancelToken,
    ConfirmRequest,
    DiffRequest,
    EvidenceBuildResult,
    EvidenceRequest,
    GetRequest,
    GetResult,
    HumanApproval,
    InspectRequest,
    InspectResult,
    ResourceContent,
    SpecApproveResult,
    SpecDraftRequest,
    SpecDraftResult,
    SpecPresence,
    SpecValidateRequest,
    SpecValidateResult,
    VerifyRequest,
    VerifyResult,
)
from ontral_boundary.contracts.enums import TERMINAL_AUDIT_STATUSES, ApprovalChannel, AuditKind, AuditMode
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode, wrap_exception
from ontral_boundary.contracts.records import AuditResult, DiffResult, EnvironmentManifest

from .locations import LocationIndex
from .wiring import SafeSpecFiles, Sessions, Workspaces

_LOG: Final = logging.getLogger("ontral_boundary.app")
_P = ParamSpec("_P")
_R = TypeVar("_R")
MAX_PAGE_ITEMS: Final = 50
MAX_BOUND_CACHE: Final = 100_000
MAX_TIMELINE_BYTES: Final = 8 * 1024 * 1024
MAX_GET_PAGE_BYTES: Final = 20_000
"""Largest ``get`` page on every surface (BM-14's ``MAX_GET_PAGE_BYTES``)."""
_CURSOR: Final = re.compile(r"^c([0-9]{1,9})$")
_URI: Final = re.compile(
    r"^boundary://(?P<kind>environment|spec|audit|finding|witness|evidence|diff)/(?P<id>[a-z]{3,4}_[0-9A-Za-z]{4,64})"
    r"(?P<sub>/findings|/timeline|/markdown|/report)?(?:\?cursor=(?P<cursor>c[0-9]{1,9}))?$"
)


def _boundary_errors(method: Callable[Concatenate[Engine, _P], _R]) -> Callable[Concatenate[Engine, _P], _R]:
    """Let ``BoundaryError`` through; turn anything else into a logged ``INTERNAL_ERROR``."""

    @functools.wraps(method)
    def wrapper(self: Engine, /, *args: _P.args, **kwargs: _P.kwargs) -> _R:
        try:
            return method(self, *args, **kwargs)
        except BoundaryError:
            raise
        except Exception as exc:  # noqa: BLE001 - the surface boundary: nothing but BoundaryError escapes
            wrapped = wrap_exception(exc)
            _LOG.error("engine.%s failed (%s)", method.__name__, wrapped.correlation_id, exc_info=exc)
            raise wrapped from None

    return wrapper


_Args = Mapping[str, Any]
REMOTE_RULES_MARK: Final = "__boundary_remote_rules__"
BINDABLE_PREFIXES: Final = ("aud", "fnd", "env", "spec", "wit", "evp", "dif")
REMOTE_APPROVAL_REFUSAL: Final = (
    "a remote principal cannot record a spec approval in this version: approvals belong to the spec's content, "
    "so an approval by one principal would also approve another principal's identical copy (OCR-BM15-13). "
    "Approve from the local CLI after a local inspection (boundary inspect PATH, then boundary spec approve)"
)
REMOTE_INSPECT_FIRST: Final = (
    "this environment's location is not known for this caller in this server process; inspect it first"
)
REMOTE_TTY_CONSENT_REFUSAL: Final = (
    "the operator's terminal (cli_tty) never consents for a remote principal; a remote requester consents "
    "through MCP elicitation on its own host"
)
REMOTE_ENV_DIFF_REFUSAL: Final = (
    "a remote caller cannot diff against base.environment_id: that base merges every stored evidence packet of "
    "the environment, whoever produced it. Diff against base.audit_id (one of your own audits) instead"
)
"""BM-02's handle prefixes (``store.handles``); other IDs are never bound."""


def _uri_id(uri: object) -> tuple[str | None, ...]:
    found = _URI.fullmatch(uri) if isinstance(uri, str) else None
    return () if found is None else (found.group("id"),)


REMOTE_ID_RULES: Final[
    dict[str, tuple[Callable[[_Args], Iterable[str | None]], Callable[[Any], Iterable[str | None]]]]
] = {
    "inspect": (lambda a: (), lambda r: (r.environment_id, r.spec.spec_id)),
    "repository_warnings": (lambda a: (), lambda r: ()),
    "spec_draft": (lambda a: (a["req"].environment_id,), lambda r: (r.draft_spec_id,)),
    "spec_draft_toml": (lambda a: (a["req"].environment_id,), lambda r: ()),
    "spec_validate": (lambda a: (a["req"].environment_id,), lambda r: (r.spec_id,)),
    "spec_approval_request": (lambda a: (a["spec_id"],), lambda r: ()),
    "spec_approve": (lambda a: (a["approval"].spec_id,), lambda r: ()),
    "audit_start": (lambda a: (a["req"].environment_id, a["req"].spec_id), lambda r: ()),
    "audit_wait": (lambda a: (a["audit_id"],), lambda r: ()),
    "audit_status": (lambda a: (a["audit_id"],), lambda r: ()),
    "cancel": (lambda a: (a["audit_id"],), lambda r: ()),
    "confirm_start": (lambda a: (a["req"].finding_id, a["req"].witness_id), lambda r: (r.audit_id,)),
    "confirm_replay": (lambda a: (a["req"].finding_id, a["req"].witness_id), lambda r: (r.audit_id,)),
    "diff": (
        lambda a: (a["req"].base.audit_id, a["req"].base.environment_id, a["req"].target_environment_id),
        lambda r: (r.diff_id,),
    ),
    "evidence_build": (lambda a: (a["req"].audit_id,), lambda r: (r.packet_id,)),
    "verify": (lambda a: (a["req"].packet_id,), lambda r: ()),
    "get": (lambda a: (a["req"].id,), lambda r: ()),
    "read_resource": (lambda a: _uri_id(a["uri"]), lambda r: ()),
    "deep_consent_request": (lambda a: (a["req"].environment_id, a["req"].spec_id), lambda r: ()),
    "deep_consent": (lambda a: (), lambda r: ()),  # the ledger is keyed by the caller: a foreign digest is unknown
}
"""Per operation: its inbound IDs (checked by the choke point) and outbound IDs (bound to the caller).

Audit reads (status, wait, ``get``/``read_resource`` of an audit) also bind the audit's findings and
their witnesses (:meth:`Engine._bind_audit`), and a confirmation run's reported finding and witness."""

REMOTE_PAYLOAD_RULES: Final[dict[str, Callable[[Engine, _Args], Iterable[str | None]]]] = {
    "confirm_start": lambda engine, a: engine._confirm_payload_ids(a["req"], a["ctx"]),
    "confirm_replay": lambda engine, a: engine._confirm_payload_ids(a["req"], a["ctx"]),
}
"""IDs an operation reads from a file or payload, admitted after the inbound IDs (same choke point)."""


def _remote_rules(method: Callable[Concatenate[Engine, _P], _R]) -> Callable[Concatenate[Engine, _P], _R]:
    """Apply :data:`REMOTE_ID_RULES` for a remote caller: admit the inbound IDs, then bind the outbound ones."""
    inbound, outbound = REMOTE_ID_RULES[method.__name__]
    payload = REMOTE_PAYLOAD_RULES.get(method.__name__)
    signature = pyinspect.signature(method)

    @functools.wraps(method)
    def wrapper(self: Engine, /, *args: _P.args, **kwargs: _P.kwargs) -> _R:
        arguments = signature.bind(self, *args, **kwargs).arguments
        ctx = arguments["ctx"]
        if not Engine._remote(ctx):  # a local caller: the runs it starts are bound local (BM15C8)
            with self.locations.local_scope(self._principal_key(ctx), ctx.principal):
                return method(self, *args, **kwargs)
        with self.locations.scoped(self._principal_key(ctx), ctx.principal):
            self._admit(ctx, tuple(inbound(arguments)))
            if payload is not None:
                self._admit(ctx, tuple(payload(self, arguments)), located=True)
            result = method(self, *args, **kwargs)
            self._bind_ids(ctx, *outbound(result))
        return result

    setattr(wrapper, REMOTE_RULES_MARK, True)
    return wrapper


def _json_size(value: Any) -> int:
    """Compact UTF-8 JSON size in bytes: BM-14's ``json_size``, the measure every ``get`` page is held to."""
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def _text_page(text: str, start: int, budget: int) -> str:
    """The longest piece of ``text`` from ``start`` whose JSON string encoding fits ``budget`` bytes.

    A page of canonical JSON text is carried as a JSON *string*, so every quote and backslash is
    escaped and non-ASCII characters take several bytes: cutting by characters (correction 6 and
    before) gave pages far over ``max_bytes`` (OCR-BM16-6). The size grows with the length, so the
    longest fitting piece is found by bisection; a page always holds at least one character.
    """
    low, high = 1, max(1, min(len(text) - start, budget))
    while low < high:
        middle = (low + high + 1) // 2
        if _json_size(text[start : start + middle]) <= budget:
            low = middle
        else:
            high = middle - 1
    return text[start : start + low]


def _page(items: Sequence[Any], cursor: str | None) -> tuple[list[Any], str | None]:
    start = 0
    if cursor is not None:
        found = _CURSOR.fullmatch(cursor)
        if found is None:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "malformed cursor", fields=["cursor"])
        start = int(found.group(1))
    chunk = list(items[start : start + MAX_PAGE_ITEMS])
    following = start + MAX_PAGE_ITEMS
    return chunk, (f"c{following}" if following < len(items) else None)


class Engine:
    """``EngineAPI`` over the services built by :func:`ontral_boundary.app.compose.compose`.

    Constructed only by the composition root; tests build it through ``compose`` as well. The
    collaborators are documented in :mod:`ontral_boundary.app.compose`.
    """

    def __init__(
        self,
        *,
        sessions: Sessions,
        locations: LocationIndex,
        audits: Any,
        confirmations: Any,
        resolver: Any,
        workspaces: Workspaces,
        inspection: Callable[[Any, bool], Any],
        diff: Callable[[Any], Any],
        evidence: Callable[[Any], Any],
        witnesses: Any,
        approval_channels: Sequence[Any],
        verify_policy: Any = None,
        backend: Any = None,
        strategies: Sequence[Any] = (),
        recovery: Any = None,
        consent_subjects: Any = None,
        consent_ledger: Any = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.sessions = sessions
        self.locations = locations
        self.audits = audits
        self.confirmations = confirmations
        self.resolver = resolver
        self.workspaces = workspaces
        self._inspection = inspection
        self._diff = diff
        self._evidence = evidence
        self.witnesses = witnesses
        self._channels = tuple(approval_channels)
        self._verify_policy = verify_policy
        self.backend = backend
        self.strategies = tuple(strategies)
        self.recovery = recovery
        self.consent_subjects = consent_subjects
        self.consent_ledger = consent_ledger
        self.clock = clock
        self._closed = False
        # Audits this process started, each with its caller's context (a fresh cancel token and no
        # deadline), so close() cancels it under the principal its handle is bound to.
        self._owned: dict[str, CallContext] = {}
        self._terminal: set[str] = set()
        self._bound: set[tuple[str, str]] = set()  # (principal key, ID) already bound in this process
        workspaces.busy = self._busy

    # ------------------------------------------------------------------ helpers
    def _manifest(self, store: Any, environment_id: str) -> EnvironmentManifest:
        manifest: EnvironmentManifest = store.environments.get(environment_id)
        return manifest

    def _spec_service(self, store: Any, environment_id: str) -> Any:
        from ontral_boundary.spec.service import SpecService  # noqa: PLC0415

        root = Path(self.locations.locate(environment_id))
        return SpecService(store, SafeSpecFiles(root), approval_channels=self._channels)

    def _spec_environment(self, spec_id: str) -> str:
        environment_id = self.locations.environment_of_spec(spec_id)
        if environment_id is None:
            raise BoundaryError(
                ErrorCode.NOT_FOUND, "this spec was not seen by an inspection from this state directory; inspect first"
            )
        return environment_id

    def _resolved(self, path: str, ctx: CallContext) -> Path:
        from ontral_boundary.workspace.safepath import SafePath  # noqa: PLC0415

        return Path(SafePath.resolve(ctx.roots, path).path)  # type: ignore[arg-type]

    def _own(self, audit_id: str, ctx: CallContext) -> None:
        self._owned[audit_id] = dataclasses.replace(ctx, cancel=CancelToken(), deadline=None)

    def _busy(self, key: str) -> bool:
        """True while ``key`` names an owned audit that is not terminal (its snapshot must stay).

        An audit not yet seen terminal is read once more; an unreadable status counts as running.
        """
        owner = self._owned.get(key)
        if owner is None or key in self._terminal:
            return False
        try:
            return self.audit_status(key, owner).status not in TERMINAL_AUDIT_STATUSES
        except BoundaryError:
            return True

    def _seen(self, result: AuditResult) -> AuditResult:
        if result.status in TERMINAL_AUDIT_STATUSES and result.audit_id in self._owned:
            self._terminal.add(result.audit_id)
        return result

    # ------------------------------------------------------------------ remote handle rules
    @staticmethod
    def _remote(ctx: CallContext) -> bool:
        return ctx.principal.kind == "remote"

    @staticmethod
    def _principal_key(ctx: CallContext) -> str:
        from ontral_boundary.store.handles import principal_key  # noqa: PLC0415

        return principal_key(ctx.principal)

    def _admit(self, ctx: CallContext, ids: Sequence[str | None], *, located: bool = False) -> None:
        """The choke point: ``check_access`` for every inbound ID of a remote call, before anything else.

        A foreign, unknown or malformed ID raises BM-02's one NOT_FOUND. With ``located`` (payload
        IDs an owner module will resolve to a directory), an admitted environment the caller has no
        location of its own for in this process is refused with "inspect it first" (fail closed,
        never another principal's copy; reachable only for IDs already bound to the caller).
        """
        wanted = [record_id for record_id in ids if record_id is not None]
        if not wanted:
            return
        with self.sessions.open() as store:
            for record_id in wanted:
                store.handles.check_access(ctx.principal, record_id)
        if located:
            for record_id in wanted:
                if record_id.startswith("env_") and self.locations.path_of(record_id) is None:
                    raise BoundaryError(ErrorCode.NOT_FOUND, REMOTE_INSPECT_FIRST)

    def _confirm_payload_ids(self, req: ConfirmRequest, ctx: CallContext) -> tuple[str | None, ...]:
        """The IDs a confirmation resolves from a payload: the finding's environment, or the bundle's subject.

        The witness bundle (``witness_path`` in the caller's roots, or a stored ``witness_id``) is
        loaded and integrity-checked here, as BM-11 loads it; its integrity is an unkeyed
        self-digest, so its subject is no authority and every ID in it is admitted.
        """
        if req.finding_id is not None:
            with self.sessions.open() as store:
                finding = store.findings.find(req.finding_id)
            return () if finding is None else (finding.scope.environment_id,)
        if req.witness_id is not None:
            subject = self.witnesses.load(req.witness_id).witness.subject
        elif req.witness_path is not None:
            from ontral_boundary.witness.bundle import load_bundle  # noqa: PLC0415

            subject = load_bundle(self._resolved(req.witness_path, ctx)).witness.subject
        else:
            return ()
        return (subject.environment_id, subject.spec_id)

    def _bind(self, store: Any, ctx: CallContext, ids: Sequence[str | None]) -> None:
        """Bind each outbound ID to a remote caller (idempotent; cached per process)."""
        if not self._remote(ctx):
            return
        key = self._principal_key(ctx)
        for record_id in ids:
            if not record_id or (key, record_id) in self._bound:
                continue
            if record_id.partition("_")[0] not in BINDABLE_PREFIXES:
                continue
            store.handles.bind(record_id, ctx.principal)
            if len(self._bound) >= MAX_BOUND_CACHE:
                self._bound.clear()
            self._bound.add((key, record_id))

    def _bind_audit(self, store: Any, ctx: CallContext, audit_id: str) -> None:
        """Bind every finding of an audit the caller may read, and each finding's witness."""
        if not self._remote(ctx):
            return
        ids: list[str | None] = []
        for finding in store.findings.query(audit_id=audit_id):
            ids.append(finding.finding_id)
            ids.append(getattr(finding, "witness_id", None))
        self._bind(store, ctx, ids)

    def _bound_result(self, result: AuditResult, ctx: CallContext) -> AuditResult:
        if self._remote(ctx):
            with self.sessions.open() as store:
                self._bind_audit(store, ctx, result.audit_id)
                if result.kind is AuditKind.CONFIRMATION:
                    self._bind(store, ctx, self._confirmation_outputs(result))
        return self._seen(result)

    @staticmethod
    def _confirmation_outputs(result: AuditResult) -> list[str | None]:
        """The finding and witness a confirmation run reports (BM-11 mints them; findings.query misses them)."""
        ids: list[str | None] = [summary.finding_id for summary in result.findings]
        if result.confirmation is not None:
            ids += [result.confirmation.finding_id, result.confirmation.witness_id]
        return ids

    def _bind_ids(self, ctx: CallContext, *ids: str | None) -> None:
        if not self._remote(ctx):
            return
        with self.sessions.open() as store:
            self._bind(store, ctx, ids)

    def _kind(self, audit_id: str) -> AuditKind | None:
        with self.sessions.open() as store:
            stored = store.audits.find(audit_id)
        return None if stored is None else stored.result.kind

    # ------------------------------------------------------------------ inspection and specs
    @_boundary_errors
    @_remote_rules
    def inspect(self, req: InspectRequest, ctx: CallContext) -> InspectResult:
        """BM-06 inspection plus BM-03's spec status; records the environment's location."""
        target = self._resolved(req.path, ctx)
        with self.sessions.open() as store:
            report = self._inspection(store, True).inspect_report(
                str(target), req.adapter, req.include_files, req.max_items, ctx=ctx
            )
            result: InspectResult = report.result
            presence = result.spec
            spec_id: str | None = None
            from ontral_boundary.spec.service import SpecService  # noqa: PLC0415

            specs = SpecService(store, SafeSpecFiles(target), approval_channels=self._channels)
            if presence.found:
                found: SpecPresence = specs.presence()
                spec_id = found.spec_id
                status = found.status
                if spec_id is not None:
                    status = specs.status(spec_id, report.manifest)
                presence = SpecPresence(found=found.found, path=found.path, spec_id=spec_id, status=status)
                result = result.model_copy(update={"spec": presence})
        self.locations.remember(result.environment_id, str(target), spec_id)  # the caller's own view if remote
        return result

    @_remote_rules
    def repository_warnings(self, path: str, ctx: CallContext) -> tuple[str, ...]:
        """Ignored repository config keys under ``path`` (see ``config.repository_config_warnings``)."""
        from .config import repository_config_warnings  # noqa: PLC0415

        try:
            return repository_config_warnings(self._resolved(path, ctx), ctx.roots)
        except BoundaryError:
            return ()

    @_boundary_errors
    @_remote_rules
    def spec_draft(self, req: SpecDraftRequest, ctx: CallContext) -> SpecDraftResult:
        """A non-authoritative draft (status DRAFT) for an inspected environment."""
        with self.sessions.open() as store:
            draft = self._spec_service(store, req.environment_id).draft(
                self._manifest(store, req.environment_id), req.focus
            )
        result: SpecDraftResult = draft.result
        return result

    @_remote_rules
    def spec_draft_toml(self, req: SpecDraftRequest, ctx: CallContext) -> str:
        """The draft's TOML text (for ``boundary spec draft --write``); raises like :meth:`spec_draft`."""
        with self.sessions.open() as store:
            draft = self._spec_service(store, req.environment_id).draft(
                self._manifest(store, req.environment_id), req.focus
            )
        return str(draft.toml)

    @_boundary_errors
    @_remote_rules
    def spec_validate(self, req: SpecValidateRequest, ctx: CallContext) -> SpecValidateResult:
        """BM-03 validation, status and oracle coverage of the environment's spec file."""
        with self.sessions.open() as store:
            specs = self._spec_service(store, req.environment_id)
            loaded = specs.load(req.spec_path)
            result: SpecValidateResult = specs.validate(loaded, self._manifest(store, req.environment_id))
        self.locations.remember(req.environment_id, self.locations.locate(req.environment_id), result.spec_id)
        return result

    @_boundary_errors
    @_remote_rules
    def spec_approval_request(
        self, spec_id: str, requirement_ids: Sequence[str] | None, ctx: CallContext
    ) -> ApprovalRequest:
        """The exact text a human must see and the binding digest (BM-03)."""
        environment_id = self._spec_environment(spec_id)
        with self.sessions.open() as store:
            request: ApprovalRequest = self._spec_service(store, environment_id).approval_request(
                spec_id, requirement_ids, manifest=self._manifest(store, environment_id)
            )
        return request

    @_boundary_errors
    @_remote_rules
    def spec_approve(self, approval: HumanApproval, ctx: CallContext) -> SpecApproveResult:
        """Record a human decision through an enabled channel only (BM-03 checks the binding)."""
        if approval.channel not in ctx.authority.approval_channels:
            raise BoundaryError(ErrorCode.AUTHORIZATION_REQUIRED, "this approval channel is disabled in user config")
        if self._remote(ctx):
            raise BoundaryError(ErrorCode.AUTHORIZATION_REQUIRED, REMOTE_APPROVAL_REFUSAL)
        environment_id = self._spec_environment(approval.spec_id)
        with self.sessions.open() as store:
            outcome = self._spec_service(store, environment_id).record_approval(
                approval, manifest=self._manifest(store, environment_id)
            )
        result: SpecApproveResult = outcome.result
        return result

    # ------------------------------------------------------------------ audits
    def _with_spec(self, req: AuditRequest) -> AuditRequest:
        """``req`` with the located environment's spec ID when it names none (``audit_start`` and consent alike)."""
        if req.spec_id is not None:
            return req
        path = self.locations.path_of(req.environment_id)
        if path is None:
            return req
        with self.sessions.open() as store:
            from ontral_boundary.spec.service import SpecService  # noqa: PLC0415

            found = SpecService(store, SafeSpecFiles(Path(path))).presence()
        return req if found.spec_id is None else req.model_copy(update={"spec_id": found.spec_id})

    @_boundary_errors
    @_remote_rules
    def audit_start(self, req: AuditRequest, ctx: CallContext) -> AuditHandle:
        """Start an audit with BM-08 (idempotent with ``idempotency_key``); deep mode needs the requester's consent."""
        handle: AuditHandle = self.audits.start(self._with_spec(req), ctx)
        self._own(handle.audit_id, ctx)
        return handle

    # ------------------------------------------------------------------ deep-mode consent (BM-00 DeepConsentAPI)
    def _now(self) -> datetime:
        return datetime.fromtimestamp(self.clock(), tz=UTC)

    @_boundary_errors
    @_remote_rules
    def deep_consent_request(self, req: AuditRequest, channel: ApprovalChannel, ctx: CallContext) -> DeepConsentRequest:
        """The exact consent text and binding digest for the deep audit ``req`` (remembered for the caller).

        Nothing is started and no model is called. A channel the user config does not allow, or
        ``cli_tty`` for a remote principal, is AUTHORIZATION_REQUIRED; everything else is what
        BM-08's start would refuse for the same request (``DeepConsentSubjects.subject``).
        """
        if self.consent_subjects is None or self.consent_ledger is None:
            raise BoundaryError(ErrorCode.AUTHORIZATION_REQUIRED, DEEP_CONSENT_UNSUPPORTED)
        if req.mode is not AuditMode.DEEP:
            raise BoundaryError(
                ErrorCode.INVALID_ARGUMENT, "deep-mode consent applies to deep audits only", fields=["mode"]
            )
        if channel not in ctx.authority.approval_channels:
            raise BoundaryError(
                ErrorCode.AUTHORIZATION_REQUIRED, f"approval.channels in the user config does not allow {channel.value}"
            )
        if self._remote(ctx) and channel is ApprovalChannel.CLI_TTY:
            raise BoundaryError(ErrorCode.AUTHORIZATION_REQUIRED, REMOTE_TTY_CONSENT_REFUSAL)
        subject = self.consent_subjects.subject(self._with_spec(req), channel, ctx)
        request: DeepConsentRequest = deep_consent_request_for(subject, self._now())
        self.consent_ledger.remember(request)
        return request

    @_boundary_errors
    @_remote_rules
    def deep_consent(self, consent: DeepConsent, ctx: CallContext) -> DeepConsentResult:
        """Record the caller's decision for its own pending request (BM-00 ``record_deep_consent``)."""
        if self.consent_ledger is None:
            raise BoundaryError(ErrorCode.AUTHORIZATION_REQUIRED, DEEP_CONSENT_UNSUPPORTED)
        pending = self.consent_ledger.pending(ctx.principal, consent.binding_digest)
        record = record_deep_consent(pending, consent, ctx, now=self._now(), record_id=f"dcn_{secrets.token_hex(16)}")
        self.consent_ledger.record(record)
        consented = record.decision == "consent"
        return DeepConsentResult(
            binding_digest=record.binding_digest,
            status="CONSENTED" if consented else "DECLINED",
            consent_record_id=record.consent_record_id,
            channel=record.channel,
            valid_until=record.decided_at + timedelta(seconds=DEEP_CONSENT_USE_TTL_S) if consented else None,
        )

    @_boundary_errors
    @_remote_rules
    def audit_wait(self, audit_id: str, wait_s: float, ctx: CallContext) -> AuditResult:
        """Wait up to ``wait_s``; never cancels."""
        if self._kind(audit_id) is AuditKind.CONFIRMATION:
            confirmed: AuditResult = self.confirmations.wait(audit_id, wait_s, ctx)
            return self._bound_result(confirmed, ctx)
        result: AuditResult = self.audits.wait(audit_id, wait_s, ctx)
        return self._bound_result(result, ctx)

    @_boundary_errors
    @_remote_rules
    def audit_status(self, audit_id: str, ctx: CallContext) -> AuditResult:
        """The current result without waiting."""
        if self._kind(audit_id) is AuditKind.CONFIRMATION:
            confirmed: AuditResult = self.confirmations.status(audit_id, ctx)
            return self._bound_result(confirmed, ctx)
        result: AuditResult = self.audits.status(audit_id, ctx)
        return self._bound_result(result, ctx)

    @_boundary_errors
    @_remote_rules
    def cancel(self, audit_id: str, reason: str | None, ctx: CallContext) -> CancelResult:
        """Idempotent cancellation; partial evidence is retained and never becomes PASS."""
        if self._kind(audit_id) is AuditKind.CONFIRMATION:
            confirmed: CancelResult = self.confirmations.cancel(audit_id, reason, ctx)
            return confirmed
        result: CancelResult = self.audits.cancel(audit_id, reason, ctx)
        if result.status != "CANCEL_REQUESTED":  # steps still stopping keep their snapshot until close()
            if audit_id in self._owned:
                self._terminal.add(audit_id)
            self.workspaces.release(audit_id)
        return result

    @_boundary_errors
    @_remote_rules
    def confirm_start(self, req: ConfirmRequest, ctx: CallContext) -> AuditHandle:
        """Start a BM-11 confirmation run (an audit of kind ``confirmation``)."""
        handle: AuditHandle = self.confirmations.confirm_start(req, ctx)
        self._own(handle.audit_id, ctx)
        return handle

    @_boundary_errors
    @_remote_rules
    def confirm_replay(
        self,
        req: ConfirmRequest,
        ctx: CallContext,
        *,
        against: Literal["same", "current"],
        environment_path: str | None = None,
    ) -> AuditHandle:
        """Replay a witness, optionally against another version (interim for OCR-BM11-1).

        ``against="current"`` replays on the environment found at ``environment_path`` (inspected
        now) and the run is labelled cross-version by BM-11. ``ConfirmRequest`` has no field for
        this yet, so only the CLI (``boundary witness replay --against current --environment``)
        and the Python API reach it; MCP ``boundary_confirm`` replays on the witness's own version.
        """
        environment = None
        if against == "current":
            if environment_path is None:
                raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "--against current needs --environment PATH")
            self.inspect(InspectRequest(path=environment_path), ctx)
            environment = self.resolver.for_path(str(self._resolved(environment_path, ctx)))
            if environment is None:
                raise BoundaryError(ErrorCode.NOT_FOUND, "the target environment could not be inspected")
        handle: AuditHandle = self.confirmations.confirm_start(req, ctx, against=against, environment=environment)
        self._own(handle.audit_id, ctx)
        return handle

    # ------------------------------------------------------------------ diff and evidence
    @_boundary_errors
    @_remote_rules
    def diff(self, req: DiffRequest, ctx: CallContext) -> DiffResult:
        """BM-12: which evidence a change invalidates (runs nothing); remote: no environment-ID base."""
        if self._remote(ctx) and req.base.environment_id is not None:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, REMOTE_ENV_DIFF_REFUSAL, fields=["base.environment_id"])
        with self.sessions.open() as store:
            result: DiffResult = self._diff(store).diff_request(req, ctx)
        if req.target_path is not None and Path(req.target_path).is_dir():
            # A directory target was inspected by BM-12; remember where it lives for later audits.
            from ontral_boundary.contracts.engine import InspectRequest as _Inspect  # noqa: PLC0415

            self.inspect(_Inspect(path=req.target_path), ctx)
        return result

    @_boundary_errors
    @_remote_rules
    def evidence_build(
        self, req: EvidenceRequest, ctx: CallContext, *, allow_incomplete: bool = False
    ) -> EvidenceBuildResult:
        """BM-13: write a Boundary Evidence Format v1 packet (``allow_incomplete`` is a CLI flag only)."""
        with self.sessions.open() as store:
            result: EvidenceBuildResult = self._evidence(store).build_request(
                req, ctx, allow_incomplete=allow_incomplete
            )
        return result

    @_boundary_errors
    @_remote_rules
    def verify(
        self, req: VerifyRequest, ctx: CallContext, *, environment_path: str | None = None, policy: Any = None
    ) -> VerifyResult:
        """BM-13: verify a packet or witness; the policy comes from user config and flags only."""
        with self.sessions.open() as store:
            result: VerifyResult = self._evidence(store).verify_request(
                req, ctx, environment_path=environment_path, policy=policy or self._verify_policy
            )
        return result

    # ------------------------------------------------------------------ readers
    def _record(self, store: Any, record_id: str, ctx: CallContext) -> tuple[str, Any]:
        found = store.lookup(record_id)
        if str(found.kind) == "audit":
            self._bind_audit(store, ctx, record_id)
        return str(found.kind), found.record

    @staticmethod
    def _plain(record: Any) -> Any:
        if hasattr(record, "model_dump"):
            return record.model_dump(mode="json")
        if hasattr(record, "to_json"):
            return record.to_json()
        return json.loads(canonical_json(record))

    @_boundary_errors
    @_remote_rules
    def get(self, req: GetRequest, ctx: CallContext) -> GetResult:
        """Paged reader: the record as JSON, or a ``c<offset>`` page of its canonical text.

        A record (or section) whose compact JSON exceeds ``min(max_bytes, 20 000)`` bytes is returned
        as pages of its canonical text, each within that limit (BM-14's measure, OCR-BM16-6), with
        ``next_cursor`` until exhausted; the concatenated pages are the canonical JSON.
        """
        with self.sessions.open() as store:
            kind, record = self._record(store, req.id, ctx)
        content: Any = self._plain(record)
        if req.section is not None:
            if not isinstance(content, dict) or req.section not in content:
                raise BoundaryError(ErrorCode.NOT_FOUND, "no such section", fields=["section"])
            content = content[req.section]
        text = canonical_json(content).decode("utf-8")
        start = 0
        if req.cursor is not None:
            found = _CURSOR.fullmatch(req.cursor)
            if found is None:
                raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "malformed cursor", fields=["cursor"])
            start = int(found.group(1))
        budget = min(req.max_bytes, MAX_GET_PAGE_BYTES)
        truncated = start > 0 or _json_size(content) > budget
        if truncated:
            # Pages of the canonical text: concatenated, they are exactly the record's canonical JSON
            # (the resource's content), and each is within max_bytes as BM-14 measures it.
            chunk = _text_page(text, start, budget) if start < len(text) else ""
            following = start + len(chunk)
            next_cursor = f"c{following}" if following < len(text) else None
            content = chunk
        else:
            next_cursor = None
        uri = f"boundary://{kind}/{req.id}" if kind in {"environment", "spec", "audit", "finding", "witness"} else None
        if kind in {"evidence", "diff"}:
            uri = f"boundary://{kind}/{req.id}"
        return GetResult(
            id=req.id,
            kind=kind,  # type: ignore[arg-type]
            section=req.section,
            content=content,
            next_cursor=next_cursor,
            truncated=truncated,
            resource_uri=uri,
        )

    @_boundary_errors
    @_remote_rules
    def read_resource(self, uri: str, ctx: CallContext) -> ResourceContent:
        """Resolve a ``boundary://`` URI (unknown or foreign IDs are NOT_FOUND)."""
        found = _URI.fullmatch(uri)
        if found is None:
            raise BoundaryError(ErrorCode.NOT_FOUND, "unknown resource")
        kind, record_id, sub, cursor = found.group("kind"), found.group("id"), found.group("sub"), found.group("cursor")
        if kind == "witness":
            mime, text = self.witnesses.resource(uri)
            return ResourceContent(uri=uri, mime_type=mime, text=text)
        with self.sessions.open() as store:
            record_kind, record = self._record(store, record_id, ctx)
            if record_kind != kind:
                raise BoundaryError(ErrorCode.NOT_FOUND, "unknown resource")
            if kind == "audit" and sub == "/findings":
                findings = [f.model_dump(mode="json") for f in store.findings.query(audit_id=record_id)]
                page, following = _page(findings, cursor)
                text = canonical_json({"audit_id": record_id, "findings": page, "next_cursor": following}).decode()
                return ResourceContent(uri=uri, mime_type="application/json", text=text)
            if kind == "audit" and sub == "/timeline":
                events = _timeline(Path(store.log_path(record_id)))
                page, following = _page(events, cursor)
                text = canonical_json({"audit_id": record_id, "events": page, "next_cursor": following}).decode()
                return ResourceContent(uri=uri, mime_type="application/json", text=text)
            if kind == "evidence" and sub == "/report":
                from ontral_boundary.evidence.render_md import render_markdown  # noqa: PLC0415

                return ResourceContent(uri=uri, mime_type="text/markdown", text=render_markdown(record))
            if sub is not None or cursor is not None:
                raise BoundaryError(ErrorCode.NOT_FOUND, "unknown resource")
            plain = self._plain(record.result if kind == "audit" and hasattr(record, "result") else record)
        return ResourceContent(uri=uri, mime_type="application/json", text=canonical_json(plain).decode("utf-8"))

    # ------------------------------------------------------------------ lifecycle
    def owned_running(self, ctx: CallContext) -> tuple[str, ...]:
        """IDs of audits this process started that are not known terminal (signal and stdin-close cleanup).

        Each audit is read with the context it was started under (``ctx`` is kept for the callers'
        signature). An audit whose status cannot be read counts as running, never as finished.
        """
        return self._running()

    def _running(self) -> tuple[str, ...]:
        running: list[str] = []
        for audit_id, owner in list(self._owned.items()):
            if audit_id in self._terminal:  # terminal is final; no need to read it again
                continue
            try:
                status = self.audit_status(audit_id, owner).status
            except BoundaryError:
                running.append(audit_id)
                continue
            if status not in TERMINAL_AUDIT_STATUSES:
                running.append(audit_id)
        return tuple(running)

    def shutdown_owned(self, reason: str, *, settle_s: float | None = None) -> tuple[str, ...]:
        """Cancel every owned audit that is still running, then wait until each one is terminal.

        Returns the audits *not* verified terminal: their cancel or status failed, or they were still
        running after ``settle_s`` (default :data:`ontral_boundary.app.signals.SETTLE_S`). Their
        snapshots must be kept.
        """
        from .signals import SETTLE_S, WAIT_SLICE_S  # noqa: PLC0415

        running = self._running()
        for audit_id in running:
            try:
                self.cancel(audit_id, reason, self._owned[audit_id])
            except BoundaryError:
                _LOG.warning("bm15 could not cancel %s at shutdown", audit_id)
        deadline = time.monotonic() + (SETTLE_S if settle_s is None else max(0.0, settle_s))
        unsettled: list[str] = []
        for audit_id in running:
            owner = self._owned[audit_id]
            while True:
                remaining = deadline - time.monotonic()
                try:
                    status = self.audit_wait(audit_id, max(0.0, min(WAIT_SLICE_S, remaining)), owner).status
                except BoundaryError:
                    unsettled.append(audit_id)
                    break
                if status in TERMINAL_AUDIT_STATUSES:
                    break
                if remaining <= 0:
                    unsettled.append(audit_id)
                    break
        return tuple(unsettled)

    def close(self, timeout_s: float = 30.0) -> None:
        """Cancel each owned running audit, wait until it is terminal, then release the snapshots.

        A snapshot is released only once its audit is verified terminal. An audit that could not be
        cancelled, or did not settle, keeps its snapshot (BM-02's recovery at the next startup ends
        its record INCOMPLETE and BM-08 sweeps its containers by label). An interrupt during
        shutdown releases nothing. ``timeout_s`` bounds BM-08's wait for its driver threads.
        """
        if self._closed:
            return
        self._closed = True
        unsettled = self.shutdown_owned("the process that owns this audit is closing")
        self.audits.close(timeout_s)
        self.workspaces.close(keep=frozenset(unsettled))


def _timeline(path: Path) -> list[Any]:
    """The audit's JSONL timeline (bounded; malformed lines skipped)."""
    try:
        if path.is_symlink() or not path.is_file():
            return []
        data = path.read_bytes()[:MAX_TIMELINE_BYTES]
    except OSError:
        return []
    events: list[Any] = []
    for line in data.decode("utf-8", "replace").splitlines():
        try:
            events.append(json.loads(line))
        except ValueError:
            continue
    return events


__all__ = ["Engine"]
