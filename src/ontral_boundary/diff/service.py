"""``DiffService``: what a change invalidates, as an immutable ``BoundaryDiff`` and a concise ``DiffResult``.

``diff(base, target, ctx)`` composes, in order:

1. :mod:`.sources`: load and verify the base (with its evidence) and the target. Store rows are
   MAC-verified (STORE_INTEGRITY_ERROR otherwise), packets are schema- and digest-verified
   (EVIDENCE_INCOMPLETE otherwise), directories are inspected by BM-06 with every file re-hashed;
   nothing is decided when any check fails;
2. :mod:`.changes`: the file-level change set (component-level when a side has no file manifest);
3. :mod:`.decide`: one decision per base evidence item, from exact paths and digests;
4. :mod:`.plan`: the minimal rerun plan, with an estimate from configured mode budgets only;
5. the ``BoundaryDiff`` record: every path, reason and limitation masked in full with BM-00
   ``mask_credentials`` before any clipping; ``diff_id`` derived from the record's content (which
   binds the exact inputs through the base and target environment and packet IDs);
6. BM-02: the record persisted in ``store.diffs`` when a store is configured; ``boundary://diff/<id>``
   serves it in full;
7. the ``DiffResult``: at most 200 changed and 200 unclassified paths (``truncated`` otherwise),
   every evidence decision, next actions and the resource URI.

A diff never modifies, upgrades or downgrades base evidence and never starts an audit. Every
public method raises only ``BoundaryError``; error details are credential-masked too.
"""

from __future__ import annotations

import logging
import time
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Final, Literal

from ontral_boundary.contracts.engine import CallContext, DiffRequest
from ontral_boundary.contracts.enums import AuditMode, ComponentClass, DiffDecision, Property
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode, wrap_exception
from ontral_boundary.contracts.ids import derive_content_id
from ontral_boundary.contracts.records import (
    BoundaryDiff,
    Budget,
    ChangedPath,
    DiffBase,
    DiffResult,
    DiffTarget,
    EvidenceDecision,
    NextAction,
    RerunPlan,
)
from ontral_boundary.contracts.redaction import mask_credentials
from ontral_boundary.inspection.service import InspectionService
from ontral_boundary.store.store import Store

from ._display import Shown, clip
from ._log import emit
from .changes import ChangeSet, PathChange, RuntimeInputs, compute, compute_components
from .decide import (
    BASE_IMAGE_FROM_BUILD_ARG,
    BASE_IMAGE_NOT_PINNED,
    NOT_CONTENT_VERIFIED,
    STORED_TARGET_UNVERIFIED,
    decide,
)
from .dependencies import Dependency, effective_dependencies, evidence_label
from .plan import estimate_note, planned, rerun, static_followups
from .sources import (
    DiffSource,
    FileReader,
    LoadedVersion,
    PacketFile,
    SourceLimits,
    SourceLoader,
    StoreAudit,
    StoreEnvironment,
    TargetPath,
)

RESOURCE_PREFIX: Final = "boundary://diff/"
MAX_INLINE_PATHS: Final = 200
MAX_RECORD_PATHS: Final = 100_000
MAX_LIMITATIONS: Final = 100
MAX_DEPENDS_ON: Final = 50
DEFAULT_MODE: Final = AuditMode.STANDARD
SPEC_CLASSES: Final = frozenset({ComponentClass.SPEC, ComponentClass.ORACLE})
_PLACEHOLDER_ID: Final = "dif_0000000000000000"
PACKET_TARGET_NOTE: Final = (
    "the target is an evidence packet: decisions are relative to the version recorded in the target packet "
    "and say nothing about files on disk; content verification at audit time is the producer's claim "
    "(BM-08/BM-13), not re-checked by BM-12; signature status: not checked"
)
STORED_TARGET_NOTE: Final = (
    "the target is a stored environment ID whose identity record carries no content-verification proof: "
    "nothing is reused against it (would-be REUSE is UNKNOWN); diff the directory itself for a "
    "content-verified target (OCR-BM12-6)"
)


@dataclass(frozen=True, slots=True)
class DiffOutcome:
    """Everything one diff produced: the full record, the tool result and measured counts."""

    record: BoundaryDiff
    result: DiffResult
    persisted: bool
    decisions: Mapping[str, int]
    duration_ms: int


class DiffService:
    """Stateless diff over injected collaborators (see the module docstring).

    ``store`` is optional: without it only packet-to-packet diffs work (offline, no store access).
    ``inspection`` inspects directory targets; by default it is BM-06's ``InspectionService`` over
    ``store`` with the stat cache **off**, so every target file is re-hashed (a stat-cache hit is
    never evidence for reuse; an injected inspection that served digests from the cache makes every
    item UNKNOWN). ``reader`` reads packet files (default: BM-01). ``budgets`` replaces the mode
    budgets of ``ctx.authority.budget_defaults`` (injection only; nothing is ever invented).
    """

    def __init__(
        self,
        store: Store | None = None,
        *,
        inspection: InspectionService | None = None,
        reader: FileReader | None = None,
        limits: SourceLimits | None = None,
        budgets: Mapping[AuditMode, Budget] | None = None,
    ) -> None:
        if inspection is None and store is not None:
            inspection = InspectionService(store, use_stat_cache=False)
        self._store = store
        self._loader = SourceLoader(store, inspection, reader, limits)
        self._budgets = dict(budgets) if budgets is not None else None

    # ------------------------------------------------------------------ public API
    def diff(self, base: DiffSource, target: DiffSource, ctx: CallContext) -> DiffResult:
        """The ``boundary_diff`` result for ``base`` -> ``target`` (see :meth:`run`)."""
        return self.run(base, target, ctx).result

    def diff_request(self, req: DiffRequest, ctx: CallContext) -> DiffResult:
        """``EngineAPI.diff``: map a validated ``DiffRequest`` to sources and diff them.

        A ``target_path`` that is a file is read as a packet, a directory is inspected. A request
        without a target is INVALID_ARGUMENT.
        """
        return self.run(*sources_for(req), ctx).result

    def run(self, base: DiffSource, target: DiffSource, ctx: CallContext) -> DiffOutcome:
        """Diff ``base`` against ``target``; persist the record when a store is configured.

        Raises ``BoundaryError``: STORE_INTEGRITY_ERROR (a stored row or object fails
        verification), EVIDENCE_INCOMPLETE (a packet fails schema, digest or file-manifest
        verification), SCOPE_VIOLATION (a path outside the approved roots), NOT_FOUND,
        INVALID_ARGUMENT, INPUT_TOO_LARGE (a bound), AUDIT_CANCELLED, or INTERNAL_ERROR with a
        correlation ID. No decision is returned when any of these is raised.
        """
        started = time.monotonic()
        try:
            outcome = self._run(base, target, ctx, started)
        except Exception as exc:
            error = _masked_error(wrap_exception(exc))
            emit(
                logging.WARNING,
                "diff.failed",
                code=error.code.value,
                correlation_id=error.correlation_id,
                exception=type(exc).__name__,
            )
            if error is exc:
                raise
            if not isinstance(exc, BoundaryError):
                raise error from exc  # INTERNAL_ERROR: the cause stays for local diagnostics only
            raise error from None
        record = outcome.record
        emit(
            logging.INFO,
            "diff.computed",
            diff_id=record.diff_id,
            base_kind=record.base.kind,
            target_kind=record.target.kind,
            granularity=record.granularity,
            changed=len(record.changed),
            unclassified=len(record.unclassified_changes),
            reuse=outcome.decisions.get("REUSE", 0),
            rerun=outcome.decisions.get("RERUN", 0),
            invalid=outcome.decisions.get("INVALID", 0),
            unknown=outcome.decisions.get("UNKNOWN", 0),
            checks=len(record.rerun_plan.checks),
            estimated_executions=record.rerun_plan.estimated_executions,
            persisted=outcome.persisted,
            duration_ms=outcome.duration_ms,
        )
        return outcome

    # ------------------------------------------------------------------ implementation
    def _run(self, base_src: DiffSource, target_src: DiffSource, ctx: CallContext, started: float) -> DiffOutcome:
        ctx.cancel.raise_if_cancelled()
        base = self._loader.load_base(base_src, ctx)
        ctx.cancel.raise_if_cancelled()
        target = self._loader.load_target(target_src, ctx)
        ctx.cancel.raise_if_cancelled()
        changeset = change_set(base, target)
        verified, image_note = image_identity(base, target)
        shown = Shown()

        decisions: list[EvidenceDecision] = []
        requirements: dict[str, set[str]] = {}
        for item in base.evidence:
            decision, reason = decide(item, changeset, verified, image_note=image_note)
            if base.evidence_incomplete is not None and decision is not DiffDecision.INVALID:
                decision, reason = DiffDecision.UNKNOWN, clip(f"{reason}; base evidence may be incomplete", 500)
            deps = effective_dependencies(item, changeset)
            entry = EvidenceDecision(
                evidence_id=shown.text(item.evidence_id, 256),
                property=shown.text(evidence_label(item), 64),
                decision=decision,
                reason=reason,
                depends_on=_dependency_labels(deps),
            )
            decisions.append(entry)
            requirements.setdefault(entry.evidence_id, set()).update(base.item_requirements.get(item.evidence_id, ()))
        ctx.cancel.raise_if_cancelled()

        mode = base.mode or DEFAULT_MODE
        budgets = self._budgets if self._budgets is not None else dict(ctx.authority.budget_defaults)
        safe_requirements, hidden_requirements = _display_safe_requirements(requirements)
        plan = rerun(decisions, mode, budgets=budgets, requirements=safe_requirements)
        followups = static_followups(decisions)
        spec_changed = _spec_changed(base, target, changeset)

        for change in changeset.changes:  # mask every path once, so the limitations can count them
            shown.path(change.path)
        limitations = _limitations(
            base=base,
            target=target,
            changeset=changeset,
            plan=plan,
            mode=mode,
            budgets=budgets,
            followups=followups,
            spec_changed=spec_changed,
            hidden_requirements=hidden_requirements,
            masked_paths=len(shown.masked_paths),
            masked_texts=shown.masked,
            persisted=self._store is not None,
            shown=shown,
        )
        record = finalize(
            build_record(base, target, changeset, decisions, plan=plan, shown=shown, limitations=limitations)
        )
        persisted = False
        if self._store is not None:
            self._store.diffs.put(record)
            persisted = True
        actions = next_actions(
            record, target, plan, mode=mode, followups=followups, spec_changed=spec_changed, persisted=persisted
        )
        check_static_coverage(record.evidence, followups, actions, plan=plan, requirements=safe_requirements)
        result = DiffResult(
            diff_id=record.diff_id,
            changed=record.changed[:MAX_INLINE_PATHS],
            evidence=record.evidence,
            rerun_plan=record.rerun_plan,
            unclassified_changes=record.unclassified_changes[:MAX_INLINE_PATHS],
            truncated=len(record.changed) > MAX_INLINE_PATHS or len(record.unclassified_changes) > MAX_INLINE_PATHS,
            next_actions=actions,
            resources=(RESOURCE_PREFIX + record.diff_id,) if persisted else (),
        )
        counts = Counter(d.decision.value for d in record.evidence)
        return DiffOutcome(record, result, persisted, dict(counts), int((time.monotonic() - started) * 1000))


# ---------------------------------------------------------------------- pure helpers
def build_record(
    base: LoadedVersion,
    target: LoadedVersion,
    changeset: ChangeSet,
    decisions: Sequence[EvidenceDecision],
    *,
    plan: RerunPlan,
    shown: Shown,
    limitations: Sequence[str] = (),
) -> BoundaryDiff:
    """The validated ``BoundaryDiff`` with a placeholder ID and every path masked for display.

    Raises INPUT_TOO_LARGE above the record's bound of changed paths, and ``ValidationError`` if
    the plan does not cover a non-REUSE property (BM-00's invariant).
    """
    if len(changeset.changes) > MAX_RECORD_PATHS:
        raise BoundaryError(
            ErrorCode.INPUT_TOO_LARGE, f"more than {MAX_RECORD_PATHS} paths changed; diff smaller versions"
        )
    changed = tuple(_changed_path(c, shown) for c in changeset.changes)
    unclassified = tuple(shown.path(p) for p in changeset.unclassified)
    return BoundaryDiff(
        schema_version="boundary.diff.v1",
        diff_id=_PLACEHOLDER_ID,
        base=DiffBase(kind=_base_kind(base), id=shown.text(base.ref_id, 256), environment_id=base.environment_id),
        target=DiffTarget(
            kind=_target_kind(target), id=shown.text(target.ref_id, 256), environment_id=target.environment_id
        ),
        granularity=changeset.granularity,
        changed=changed,
        unclassified_changes=unclassified,
        evidence=tuple(decisions),
        rerun_plan=plan,
        limitations=tuple(limitations),
    )


def sources_for(req: DiffRequest) -> tuple[DiffSource, DiffSource]:
    """Base and target sources for a ``boundary_diff`` request."""
    base_ref = req.base
    base: DiffSource
    if base_ref.environment_id is not None:
        base = StoreEnvironment(base_ref.environment_id)
    elif base_ref.audit_id is not None:
        base = StoreAudit(base_ref.audit_id)
    elif base_ref.packet_path is not None:
        base = PacketFile(base_ref.packet_path)
    else:  # pragma: no cover - DiffBaseRef requires exactly one
        raise BoundaryError(
            ErrorCode.INVALID_ARGUMENT, "base needs exactly one of environment_id, audit_id or packet_path"
        )
    if req.target_environment_id is not None:
        return base, StoreEnvironment(req.target_environment_id)
    if req.target_path is not None:
        return base, TargetPath(req.target_path)
    raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "a diff needs a target: target_path or target_environment_id")


def change_set(base: LoadedVersion, target: LoadedVersion) -> ChangeSet:
    """File-level change set when both versions have file manifests, else component-level.

    The target is trusted for reuse when its digests come from a content read (a verifying directory
    inspection) or from an integrity-verified packet, which stands for the audited version it
    records. A stored environment ID never is: its identity record carries no proof that its digests
    were read (BM-06's default inspection can store stat-cache digests), so would-be REUSE is UNKNOWN.
    """
    rules = RuntimeInputs.for_adapters(
        base.adapter, target.adapter, base_specific=base.specific_runtime, target_specific=target.specific_runtime
    )
    if base.files is not None and target.files is not None:
        changeset = compute(
            base.files, target.files, rules, base_components=base.components, target_components=target.components
        )
    else:
        changeset = compute_components(base.components, target.components)
    # Only the target's digests decide reuse; the base is the version its (verified) evidence binds.
    trusted = target.content_verified or target.kind == "packet"
    reason = STORED_TARGET_UNVERIFIED if target.kind == "environment" else NOT_CONTENT_VERIFIED
    return replace(changeset, target_trusted=trusted, untrusted_reason=reason)


def image_identity(base: LoadedVersion, target: LoadedVersion) -> tuple[bool, str]:
    """Whether the runtime image identity of both versions is pinned or verified, and how (or why not).

    Verified when both audits recorded the same non-empty runtime image digests (the images that
    actually ran), or when both versions' manifests list base images that are all pinned by digest
    **and** none of them can come from a build argument (``LoadedVersion.images_literal``, R12-2: a
    pinned ``ARG`` default can be overridden at build time). Otherwise not verified, with
    ``base image not pinned`` when a listed base image lacks a digest.
    """
    if base.image_digests and base.image_digests == target.image_digests:
        return True, "runtime image digests recorded for both versions are equal"
    for version in (base, target):
        manifest = version.manifest
        if manifest is None or manifest.runtime is None:
            return False, "base image identity not recorded (no environment manifest)"
        if not manifest.runtime.base_images:
            return False, "base image identity unknown (no base image resolved)"
        if any(not image.pinned_by_digest for image in manifest.runtime.base_images):
            return False, BASE_IMAGE_NOT_PINNED
    if not (base.images_literal and target.images_literal):
        return False, BASE_IMAGE_FROM_BUILD_ARG
    return True, "base images pinned by digest"


def finalize(record: BoundaryDiff) -> BoundaryDiff:
    """The validated record with its content-derived ``diff_id`` (BM-00 ``derive_content_id``).

    The ID covers the canonical record without itself, as BM-02 checks on every put and read; it is
    a well-formed ``dif_`` ID by construction, so only the ID field changes.
    """
    return record.model_copy(update={"diff_id": derive_content_id("dif", record, "diff_id")})


def check_static_coverage(
    evidence: Sequence[EvidenceDecision],
    followups: Sequence[str],
    actions: Sequence[NextAction],
    *,
    plan: RerunPlan | None = None,
    requirements: Mapping[str, Sequence[str]] | None = None,
) -> None:
    """BM-12's own plan-coverage invariant for items without an audit check family.

    BM-00's ``_check_rerun_plan`` covers ``Property`` items only. Every non-REUSE item whose label
    is not a ``Property`` (``spec validation``, ``oracle coverage``, unknown labels) must be listed
    in ``followups``, answered by a ``boundary_spec_validate`` next action, and (when ``plan`` and
    ``requirements`` are given) have every listable requirement it concerns in
    ``plan.requirements``. Otherwise the diff fails closed with INTERNAL_ERROR and returns nothing.
    """
    known = {p.value for p in Property}
    pending = [d for d in evidence if planned(d) and d.property not in known]
    if not pending:
        return
    labels = {d.property for d in pending}
    covered = labels <= set(followups) and any(a.tool == "boundary_spec_validate" for a in actions)
    if covered and plan is not None and requirements is not None:
        wanted = {rid for d in pending for rid in requirements.get(d.evidence_id, ())}
        covered = wanted <= set(plan.requirements)
    if not covered:
        raise BoundaryError(
            ErrorCode.INTERNAL_ERROR, "a non-REUSE evidence item without an audit check family is not covered"
        )


def next_actions(
    record: BoundaryDiff,
    target: LoadedVersion,
    plan: RerunPlan,
    *,
    mode: AuditMode,
    followups: Sequence[str],
    spec_changed: bool,
    persisted: bool,
) -> tuple[NextAction, ...]:
    """At most five next actions; none starts anything automatically."""
    actions: list[NextAction] = []
    if plan.checks:
        estimate = (
            str(plan.estimated_executions)
            if plan.estimated_executions
            else "0, which means NOT ESTIMATED because no mode budget is configured"
        )
        actions.append(
            NextAction(
                tool="boundary_audit",
                arguments={
                    "environment_id": target.environment_id,
                    "mode": mode.value,
                    "checks": tuple(c.value for c in plan.checks),
                },
                why=clip(
                    f"Re-audit only what the diff could not reuse ({len(plan.checks)} check families; UNKNOWN is "
                    f"planned as RERUN; estimated executions: {estimate}). Start it explicitly; nothing reruns "
                    "automatically.",
                    240,
                ),
            )
        )
    if followups or spec_changed:
        actions.append(
            NextAction(
                tool="boundary_spec_validate",
                arguments={"environment_id": target.environment_id},
                why=clip(
                    "Spec-derived evidence cannot be reused or the spec or its referenced files changed: validate "
                    "the spec; a new spec_id needs human approval before it supports a claim.",
                    240,
                ),
            )
        )
    if spec_changed and target.spec_id is not None:
        actions.append(
            NextAction(
                tool="boundary_spec_approve",
                arguments={"spec_id": target.spec_id},
                why="The target's spec_id differs from the base's: a human must approve it (never a model).",
                requires_user=True,
            )
        )
    if target.kind == "environment" and any(d.decision is DiffDecision.UNKNOWN for d in record.evidence):
        actions.append(
            NextAction(
                tool="boundary_diff",
                why=clip(
                    "Diff against the target directory (target_path) instead of its stored environment ID: only "
                    "a content-verified target lets unchanged evidence be reused.",
                    240,
                ),
            )
        )
    truncated = len(record.changed) > MAX_INLINE_PATHS or len(record.unclassified_changes) > MAX_INLINE_PATHS
    if truncated and persisted:
        actions.append(
            NextAction(
                tool="boundary_get",
                arguments={"id": record.diff_id},
                why=clip(
                    f"Full diff: {len(record.changed)} changed paths, {len(record.unclassified_changes)} "
                    f"unclassified; this result lists at most {MAX_INLINE_PATHS} of each.",
                    240,
                ),
            )
        )
    return tuple(actions[:5])


def _changed_path(change: PathChange, shown: Shown) -> ChangedPath:
    return ChangedPath.model_validate(
        {"path": shown.path(change.path), "class": change.component_class, "change": change.change}
    )


def _dependency_labels(deps: Sequence[Dependency]) -> tuple[str, ...]:
    labels = list(dict.fromkeys(d.label() for d in deps))
    return tuple(labels[:MAX_DEPENDS_ON])


def _base_kind(version: LoadedVersion) -> Literal["environment", "audit", "packet"]:
    if version.kind == "path":  # pragma: no cover - load_base never returns a directory
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "a directory cannot be a diff base")
    return version.kind


def _target_kind(version: LoadedVersion) -> Literal["environment", "path", "packet"]:
    if version.kind == "audit":  # pragma: no cover - load_target never returns an audit
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "an audit cannot be a diff target")
    return version.kind


def _display_safe_requirements(
    requirements: Mapping[str, set[str]],
) -> tuple[dict[str, tuple[str, ...]], int]:
    """Requirement IDs fit to list (credential-shaped IDs are counted, never listed)."""
    hidden: set[str] = set()
    safe: dict[str, tuple[str, ...]] = {}
    for evidence_id, ids in requirements.items():
        kept = []
        for rid in sorted(ids):
            if mask_credentials(rid).count:
                hidden.add(rid)
            else:
                kept.append(rid)
        safe[evidence_id] = tuple(kept)
    return safe, len(hidden)


def _spec_changed(base: LoadedVersion, target: LoadedVersion, changeset: ChangeSet) -> bool:
    if base.spec_id is not None and target.spec_id is not None and base.spec_id != target.spec_id:
        return True
    return bool(changeset.changed_classes & SPEC_CLASSES)


def _limitations(
    *,
    base: LoadedVersion,
    target: LoadedVersion,
    changeset: ChangeSet,
    plan: RerunPlan,
    mode: AuditMode,
    budgets: Mapping[AuditMode, Budget],
    followups: Sequence[str],
    spec_changed: bool,
    hidden_requirements: int,
    masked_paths: int,
    masked_texts: int,
    persisted: bool,
    shown: Shown,
) -> tuple[str, ...]:
    out: list[str] = [shown.text(note, 500) for note in (*base.notes, *target.notes)]
    if changeset.granularity == "component":
        out.append(
            "component-level diff: a file manifest is unavailable, so no item is reused; items whose dependency "
            "classes did not change are UNKNOWN (file manifest unavailable)"
        )
        changed_classes = sorted(c.value for c in changeset.changed_classes)
        out.append("changed component classes: " + (", ".join(changed_classes) if changed_classes else "none"))
    kinds = Counter(c.change.value for c in changeset.changes)
    classes = Counter(c.component_class.value for c in changeset.changes)
    if changeset.changes:
        by_kind = ", ".join(f"{k} {kinds[k]}" for k in ("ADDED", "MODIFIED", "REMOVED") if kinds[k])
        by_class = ", ".join(f"{k} {v}" for k, v in sorted(classes.items()))
        out.append(clip(f"changed paths: {len(changeset.changes)} ({by_kind}); by class: {by_class}", 500))
    if changeset.unclassified:
        out.append(
            f"{len(changeset.unclassified)} changed path(s) are unclassified ({len(changeset.unclassified_runtime)} "
            "runtime inputs no rule classifies); runtime evidence that could depend on them is UNKNOWN"
        )
    if masked_paths:
        out.append(f"{masked_paths} changed path(s) contain credential-shaped text and are shown masked")
    if masked_texts:
        out.append(f"{masked_texts} other value(s) from the inputs contain credential-shaped text and are masked")
    if hidden_requirements:
        out.append(f"{hidden_requirements} requirement ID(s) are credential-shaped and are not listed in the plan")
    estimate = estimate_note(plan, mode, budgets)
    if estimate:
        out.append(estimate)
    if followups:
        out.append(
            clip(
                "evidence without an audit check family must be re-established with boundary_spec_validate: "
                + ", ".join(followups),
                500,
            )
        )
    if spec_changed:
        out.append(
            "the BoundarySpec or a file it references changed: the new spec_id needs approval before evidence "
            "for it can support a claim"
        )
    if target.kind == "packet":
        out.append(PACKET_TARGET_NOTE)
    if target.kind == "environment":
        out.append(STORED_TARGET_NOTE)
    if not persisted:
        out.append("not persisted: no local store is configured (packet-only diff)")
    out.append("UNKNOWN items are planned as RERUN; a diff never modifies, upgrades or downgrades base evidence")
    if len(out) > MAX_LIMITATIONS:
        out = [*out[: MAX_LIMITATIONS - 1], f"{len(out) - MAX_LIMITATIONS + 1} further limitation(s) omitted"]
    return tuple(clip(item, 500) for item in out)


def _masked_error(error: BoundaryError) -> BoundaryError:
    """``error`` with its detail and fields credential-masked in full (a new error only if needed)."""
    detail = mask_credentials(error.detail).text
    fields = [mask_credentials(f).text for f in error.fields]
    if detail == error.detail and fields == list(error.fields):
        return error
    return BoundaryError(
        error.code, detail, next_actions=error.next_actions, fields=fields, correlation_id=error.correlation_id
    )


__all__ = [
    "DEFAULT_MODE",
    "MAX_INLINE_PATHS",
    "RESOURCE_PREFIX",
    "DiffOutcome",
    "DiffService",
    "build_record",
    "change_set",
    "check_static_coverage",
    "finalize",
    "image_identity",
    "next_actions",
    "sources_for",
]
