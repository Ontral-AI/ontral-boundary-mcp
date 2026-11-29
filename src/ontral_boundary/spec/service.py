"""``SpecService``: load, validate, draft, request approval, record approval and compute status.

Every status is recomputed from current content: the spec file is re-read and its ``spec_id``
recomputed (including every referenced file's digest), it is re-validated against the current
manifest, the binding digest is recomputed from the current task-definition and instruction
digests, and only MAC-verified approval records are read. Nothing reads back a stored APPROVED
flag. The only way anything becomes approved is :meth:`SpecService.record_approval` with a
``HumanApproval`` from a human-facing channel whose binding digest matches the current content;
every check runs against persisted records, so any instance (a fresh process included) can record it.

Freshness (architect decision C-01): BM-02's MAC proves a record is authentic, not that it is the
latest. Every :class:`~.model.SpecStatusReport` therefore says ``freshness = UNVERIFIED``; see
``docs/modules/BM-03.md`` for where an old but authentic record could be replayed after a rollback.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, Final

from pydantic import BaseModel, ValidationError

from ontral_boundary.contracts.engine import (
    ApprovalItem,
    ApprovalRequest,
    ApprovalSummary,
    ClientInfo,
    HumanApproval,
    Principal,
    SpecApproveResult,
    SpecIssue,
    SpecPresence,
    SpecValidateResult,
)
from ontral_boundary.contracts.enums import ApprovalChannel, SpecStatus
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode, invalid_argument_from
from ontral_boundary.contracts.records import EnvironmentManifest, NextAction
from ontral_boundary.store.db import RecordIntegrityError
from ontral_boundary.store.store import Store

from ._log import emit
from ._safe import credential_like, ids_for_log, listable, masked, withheld_note
from .approval import (
    CLOCK_SKEW,
    Item,
    TaskDigests,
    approvable_items,
    binding_digest,
    check_revocation_targets,
    display_safety,
    is_revoked,
    item_display_safe,
    plain,
    record_id_for,
    render_request_text,
    task_digests,
    to_record,
)
from .draft import FOCUS_ALL, build_draft
from .files import SpecFiles
from .identity import compute_spec_id, digest_references
from .model import (
    FRESHNESS_NOTE,
    ApprovalOutcome,
    ApprovalRecord,
    DraftSpec,
    ItemApproval,
    ItemState,
    LoadedSpec,
    SpecStatusReport,
)
from .parse import MAX_SPEC_BYTES, parse_spec_bytes
from .validate import has_errors, validate_spec

DEFAULT_SPEC_PATH: Final = "boundary.spec.toml"
DEFAULT_REQUEST_TTL: Final = timedelta(minutes=30)
MAX_REQUEST_TEXT: Final = 100_000
_ALL_CHANNELS: Final = (ApprovalChannel.MCP_ELICITATION, ApprovalChannel.CLI_TTY)
_SPEC_CHANGED: Final = "the spec changed since the approval request was shown"


def _approve_action(spec_id: str, why: str) -> NextAction:
    return NextAction(tool="boundary_spec_approve", arguments={"spec_id": spec_id}, why=why, requires_user=True)


def _id_error(detail: str, ids: Sequence[str]) -> BoundaryError:
    """INVALID_ARGUMENT naming ``ids``; credential-like IDs are counted, never listed (Phase D A3)."""
    shown, withheld = listable(ids)
    return BoundaryError(ErrorCode.INVALID_ARGUMENT, detail + withheld_note(withheld), fields=shown[:20])


def _display_unsafe_actions(spec_id: str) -> tuple[NextAction, ...]:
    """Next actions for a display-unsafe approval text (supervisor ruling S1): no text, no masked form."""
    return (
        NextAction(
            tool="cli",
            arguments={"command": f"boundary spec approve {spec_id}"},
            why="a human reviews and approves the exact text on a local terminal (cli_tty, BM-15's CLI; "
            "not available in this build)",
            requires_user=True,
        ),
        NextAction(
            tool="boundary_spec_validate",
            why="or remove the credential-like value from the BoundarySpec, then request approval again",
            requires_user=True,
        ),
    )


class SpecService:
    """BoundarySpec operations for one environment tree (one instance per thread, like ``Store``)."""

    def __init__(
        self,
        store: Store,
        files: SpecFiles,
        *,
        approval_channels: Sequence[ApprovalChannel] = _ALL_CHANNELS,
        clock: Callable[[], datetime] | None = None,
        request_ttl: timedelta = DEFAULT_REQUEST_TTL,
    ) -> None:
        channels = frozenset(ApprovalChannel(c) for c in approval_channels)
        if not channels:
            raise ValueError("at least one human approval channel must be enabled")
        if not timedelta(0) < request_ttl <= timedelta(hours=24):
            raise ValueError("request_ttl must be positive and at most 24 hours")
        self._store = store
        self._files = files
        self._channels = channels
        self._clock = clock or (lambda: datetime.now(UTC))
        self._ttl = request_ttl
        self._paths: dict[str, str] = {}

    # -- loading ------------------------------------------------------------------------------
    def load(self, path: str = DEFAULT_SPEC_PATH) -> LoadedSpec:
        """Read, parse and identify the spec at ``path`` (relative to the environment root).

        Raises INPUT_TOO_LARGE (over 256 KiB or 200 requirements, before TOML parsing),
        INVALID_SPEC (syntax with line and column, unknown fields, invalid values, model judges,
        duplicate IDs), SCOPE_VIOLATION when the spec or a referenced file escapes the approved
        roots, and NOT_FOUND when the spec file is absent. Missing referenced files do not raise:
        they are bound as missing and make validation report ERRORs.
        """
        data = self._files.read(path, MAX_SPEC_BYTES)
        parsed = parse_spec_bytes(data)
        referenced = digest_references(parsed.spec, self._files)
        spec_id = compute_spec_id(parsed.spec, referenced)
        self._store.specs.put(parsed.spec, record_id=spec_id)
        self._paths[spec_id] = path
        loaded = LoadedSpec(parsed.spec, spec_id, path, parsed.file_digest, referenced)
        emit(
            logging.INFO,
            "spec.loaded",
            spec_id=spec_id,
            requirements=parsed.requirement_count,
            missing_references=len(loaded.missing_references),
        )
        return loaded

    def presence(self, path: str = DEFAULT_SPEC_PATH) -> SpecPresence:
        """Whether a spec exists at ``path``: ABSENT, INVALID, or found with its ID (status DRAFT here).

        Use :meth:`status` with a manifest for the approval-aware status.
        """
        try:
            exists = self._files.exists(path)
        except BoundaryError as exc:
            if exc.code is ErrorCode.SCOPE_VIOLATION:
                raise
            exists = False
        if not exists:
            return SpecPresence(found=False, path=path, status=SpecStatus.ABSENT)
        try:
            loaded = self.load(path)
        except BoundaryError as exc:
            if exc.code in (ErrorCode.INVALID_SPEC, ErrorCode.INPUT_TOO_LARGE):
                return SpecPresence(found=True, path=path, status=SpecStatus.INVALID)
            raise
        return SpecPresence(found=True, path=path, spec_id=loaded.spec_id, status=SpecStatus.DRAFT)

    def _current(self, spec_id: str, path: str | None) -> LoadedSpec:
        """Re-read the spec from disk: ``path``, else where ``spec_id`` was loaded, else the default path.

        Any service instance (a fresh process included) can therefore check current content.
        """
        return self.load(path or self._paths.get(spec_id) or DEFAULT_SPEC_PATH)

    # -- validation ---------------------------------------------------------------------------
    def validate(self, loaded: LoadedSpec, manifest: EnvironmentManifest) -> SpecValidateResult:
        """Issues, oracle coverage and the computed status of ``loaded`` against ``manifest``.

        BM-00's ``SpecValidateResult`` has no freshness field, so whenever the result presents an
        approved item (APPROVED or PARTIALLY_APPROVED) it carries an INFO issue
        ``APPROVAL-FRESHNESS`` saying the approval is not proven current (C-01). MCP-form approvals
        that are not counted because the item's text is display-unsafe (A7) are reported as a
        WARNING ``APPROVAL-DISPLAY-UNSAFE`` with a count. Requirement IDs that are credential-like
        are left out of the coverage table and counted in an INFO ``IDS-NOT-LISTED`` (A3).
        """
        issues, all_coverage = validate_spec(loaded, manifest, self._files)
        coverage = tuple(c for c in all_coverage if not credential_like(c.requirement_id))
        notes: list[SpecIssue] = []
        if has_errors(issues):
            status = SpecStatus.INVALID
            approval: ApprovalSummary | None = None
            actions: tuple[NextAction, ...] = (
                NextAction(tool="boundary_spec_validate", why="fix the ERROR issues listed and validate again"),
            )
        else:
            report = self._report(loaded, manifest)
            status, approval, actions = report.status, report.approval, report.next_actions
            if report.display_discounted:
                notes.append(
                    SpecIssue(
                        code="APPROVAL-DISPLAY-UNSAFE",
                        severity="WARNING",
                        message=f"{report.display_discounted} item(s) approved through an MCP form are not counted: "
                        "their text contains credential-like values the form could not show; approve them at a "
                        "terminal or remove the values and request approval again",
                    )
                )
            if report.approved_ids and not report.freshness_verified:
                notes.append(SpecIssue(code="APPROVAL-FRESHNESS", severity="INFO", message=FRESHNESS_NOTE))
        _, withheld = listable(item.item_id for item in approvable_items(loaded.spec))
        if withheld:
            notes.append(
                SpecIssue(
                    code="IDS-NOT-LISTED",
                    severity="INFO",
                    message=f"{withheld} requirement or clause ID(s) look like credentials and are not listed in "
                    "this result; rename them",
                )
            )
        if notes:
            issues = (*issues[: 500 - len(notes)], *notes)
        emit(
            logging.INFO,
            "spec.validated",
            spec_id=loaded.spec_id,
            status=status.value,
            errors=sum(1 for i in issues if i.severity == "ERROR"),
            warnings=sum(1 for i in issues if i.severity == "WARNING"),
        )
        return SpecValidateResult(
            spec_id=loaded.spec_id,
            status=status,
            issues=issues[:500],
            oracle_coverage=coverage,
            approval=approval,
            next_actions=actions[:5],
        )

    # -- status -------------------------------------------------------------------------------
    def status(self, spec_id: str, manifest: EnvironmentManifest, *, path: str | None = None) -> SpecStatus:
        """The status of ``spec_id`` recomputed from current content (see :meth:`status_report`).

        The bare enum cannot carry a qualification: APPROVED here is authentic but its freshness is
        UNVERIFIED (C-01). A caller whose decision needs the current revocation state must use
        :meth:`status_report` and require ``freshness_verified`` (never true today), i.e. fail closed.
        """
        return self.status_report(spec_id, manifest, path=path).status

    def status_report(
        self, spec_id: str, manifest: EnvironmentManifest, *, path: str | None = None
    ) -> SpecStatusReport:
        """Recompute the status of ``spec_id`` from current content and verified records.

        INVALID when the current file no longer parses or validates; STALE when the spec or a
        referenced file changed (a new ``spec_id``) or the task definition changed since an
        approval; APPROVED only if every approvable item has a valid, unrevoked approval for the
        current binding; PARTIALLY_APPROVED for some; DRAFT for none. A tampered or planted
        approval row raises STORE_INTEGRITY_ERROR (fail closed).
        """
        try:
            current = self._current(spec_id, path)
        except BoundaryError as exc:
            if exc.code in (ErrorCode.INVALID_SPEC, ErrorCode.INPUT_TOO_LARGE):
                return self._simple(spec_id, SpecStatus.INVALID, "the spec file no longer parses")
            raise
        if current.spec_id != spec_id:
            if self._store.specs.find(spec_id) is None:
                raise BoundaryError(ErrorCode.NOT_FOUND, "no spec with this ID was ever loaded")
            return self._simple(
                spec_id,
                SpecStatus.STALE,
                f"the spec or a referenced file changed; the current content is {current.spec_id}",
                actions=(_approve_action(current.spec_id, "the spec changed; a human must approve the new version"),),
            )
        issues, _ = validate_spec(current, manifest, self._files)
        if has_errors(issues):
            return self._simple(spec_id, SpecStatus.INVALID, "the spec has validation ERRORs")
        return self._report(current, manifest)

    @staticmethod
    def _simple(
        spec_id: str, status: SpecStatus, reason: str, actions: tuple[NextAction, ...] = ()
    ) -> SpecStatusReport:
        return SpecStatusReport(spec_id=spec_id, status=status, items=(), next_actions=actions, reason=reason)

    def records(self, spec_id: str) -> tuple[ApprovalRecord, ...]:
        """Every approval, decline and revocation record of ``spec_id``, MAC-verified and ID-checked.

        Fails closed: if *any* approval row in the store fails verification (its spec column is
        attacker-controlled until verified, so it cannot be used to skip the row), this raises
        STORE_INTEGRITY_ERROR naming it. Every row's ID must equal the ID derived from its content.
        The set is authentic, not proven complete: a store rollback can drop a revocation row and
        nothing here detects it (freshness UNVERIFIED, C-01).
        """
        rows, failures = self._store.approvals.table.check_all()
        if failures:
            raise RecordIntegrityError(failures[0])
        records: list[ApprovalRecord] = []
        for row in rows:
            if row.meta.get("spec_id") != spec_id:
                continue
            approval = self._store.approvals.decode(row)
            if approval.spec_id != spec_id:
                raise BoundaryError(ErrorCode.STORE_INTEGRITY_ERROR, "an approval record is filed under another spec")
            records.append(to_record(row.record_id, approval))
        check_revocation_targets(records)
        return tuple(sorted(records, key=lambda r: (r.decided_at, r.record_id)))

    def _report(self, loaded: LoadedSpec, manifest: EnvironmentManifest) -> SpecStatusReport:
        items = approvable_items(loaded.spec)
        binding = binding_digest(loaded.spec_id, items, task_digests(manifest))
        records = self.records(loaded.spec_id)
        revocations = [r for r in records if r.kind == "revocation"]
        live = [r for r in records if r.kind == "approval" and not is_revoked(r, revocations)]
        valid = [r for r in live if r.binding_digest == binding]
        stale = [r for r in live if r.binding_digest != binding]
        # A7: an MCP form masks credential-like text, so an mcp_elicitation approval never counts for
        # an item whose current rendered text is display-unsafe, however the record was written.
        unsafe = frozenset(item.item_id for item in items if not item_display_safe(item))

        def counts(record: ApprovalRecord, item_id: str) -> bool:
            if item_id not in record.requirement_ids:
                return False
            return record.channel is not ApprovalChannel.MCP_ELICITATION or item_id not in unsafe

        states: list[ItemApproval] = []
        discounted = 0
        for item in items:
            approving = tuple(r.record_id for r in valid if counts(r, item.item_id))
            outdated = tuple(r.record_id for r in stale if counts(r, item.item_id))
            state: ItemState = "APPROVED" if approving else ("STALE" if outdated else "UNAPPROVED")
            states.append(ItemApproval(item.item_id, state, approving or outdated))
            by_form = any(
                r.channel is ApprovalChannel.MCP_ELICITATION and item.item_id in r.requirement_ids for r in live
            )
            if item.item_id in unsafe and by_form and state != "APPROVED":
                discounted += 1
        status, reason, actions = self._overall(loaded.spec_id, states)
        if discounted:
            reason += (
                f"; {discounted} item(s) approved through an MCP form are not counted, because their text "
                "contains credential-like values the form could not show"
            )
            actions = (*_display_unsafe_actions(loaded.spec_id), *actions)[:5]
        summary = self._summary(valid, counts)
        return SpecStatusReport(
            spec_id=loaded.spec_id,
            status=status,
            items=tuple(states),
            next_actions=actions,
            approval=summary,
            reason=reason,
            display_discounted=discounted,
        )

    @staticmethod
    def _summary(
        valid: Sequence[ApprovalRecord], counts: Callable[[ApprovalRecord, str], bool]
    ) -> ApprovalSummary | None:
        """The latest counting approval; only the IDs it counts for, credential-like IDs withheld."""
        for record in reversed(valid):
            counted = [rid for rid in record.requirement_ids if counts(record, rid)]
            if counted:
                shown, _ = listable(counted)
                return ApprovalSummary(
                    approval_record_id=record.record_id,
                    channel=record.channel,
                    approved_at=record.decided_at,
                    approved_requirements=shown,
                )
        return None

    @staticmethod
    def _overall(spec_id: str, states: Sequence[ItemApproval]) -> tuple[SpecStatus, str, tuple[NextAction, ...]]:
        kinds = {s.state for s in states}
        if kinds == {"APPROVED"}:
            return (
                SpecStatus.APPROVED,
                "every requirement and clause is approved for the current task definition",
                (
                    NextAction(
                        tool="boundary_audit",
                        why="the spec is approved for the current task definition (approval freshness unverified)",
                    ),
                ),
            )
        if "STALE" in kinds:
            return (
                SpecStatus.STALE,
                "the task definition changed since approval",
                (_approve_action(spec_id, "the task definition changed since approval; ask the human to re-approve"),),
            )
        if "APPROVED" in kinds:
            return (
                SpecStatus.PARTIALLY_APPROVED,
                "some requirements or clauses are not approved",
                (_approve_action(spec_id, "the remaining requirements need a human decision"),),
            )
        return (
            SpecStatus.DRAFT,
            "no requirement is approved",
            (_approve_action(spec_id, "a human must approve the requirements before findings can be confirmed"),),
        )

    # -- approval -----------------------------------------------------------------------------
    def approval_request(
        self,
        spec_id: str,
        requirement_ids: Sequence[str] | None = None,
        *,
        manifest: EnvironmentManifest,
        path: str | None = None,
    ) -> ApprovalRequest:
        """The exact text a human must see for ``requirement_ids`` (default: every approvable item).

        Raises CONFLICT when the spec changed since ``spec_id`` was computed, INVALID_SPEC when it
        has validation ERRORs, INVALID_ARGUMENT for unknown IDs or a manifest without a
        TASK_DEFINITION digest, and INPUT_TOO_LARGE when the request cannot be shown in full.
        Nothing is stored: ``expires_at`` is advice for the surface (BM-14 enforces its own request
        lifetime and single-use nonce); every check that matters runs again in :meth:`record_approval`.
        """
        current = self._current(spec_id, path)
        if current.spec_id != spec_id:
            raise BoundaryError(ErrorCode.CONFLICT, "the spec changed since it was loaded; validate it again")
        issues, _ = validate_spec(current, manifest, self._files)
        if has_errors(issues):
            raise BoundaryError(ErrorCode.INVALID_SPEC, "the spec has validation ERRORs and cannot be approved")
        items = approvable_items(current.spec)
        by_id = {item.item_id: item for item in items}
        scope = list(dict.fromkeys(requirement_ids)) if requirement_ids else [item.item_id for item in items]
        unknown = [rid for rid in scope if rid not in by_id]
        if unknown:
            raise _id_error("unknown requirement or clause IDs", unknown)
        task = task_digests(manifest)
        binding = binding_digest(spec_id, items, task)
        shown = [by_id[rid] for rid in scope]
        text = render_request_text(spec_id, shown, task, binding)
        if len(text) > MAX_REQUEST_TEXT:
            raise BoundaryError(ErrorCode.INPUT_TOO_LARGE, "the request is too long to show; request fewer IDs at once")
        approval_items = tuple(self._approval_item(item) for item in shown)
        now = self._clock()
        expires = now + self._ttl
        emit(
            logging.INFO,
            "spec.approval_requested",
            spec_id=spec_id,
            requirement_ids=ids_for_log(scope),
            binding=binding[:15],
        )
        return ApprovalRequest(
            spec_id=spec_id,
            requirement_ids=tuple(scope),
            items=approval_items,
            text=text,
            binding_digest=binding,
            task_definition_digest=task.task_definition,
            instruction_digest=task.instruction,
            expires_at=expires,
        )

    @staticmethod
    def _approval_item(item: Item) -> ApprovalItem:
        statement = plain(item.statement)
        oracle = plain(item.oracle) if item.oracle else None
        if len(statement) > 2000 or (oracle is not None and len(oracle) > 280):
            raise BoundaryError(
                ErrorCode.INPUT_TOO_LARGE,
                f"{item.item_id} cannot be shown in full (after escaping control characters); shorten it",
            )
        return ApprovalItem(requirement_id=item.item_id, statement=statement, oracle=oracle)

    def _human_decision(self, approval: HumanApproval | Mapping[str, Any]) -> HumanApproval:
        """Validate the decision; any channel other than an enabled human channel is AUTHORIZATION_REQUIRED."""
        if isinstance(approval, BaseModel):
            raw: Mapping[str, Any] = approval.model_dump(mode="json", warnings=False)
        elif isinstance(approval, Mapping):
            raw = approval
        else:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "an approval must be a HumanApproval")
        channel = raw.get("channel")
        if channel not in {c.value for c in self._channels}:
            emit(
                logging.WARNING,
                "spec.approval_refused",
                reason="channel",
                spec_id=masked(str(raw.get("spec_id", "")), 40),
            )
            raise BoundaryError(
                ErrorCode.AUTHORIZATION_REQUIRED,
                "approval must come from an enabled human-facing channel (mcp_elicitation or cli_tty); "
                "a model, a tool argument or a file cannot approve",
            )
        try:
            return HumanApproval.model_validate(raw)
        except ValidationError as exc:
            raise invalid_argument_from(exc, what="approval") from None

    def record_approval(
        self,
        approval: HumanApproval | Mapping[str, Any],
        *,
        manifest: EnvironmentManifest,
        path: str | None = None,
    ) -> ApprovalOutcome:
        """Record a human decision bound to the current content; the only path to APPROVED.

        Every check runs against current content and persisted, MAC-verified records, never against
        state held by this process, so any service instance can record a decision. In order, with
        nothing written on any failure:

        1. the channel is an enabled human channel (AUTHORIZATION_REQUIRED);
        2. ``decided_at`` is not in the future beyond the 60 s clock tolerance (INVALID_ARGUMENT);
        3. the spec's current content still has this ``spec_id`` and the binding digest recomputed
           from current content equals the decision's (CONFLICT "spec changed since the approval
           request was shown"); the spec has no validation ERRORs (INVALID_SPEC);
        4. every approved ID exists in the current spec and none is listed twice (INVALID_ARGUMENT);
        5. for channel ``mcp_elicitation``, the text this decision approves is display-safe
           (BM-00 ``mask_credentials`` leaves it unchanged), else AUTHORIZATION_REQUIRED: a masked
           form cannot show the exact text the approval binds to (R14-14). ``cli_tty`` is not
           checked here: showing the exact text locally is BM-15's obligation;
        6. the identical decision is not already recorded, and no persisted decline or revocation
           of the same binding is at or after ``decided_at`` (CONFLICT).

        Freshness is UNVERIFIED (C-01): step 6 sees only persisted records, so after a store
        rollback that lost a decline or revocation an old decision can be recorded again. The
        returned :class:`~.model.ApprovalOutcome` says so in ``freshness``.
        """
        decision = self._human_decision(approval)
        if decision.decided_at > self._clock() + CLOCK_SKEW:
            self._refused(decision, "future_dated")
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "decided_at lies in the future; refusing the decision")
        current = self._current(decision.spec_id, path)
        if current.spec_id != decision.spec_id:
            self._refused(decision, "spec_changed")
            raise BoundaryError(ErrorCode.CONFLICT, _SPEC_CHANGED)
        issues, _ = validate_spec(current, manifest, self._files)
        if has_errors(issues):
            self._refused(decision, "invalid_spec")
            raise BoundaryError(ErrorCode.INVALID_SPEC, "the spec has validation ERRORs and cannot be approved")
        items = approvable_items(current.spec)
        task = task_digests(manifest)
        expected = binding_digest(current.spec_id, items, task)
        if decision.binding_digest != expected:
            self._refused(decision, "binding_mismatch")
            raise BoundaryError(ErrorCode.CONFLICT, _SPEC_CHANGED)
        known = [item.item_id for item in items]
        unknown = [rid for rid in decision.approved_requirement_ids if rid not in known]
        if unknown:
            raise _id_error("unknown requirement or clause IDs", unknown)
        approved = decision.approved_requirement_ids
        duplicates = sorted({rid for rid in approved if approved.count(rid) > 1})
        if duplicates:
            raise _id_error("duplicate requirement or clause IDs", duplicates)
        if decision.channel is ApprovalChannel.MCP_ELICITATION:
            self._require_display_safe(decision, items, task, expected)
        prefix = "apr" if decision.decision == "approve" else "dec"
        record_id = record_id_for(prefix, decision)
        with self._store.db.write():
            existing = self.records(decision.spec_id)
            if any(r.record_id == record_id for r in existing):
                self._refused(decision, "replay")
                raise BoundaryError(ErrorCode.CONFLICT, "this decision was already recorded; replays are refused")
            if any(
                r.kind in ("revocation", "decline")
                and r.binding_digest == decision.binding_digest
                and r.decided_at >= decision.decided_at
                for r in existing
            ):
                self._refused(decision, "superseded")
                raise BoundaryError(
                    ErrorCode.CONFLICT, "this decision predates a later decline or revocation of the same content"
                )
            self._store.approvals.put(decision, record_id=record_id)
        record = to_record(record_id, decision)
        result = self._approve_result(decision, record, frozenset(known))
        emit(
            logging.INFO,
            "spec.approved" if record.kind == "approval" else "spec.declined",
            spec_id=decision.spec_id,
            record_id=record_id,
            requirement_ids=ids_for_log(record.requirement_ids),
            channel=decision.channel.value,
        )
        return ApprovalOutcome(record, result)

    @staticmethod
    def _approve_result(
        decision: HumanApproval, record: ApprovalRecord, approvable: frozenset[str]
    ) -> SpecApproveResult:
        if decision.decision == "decline":
            return SpecApproveResult(
                spec_id=decision.spec_id,
                status="DECLINED",
                approval_record_id=record.record_id,
                channel=decision.channel,
                next_actions=(),
            )
        full = set(decision.approved_requirement_ids) >= approvable
        return SpecApproveResult(
            spec_id=decision.spec_id,
            status="APPROVED" if full else "PARTIALLY_APPROVED",
            approved_requirements=listable(decision.approved_requirement_ids)[0],
            approval_record_id=record.record_id,
            channel=decision.channel,
            next_actions=(
                NextAction(
                    tool="boundary_spec_validate",
                    why="check the spec's status for the current task (approval freshness unverified)",
                ),
            ),
        )

    def _require_display_safe(
        self, decision: HumanApproval, items: Sequence[Item], task: TaskDigests, binding: str
    ) -> None:
        """AUTHORIZATION_REQUIRED when the text this decision approves cannot be shown unmasked.

        The text is the one :meth:`approval_request` renders for the decision's approved IDs (for
        a decline, which names none, every approvable item: fail closed). Supervisor ruling S1 (e):
        an MCP host form masks credential-like values, so a human answering it could approve
        material they never saw. Nothing is written; neither the error nor the event carries text
        or a masked rendition, only affected item IDs and a count of masked spans.
        """
        by_id = {item.item_id: item for item in items}
        scope = [by_id[rid] for rid in decision.approved_requirement_ids] or list(items)
        safety = display_safety(render_request_text(decision.spec_id, scope, task, binding), scope)
        if safety.safe:
            return
        self._refused(decision, "display_unsafe", masked_spans=safety.masked_spans)
        shown, withheld = listable(safety.affected_ids)
        raise BoundaryError(
            ErrorCode.AUTHORIZATION_REQUIRED,
            f"the approval text contains {safety.masked_spans} credential-like value(s), so an MCP approval form "
            "cannot show it exactly; nothing was recorded. A human must review the exact text in a terminal, or "
            "the value must be removed from the BoundarySpec and approval requested again" + withheld_note(withheld),
            fields=shown[:20],
            next_actions=_display_unsafe_actions(decision.spec_id),
        )

    @staticmethod
    def _refused(decision: HumanApproval, reason: str, *, masked_spans: int | None = None) -> None:
        emit(
            logging.WARNING,
            "spec.approval_refused",
            reason=reason,
            spec_id=decision.spec_id,
            channel=decision.channel.value,
            masked_spans=masked_spans,
        )

    def revoke(
        self,
        record_id: str,
        *,
        channel: ApprovalChannel | str,
        principal: Principal,
        client: ClientInfo | None = None,
    ) -> ApprovalRecord:
        """Revoke an approval by appending a revocation record (never by editing or deleting).

        The revocation must come from an enabled human channel (AUTHORIZATION_REQUIRED). The
        approval must exist (NOT_FOUND) and verify. Revocation is effective only while the store
        is not rolled back to a state before it (C-01; see ``docs/modules/BM-03.md``).
        """
        if str(getattr(channel, "value", channel)) not in {c.value for c in self._channels}:
            raise BoundaryError(ErrorCode.AUTHORIZATION_REQUIRED, "revocation must come from an enabled human channel")
        found = self._store.approvals.find(record_id) if record_id.startswith("apr_") else None
        if found is None:
            raise BoundaryError(ErrorCode.NOT_FOUND, "no approval record with this ID")
        approval = to_record(record_id, found)
        revocation = HumanApproval(
            spec_id=approval.spec_id,
            binding_digest=approval.binding_digest,
            decision="decline",
            channel=ApprovalChannel(str(getattr(channel, "value", channel))),
            principal=principal,
            client=client,
            decided_at=max(self._clock(), approval.decided_at),
        )
        revocation_id = record_id_for("rev", revocation, revokes=record_id)
        self._store.approvals.put(revocation, record_id=revocation_id)
        emit(logging.INFO, "spec.revoked", spec_id=approval.spec_id, record_id=revocation_id, revokes=record_id)
        return to_record(revocation_id, revocation)

    # -- drafting -----------------------------------------------------------------------------
    def draft(self, manifest: EnvironmentManifest, focus: Sequence[str] = (FOCUS_ALL,)) -> DraftSpec:
        """A deterministic draft for ``manifest`` (see :mod:`.draft`); never written into the repository.

        The draft bytes are kept in the store's content-addressed objects (the state directory),
        and the draft is never approved: its status is always DRAFT.
        """
        allowed = {"task", "reward", "isolation", "network", FOCUS_ALL}
        if not focus or any(f not in allowed for f in focus):
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "focus must name task, reward, isolation, network or all")
        text, result = build_draft(manifest, focus)
        stored = self._store.cas.put(text.encode("utf-8"))
        emit(logging.INFO, "spec.drafted", draft_spec_id=result.draft_spec_id, requirements=len(result.requirements))
        return DraftSpec(text, result, stored)
