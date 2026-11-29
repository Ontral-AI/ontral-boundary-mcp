"""``EngineAPI``: the one protocol every surface (MCP, CLI, Python API, tests) calls.

Request models mirror the MCP tool inputs and are closed (``extra="forbid"``) with size limits
on every string and list. No request model carries authority: approved roots, network
authorization, budget ceilings, model enablement and approval state come only from
``CallContext.authority`` and ``CallContext.roots``, which the composition root builds from the
user config file and command-line flags. ``CallContext`` is a plain frozen dataclass holding live
objects (cancel token, root scope); it is never parsed from request text.

Every ``EngineAPI`` method raises only :class:`~.errors.BoundaryError`.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import PurePath
from typing import Annotated, Any, Final, Literal, Protocol, Self, runtime_checkable

from pydantic import BaseModel, Field, StringConstraints, ValidationError, model_validator

from ._base import Digest, FrozenModel, NameStr, PathStr, RefStr, ShortStr, Text280, Text2000, UtcDatetime
from .enums import (
    TERMINAL_AUDIT_STATUSES,
    ApprovalChannel,
    AuditKind,
    AuditMode,
    AuditStatus,
    CheckFamily,
    ComponentClass,
    ConfirmationOutcome,
    ConfirmationPredicate,
    EvidenceLevel,
    IndependentOutcome,
    RedactionPolicy,
    SpecStatus,
    Surface,
)
from .errors import BoundaryError, ErrorCode, invalid_argument_from
from .ids import AuditId, EnvironmentId, FindingId, PacketId, SpecId, WitnessId
from .records import (
    AuditResult,
    Budget,
    ComponentDigest,
    ControlRecord,
    DiffResult,
    Limits,
    NextAction,
    Reproductions,
    ResourceUri,
    SubjectSummary,
    check_predicate_requirement_tie,
)

WAIT_MAX_S: Final = 110
ArgumentId = Annotated[str, StringConstraints(pattern=r"^[A-Za-z][A-Za-z0-9_.:-]{0,63}$", max_length=64)]
AdapterName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,31}$", max_length=32)]


# --------------------------------------------------------------------------------------------
# Call context (built by the surface from transport, settings and user config; never from text)
# --------------------------------------------------------------------------------------------
class Principal(FrozenModel):
    """Who is calling: the OS user locally, or the OAuth issuer and subject remotely."""

    kind: Literal["local", "remote"]
    subject: Annotated[str, StringConstraints(min_length=1, max_length=256)]
    issuer: Annotated[str, StringConstraints(max_length=512)] | None = None

    @model_validator(mode="after")
    def _remote_has_issuer(self) -> Self:
        if self.kind == "remote" and not self.issuer:
            raise ValueError("remote principals are identified by issuer and subject")
        return self


class ClientInfo(FrozenModel):
    """Host identity when known; recorded with approvals."""

    name: NameStr
    version: ShortStr | None = None


class AuthorityConfig(FrozenModel):
    """Authority derived only from the user config file and command-line flags.

    Requests can lower budgets below ``budget_defaults`` freely and raise them only up to
    ``budget_ceiling``. Nothing in a request, a repository file or model output can change
    any field here.
    """

    offline: bool = False
    build_network: Literal["allow", "deny"] = "allow"
    budget_defaults: dict[AuditMode, Budget] = Field(default_factory=dict)
    budget_ceiling: Budget = Field(default_factory=Budget)
    model_audit_enabled: bool = False
    model_provider: ShortStr | None = None
    model_consent: Literal["per_audit", "waived"] = "per_audit"
    approval_channels: tuple[ApprovalChannel, ...] = (ApprovalChannel.MCP_ELICITATION, ApprovalChannel.CLI_TTY)
    max_concurrency: Annotated[int, Field(ge=1, le=32)] = 2
    remote: bool = False


@runtime_checkable
class RootScopeRef(Protocol):
    """Opaque reference to the approved roots (implemented by BM-01's ``RootScope``)."""

    @property
    def roots(self) -> tuple[PurePath, ...]:
        """The approved root directories, already resolved and frozen."""
        ...


class CancelToken:
    """Thread-safe, idempotent cancellation flag shared by a call or an audit.

    ``cancel`` records the first reason only. ``wait`` blocks for at most ``timeout_s``.
    """

    __slots__ = ("_event", "_lock", "_reason")

    def __init__(self) -> None:
        self._event = threading.Event()
        self._lock = threading.Lock()
        self._reason: str | None = None

    def cancel(self, reason: str = "cancelled") -> None:
        with self._lock:
            if not self._event.is_set():
                self._reason = reason[:280]
                self._event.set()

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()

    @property
    def reason(self) -> str | None:
        return self._reason

    def wait(self, timeout_s: float) -> bool:
        """Wait up to ``timeout_s`` seconds (clamped to [0, 3600]); True when cancelled."""
        return self._event.wait(min(max(timeout_s, 0.0), 3600.0))

    def raise_if_cancelled(self) -> None:
        """Raise ``BoundaryError(AUDIT_CANCELLED)`` when the token has been cancelled."""
        if self._event.is_set():
            raise BoundaryError(ErrorCode.AUDIT_CANCELLED, self._reason or "cancelled")


@dataclass(frozen=True, slots=True)
class CallContext:
    """Everything an engine call may rely on besides its request model.

    ``deadline`` is an absolute ``time.monotonic()`` value or ``None``. ``surface`` records
    which surface made the call; it never grants authority.
    """

    principal: Principal
    roots: RootScopeRef
    authority: AuthorityConfig
    deadline: float | None = None
    cancel: CancelToken = field(default_factory=CancelToken)
    surface: Surface = Surface.API
    client: ClientInfo | None = None

    def remaining_s(self) -> float | None:
        """Seconds until the deadline (never negative), or ``None`` without a deadline."""
        if self.deadline is None:
            return None
        return max(0.0, self.deadline - time.monotonic())


# --------------------------------------------------------------------------------------------
# Requests (tool inputs). Plain objects: no root combinators; cross-field rules are validators.
# --------------------------------------------------------------------------------------------
class InspectRequest(FrozenModel):
    """Inspect an environment (read-only; never needs an execution backend)."""

    path: PathStr = Field(
        description="Path relative to an approved root (or absolute inside one). "
        "Paths outside approved roots return SCOPE_VIOLATION."
    )
    adapter: AdapterName = "auto"
    include_files: bool = False
    max_items: Annotated[int, Field(ge=1, le=500)] = 100


class SpecDraftRequest(FrozenModel):
    """Draft a non-authoritative BoundarySpec for an inspected environment."""

    environment_id: EnvironmentId
    focus: tuple[Literal["task", "reward", "isolation", "network", "all"], ...] = Field(
        default=("all",), min_length=1, max_length=5
    )


class SpecValidateRequest(FrozenModel):
    environment_id: EnvironmentId
    spec_path: PathStr = "boundary.spec.toml"


class SpecApproveRequest(FrozenModel):
    """Ask a human to approve requirements (the MCP tool; approval itself needs a human channel)."""

    spec_id: SpecId
    requirement_ids: tuple[ArgumentId, ...] | None = Field(default=None, max_length=200)


class AuditRequest(FrozenModel):
    """Start an audit. ``budget`` can only lower limits below the user-config ceilings."""

    environment_id: EnvironmentId
    spec_id: SpecId | None = None
    mode: AuditMode = AuditMode.QUICK
    checks: tuple[CheckFamily, ...] | None = Field(default=None, min_length=1, max_length=9)
    budget: Budget | None = None
    offline: bool = False
    wait_s: Annotated[int, Field(ge=0, le=WAIT_MAX_S)] = 25
    idempotency_key: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_.:-]{1,128}$", max_length=128)] | None = (
        None
    )

    @model_validator(mode="after")
    def _unique_checks(self) -> Self:
        if self.checks is not None and len(set(self.checks)) != len(self.checks):
            raise ValueError("checks must not repeat")
        return self


class StatusRequest(FrozenModel):
    audit_id: AuditId
    wait_s: Annotated[int, Field(ge=0, le=WAIT_MAX_S)] = 0


class CancelRequest(FrozenModel):
    audit_id: AuditId
    reason: Text280 | None = None


class ConfirmRequest(FrozenModel):
    """Confirm a finding or replay a witness. Exactly one of the three targets is required."""

    finding_id: FindingId | None = None
    witness_id: WitnessId | None = None
    witness_path: PathStr | None = None
    reproductions: Annotated[int, Field(ge=1, le=10)] = 3
    include_controls: bool = True
    wait_s: Annotated[int, Field(ge=0, le=WAIT_MAX_S)] = 25

    @model_validator(mode="after")
    def _exactly_one_target(self) -> Self:
        given = [x for x in (self.finding_id, self.witness_id, self.witness_path) if x is not None]
        if len(given) != 1:
            raise ValueError("provide exactly one of finding_id, witness_id or witness_path")
        return self


class DiffBaseRef(FrozenModel):
    environment_id: EnvironmentId | None = None
    audit_id: AuditId | None = None
    packet_path: PathStr | None = None

    @model_validator(mode="after")
    def _exactly_one(self) -> Self:
        given = [x for x in (self.environment_id, self.audit_id, self.packet_path) if x is not None]
        if len(given) != 1:
            raise ValueError("base needs exactly one of environment_id, audit_id or packet_path")
        return self


class DiffRequest(FrozenModel):
    base: DiffBaseRef
    target_path: PathStr | None = None
    target_environment_id: EnvironmentId | None = None

    @model_validator(mode="after")
    def _at_most_one_target(self) -> Self:
        if self.target_path is not None and self.target_environment_id is not None:
            raise ValueError("give at most one of target_path or target_environment_id")
        return self


class EvidenceRequest(FrozenModel):
    audit_id: AuditId
    formats: tuple[Literal["json", "markdown", "html"], ...] = Field(
        default=("json", "markdown"), min_length=1, max_length=3
    )
    redaction: RedactionPolicy = RedactionPolicy.DEFAULT
    output_dir: PathStr | None = None
    sign: bool = False

    @model_validator(mode="after")
    def _unique_formats(self) -> Self:
        if len(set(self.formats)) != len(self.formats):
            raise ValueError("formats must not repeat")
        return self


class VerifyRequest(FrozenModel):
    """Verify a packet or witness. Exactly one target is required."""

    packet_path: PathStr | None = None
    packet_id: PacketId | None = None
    witness_path: PathStr | None = None
    check_environment: bool = False

    @model_validator(mode="after")
    def _exactly_one_target(self) -> Self:
        given = [x for x in (self.packet_path, self.packet_id, self.witness_path) if x is not None]
        if len(given) != 1:
            raise ValueError("provide exactly one of packet_path, packet_id or witness_path")
        return self


class GetRequest(FrozenModel):
    id: Annotated[str, StringConstraints(min_length=1, max_length=64)]
    section: ShortStr | None = None
    cursor: RefStr | None = None
    max_bytes: Annotated[int, Field(ge=1024, le=200_000)] = 16000


# --------------------------------------------------------------------------------------------
# Results
# --------------------------------------------------------------------------------------------
class SpecPresence(FrozenModel):
    found: bool
    path: PathStr | None = None
    spec_id: SpecId | None = None
    status: SpecStatus


class InspectResult(FrozenModel):
    environment_id: EnvironmentId
    subject: SubjectSummary
    components: dict[ComponentClass, ComponentDigest] | None = None
    capabilities: dict[ShortStr, bool] | None = None
    known_unknowns: tuple[Text280, ...] = Field(max_length=200)
    spec: SpecPresence
    next_actions: tuple[NextAction, ...] = Field(max_length=5)
    resources: tuple[ResourceUri, ...] = Field(default=(), max_length=10)


class DraftRequirement(FrozenModel):
    id: ArgumentId
    statement: Text2000
    source: RefStr | None = None
    suggested_oracle: RefStr | None = None
    needs_human_decision: bool


class SpecDraftResult(FrozenModel):
    """A draft is never authoritative: its status is always DRAFT."""

    draft_spec_id: SpecId
    status: Literal[SpecStatus.DRAFT]
    requirements: tuple[DraftRequirement, ...] = Field(max_length=200)
    open_questions: tuple[Text280, ...] = Field(default=(), max_length=50)
    suggested_path: PathStr | None = None
    next_actions: tuple[NextAction, ...] = Field(max_length=5)
    resources: tuple[ResourceUri, ...] = Field(default=(), max_length=10)


class SpecIssue(FrozenModel):
    code: ShortStr
    severity: Literal["ERROR", "WARNING", "INFO"]
    location: RefStr | None = None
    message: Text280


class OracleCoverage(FrozenModel):
    requirement_id: ArgumentId
    oracle: RefStr | None = None
    status: Literal["AVAILABLE", "NO_INDEPENDENT_ORACLE", "UNSUPPORTED"]


class ApprovalSummary(FrozenModel):
    approval_record_id: RefStr
    channel: ApprovalChannel
    approved_at: UtcDatetime
    approved_requirements: tuple[ArgumentId, ...] = Field(max_length=200)


class SpecValidateResult(FrozenModel):
    spec_id: SpecId
    status: SpecStatus
    issues: tuple[SpecIssue, ...] = Field(max_length=500)
    oracle_coverage: tuple[OracleCoverage, ...] = Field(max_length=200)
    approval: ApprovalSummary | None = None
    next_actions: tuple[NextAction, ...] = Field(max_length=5)
    resources: tuple[ResourceUri, ...] = Field(default=(), max_length=10)


class ApprovalItem(FrozenModel):
    requirement_id: ArgumentId
    statement: Text2000
    oracle: Text280 | None = None


class ApprovalRequest(FrozenModel):
    """Exactly what a human must see, plus the digest that binds an approval to it.

    ``binding_digest`` covers the spec ID, the requirement texts shown and the TASK_DEFINITION
    (and INSTRUCTION) digests; an approval for any other digest is rejected.
    """

    spec_id: SpecId
    requirement_ids: tuple[ArgumentId, ...] = Field(min_length=1, max_length=200)
    items: tuple[ApprovalItem, ...] = Field(min_length=1, max_length=200)
    text: Annotated[str, StringConstraints(min_length=1, max_length=100_000)]
    binding_digest: Digest
    task_definition_digest: Digest
    instruction_digest: Digest | None = None
    expires_at: UtcDatetime | None = None


class HumanApproval(FrozenModel):
    """A decision produced by a human-facing channel (MCP elicitation or CLI TTY), never a model."""

    spec_id: SpecId
    binding_digest: Digest
    decision: Literal["approve", "decline"]
    approved_requirement_ids: tuple[ArgumentId, ...] = Field(default=(), max_length=200)
    channel: ApprovalChannel
    principal: Principal
    client: ClientInfo | None = None
    decided_at: UtcDatetime

    @model_validator(mode="after")
    def _decision_matches_ids(self) -> Self:
        if self.decision == "approve" and not self.approved_requirement_ids:
            raise ValueError("an approval names the requirements it approves")
        if self.decision == "decline" and self.approved_requirement_ids:
            raise ValueError("a decline approves no requirements")
        return self


class SpecApproveResult(FrozenModel):
    spec_id: SpecId
    status: Literal["APPROVED", "DECLINED", "PARTIALLY_APPROVED"]
    approved_requirements: tuple[ArgumentId, ...] = Field(default=(), max_length=200)
    approval_record_id: RefStr | None = None
    channel: ApprovalChannel | None = None
    next_actions: tuple[NextAction, ...] = Field(max_length=5)


class AuditHandle(FrozenModel):
    """Returned quickly by ``audit_start``/``confirm_start``; ``created`` is False on idempotent reuse."""

    audit_id: AuditId
    kind: AuditKind
    status: AuditStatus
    created: bool
    poll_after_ms: Annotated[int, Field(ge=500, le=60000)] = 2000


class CancelCleanup(FrozenModel):
    containers_removed: Annotated[int, Field(ge=0)] | None = None
    workspaces_removed: Annotated[int, Field(ge=0)] | None = None
    residual: tuple[RefStr, ...] = Field(default=(), max_length=100)


class CancelResult(FrozenModel):
    audit_id: AuditId
    status: Literal["CANCELLED", "CANCEL_REQUESTED", "ALREADY_TERMINAL"]
    cleanup: CancelCleanup | None = None
    partial_evidence_retained: bool | None = None
    next_actions: tuple[NextAction, ...] = Field(max_length=5)


ConfirmStatus = Literal[AuditStatus.RUNNING, AuditStatus.COMPLETED, AuditStatus.CANCELLED, AuditStatus.INCOMPLETE]
_CONFIRM_STATUS: Final[Mapping[AuditStatus, ConfirmStatus]] = {
    AuditStatus.CREATED: AuditStatus.RUNNING,
    AuditStatus.QUEUED: AuditStatus.RUNNING,
    AuditStatus.RUNNING: AuditStatus.RUNNING,
    AuditStatus.COMPLETED: AuditStatus.COMPLETED,
    AuditStatus.INCOMPLETE: AuditStatus.INCOMPLETE,
    AuditStatus.CANCELLED: AuditStatus.CANCELLED,
    AuditStatus.FAILED: AuditStatus.INCOMPLETE,
}


class ConfirmResult(FrozenModel):
    """Result of ``boundary_confirm`` (derived from a confirmation ``AuditResult``).

    ``predicate`` is the confirmation summary's (absent means ``REQUIREMENT_VIOLATED``, rules 3-5). The
    same tie as ``ConfirmationSummary`` holds: a CONFIRMED result whose requirement check is SATISFIED
    names ``GRADER_FALSE_NEGATIVE``, and a CONFIRMED ``GRADER_FALSE_NEGATIVE`` result has requirement
    check SATISFIED.
    """

    confirmation_id: RefStr | None = None
    audit_id: AuditId | None = None
    status: ConfirmStatus
    outcome: ConfirmationOutcome | None = None
    evidence_level: EvidenceLevel | None = None
    reproductions: Reproductions | None = None
    controls: tuple[ControlRecord, ...] = Field(default=(), max_length=20)
    requirement_check: IndependentOutcome | None = None
    witness_id: WitnessId | None = None
    limits: Limits
    poll_after_ms: Annotated[int, Field(ge=500, le=60000)] | None = None
    next_actions: tuple[NextAction, ...] = Field(max_length=5)
    resources: tuple[ResourceUri, ...] = Field(default=(), max_length=10)
    predicate: ConfirmationPredicate | None = None

    @model_validator(mode="after")
    def _outcome_only_when_done(self) -> Self:
        if self.status is AuditStatus.RUNNING and self.poll_after_ms is None:
            raise ValueError("a running confirmation must carry poll_after_ms")
        if self.outcome is ConfirmationOutcome.CONFIRMED and self.status is not AuditStatus.COMPLETED:
            raise ValueError("CONFIRMED is reported only for a completed confirmation")
        check_predicate_requirement_tie(self.outcome, self.requirement_check, self.predicate, what="result")
        return self


class ExportedFile(FrozenModel):
    format: ShortStr
    path: PathStr
    sha256: Digest
    bytes: Annotated[int, Field(ge=0)] | None = None


class EvidenceCompleteness(FrozenModel):
    status: Literal["COMPLETE", "INCOMPLETE"]
    missing: tuple[Text280, ...] = Field(default=(), max_length=200)


class EvidenceBuildResult(FrozenModel):
    packet_id: PacketId
    content_digest: Digest
    files: tuple[ExportedFile, ...] = Field(max_length=20)
    completeness: EvidenceCompleteness
    signed: bool = False
    next_actions: tuple[NextAction, ...] = Field(max_length=5)
    resources: tuple[ResourceUri, ...] = Field(default=(), max_length=10)


class VerifyCheck(FrozenModel):
    check: ShortStr
    result: Literal["PASS", "FAIL", "NOT_CHECKED"]
    detail: Text280 | None = None


class VerifyResult(FrozenModel):
    """``verified`` is true only when no check failed and at least one check passed."""

    verified: bool
    checks: tuple[VerifyCheck, ...] = Field(max_length=50)
    environment_match: Literal["MATCH", "MISMATCH", "NOT_CHECKED"] | None = None
    signature: Literal["VALID", "INVALID", "ABSENT", "UNTRUSTED_KEY"]
    limits: Limits | None = None
    next_actions: tuple[NextAction, ...] = Field(max_length=5)

    @model_validator(mode="after")
    def _verified_needs_evidence(self) -> Self:
        if self.verified:
            if any(c.result == "FAIL" for c in self.checks) or not any(c.result == "PASS" for c in self.checks):
                raise ValueError("verified requires at least one passing check and no failing check")
            if self.signature in ("INVALID", "UNTRUSTED_KEY") or self.environment_match == "MISMATCH":
                raise ValueError("verified cannot hold with an invalid signature or an environment mismatch")
        return self


class GetResult(FrozenModel):
    id: Annotated[str, StringConstraints(max_length=64)]
    kind: Literal["environment", "spec", "audit", "finding", "witness", "evidence", "diff"]
    section: ShortStr | None = None
    content: Any
    next_cursor: RefStr | None
    truncated: bool
    resource_uri: ResourceUri | None = None


class ResourceContent(FrozenModel):
    """Content of a ``boundary://`` resource: canonical JSON or Markdown text."""

    uri: ResourceUri
    mime_type: Literal["application/json", "text/markdown"]
    text: Annotated[str, StringConstraints(max_length=10_000_000)]
    ttl_ms: Annotated[int, Field(ge=0)] | None = None
    cache_scope: Literal["private", "public"] = "private"


# --------------------------------------------------------------------------------------------
# The protocol
# --------------------------------------------------------------------------------------------
@runtime_checkable
class EngineAPI(Protocol):
    """Operations shared by every surface. Each raises only ``BoundaryError``."""

    def inspect(self, req: InspectRequest, ctx: CallContext) -> InspectResult:
        """Read-only inspection; never needs an execution backend."""
        ...

    def spec_draft(self, req: SpecDraftRequest, ctx: CallContext) -> SpecDraftResult:
        """Draft requirements; drafts are never authoritative."""
        ...

    def spec_validate(self, req: SpecValidateRequest, ctx: CallContext) -> SpecValidateResult:
        """Validate a spec and report status, issues and oracle coverage."""
        ...

    def spec_approval_request(
        self, spec_id: SpecId, requirement_ids: Sequence[str] | None, ctx: CallContext
    ) -> ApprovalRequest:
        """Return the exact text a human must see and the binding digest."""
        ...

    def spec_approve(self, approval: HumanApproval, ctx: CallContext) -> SpecApproveResult:
        """Record approval only for the digest the human saw (otherwise CONFLICT or INVALID_SPEC)."""
        ...

    def audit_start(self, req: AuditRequest, ctx: CallContext) -> AuditHandle:
        """Return quickly with ``audit_id``; honors ``idempotency_key``."""
        ...

    def audit_wait(self, audit_id: AuditId, wait_s: float, ctx: CallContext) -> AuditResult:
        """Wait up to ``wait_s``; waiting never cancels and a timeout returns RUNNING with poll_after_ms."""
        ...

    def audit_status(self, audit_id: AuditId, ctx: CallContext) -> AuditResult:
        """Current result without waiting and without side effects."""
        ...

    def cancel(self, audit_id: AuditId, reason: str | None, ctx: CallContext) -> CancelResult:
        """Idempotent cancellation; partial evidence is retained and never becomes PASS."""
        ...

    def confirm_start(self, req: ConfirmRequest, ctx: CallContext) -> AuditHandle:
        """Start a confirmation run (an audit of kind ``confirmation``)."""
        ...

    def diff(self, req: DiffRequest, ctx: CallContext) -> DiffResult:
        """Decide which evidence a change invalidates; runs nothing."""
        ...

    def evidence_build(self, req: EvidenceRequest, ctx: CallContext) -> EvidenceBuildResult:
        """Write a Boundary Evidence Format v1 packet and reports."""
        ...

    def verify(self, req: VerifyRequest, ctx: CallContext) -> VerifyResult:
        """Verify a packet or witness (integrity and, optionally, environment match)."""
        ...

    def get(self, req: GetRequest, ctx: CallContext) -> GetResult:
        """Paged reader for hosts that cannot read resources."""
        ...

    def read_resource(self, uri: str, ctx: CallContext) -> ResourceContent:
        """Resolve a ``boundary://`` URI for the calling principal (foreign IDs are NOT_FOUND)."""
        ...


ENGINE_METHODS: Final[tuple[str, ...]] = (
    "inspect",
    "spec_draft",
    "spec_validate",
    "spec_approval_request",
    "spec_approve",
    "audit_start",
    "audit_wait",
    "audit_status",
    "cancel",
    "confirm_start",
    "diff",
    "evidence_build",
    "verify",
    "get",
    "read_resource",
)

TOOL_MODELS: Final[Mapping[str, tuple[type[BaseModel], type[BaseModel]]]] = {
    "boundary_inspect": (InspectRequest, InspectResult),
    "boundary_spec_draft": (SpecDraftRequest, SpecDraftResult),
    "boundary_spec_validate": (SpecValidateRequest, SpecValidateResult),
    "boundary_spec_approve": (SpecApproveRequest, SpecApproveResult),
    "boundary_audit": (AuditRequest, AuditResult),
    "boundary_status": (StatusRequest, AuditResult),
    "boundary_cancel": (CancelRequest, CancelResult),
    "boundary_confirm": (ConfirmRequest, ConfirmResult),
    "boundary_diff": (DiffRequest, DiffResult),
    "boundary_evidence": (EvidenceRequest, EvidenceBuildResult),
    "boundary_verify": (VerifyRequest, VerifyResult),
    "boundary_get": (GetRequest, GetResult),
}
"""Tool name -> (input model, success-result model). Schemas in ``schemas/tools/`` derive from it."""


def parse_tool_arguments(tool: str, arguments: Mapping[str, Any] | None) -> BaseModel:
    """Validate raw tool arguments into the tool's request model.

    Raises ``BoundaryError(INVALID_ARGUMENT)`` listing unknown fields and invalid values (never
    echoing them) and ``BoundaryError(NOT_FOUND)`` for an unknown tool. Surfaces call this
    before the engine, so invalid requests never reach it.
    """
    models = TOOL_MODELS.get(tool)
    if models is None:
        raise BoundaryError(ErrorCode.NOT_FOUND, "unknown tool")
    try:
        return models[0].model_validate(dict(arguments or {}))
    except ValidationError as exc:
        raise invalid_argument_from(exc, what=f"{tool} arguments") from None


def to_tool_payload(outcome: BaseModel | BoundaryError) -> dict[str, Any]:
    """Structured tool content: the result in JSON mode, or ``{"error": {...}}``."""
    if isinstance(outcome, BoundaryError):
        return outcome.to_payload()
    data: dict[str, Any] = outcome.model_dump(mode="json")
    return data


def confirm_result_from(audit: AuditResult) -> ConfirmResult:
    """Map a confirmation ``AuditResult`` to the ``boundary_confirm`` result shape.

    Raises ``BoundaryError(INVALID_ARGUMENT)`` if ``audit`` is not a confirmation run.
    """
    if audit.kind is not AuditKind.CONFIRMATION:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "the audit is not a confirmation run")
    status = _CONFIRM_STATUS[audit.status]
    summary = audit.confirmation
    return ConfirmResult(
        confirmation_id=summary.confirmation_id if summary else None,
        audit_id=audit.audit_id,
        status=status,
        outcome=summary.outcome if summary and audit.status in TERMINAL_AUDIT_STATUSES else None,
        evidence_level=summary.evidence_level if summary else None,
        reproductions=summary.reproductions if summary else None,
        controls=summary.controls if summary else (),
        requirement_check=summary.requirement_check if summary else None,
        witness_id=summary.witness_id if summary else None,
        limits=audit.limits,
        poll_after_ms=audit.poll_after_ms if status is AuditStatus.RUNNING else None,
        next_actions=audit.next_actions,
        resources=audit.resources,
        predicate=summary.predicate if summary else None,
    )


__all__ = [
    "ENGINE_METHODS",
    "TOOL_MODELS",
    "WAIT_MAX_S",
    "ApprovalItem",
    "ApprovalRequest",
    "ApprovalSummary",
    "AuditHandle",
    "AuditRequest",
    "AuthorityConfig",
    "CallContext",
    "CancelCleanup",
    "CancelRequest",
    "CancelResult",
    "CancelToken",
    "ClientInfo",
    "ConfirmRequest",
    "ConfirmResult",
    "DiffBaseRef",
    "DiffRequest",
    "DraftRequirement",
    "EngineAPI",
    "EvidenceBuildResult",
    "EvidenceCompleteness",
    "EvidenceRequest",
    "ExportedFile",
    "GetRequest",
    "GetResult",
    "HumanApproval",
    "InspectRequest",
    "InspectResult",
    "OracleCoverage",
    "Principal",
    "ResourceContent",
    "RootScopeRef",
    "SpecApproveRequest",
    "SpecApproveResult",
    "SpecDraftRequest",
    "SpecDraftResult",
    "SpecIssue",
    "SpecPresence",
    "SpecValidateRequest",
    "SpecValidateResult",
    "StatusRequest",
    "VerifyCheck",
    "VerifyRequest",
    "VerifyResult",
    "confirm_result_from",
    "parse_tool_arguments",
    "to_tool_payload",
]
