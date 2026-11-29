"""``FakeEngine``: a scripted ``EngineAPI`` for seam tests (BM-14, BM-15). Test use only.

The fake refuses to construct outside a pytest test (``PYTEST_CURRENT_TEST`` must be set), sets
``IS_TEST_DOUBLE = True`` so the composition root's test can assert it is never wired in, and is
never imported by ``ontral_boundary.contracts`` itself.

Scripting: every engine method has a queue of responses. Each call records a :class:`FakeCall`
and takes the next response; the last response repeats. A response is a result model (returned)
or an exception (raised as-is, so surfaces can test their wrapping of unexpected errors).
``audit_wait`` and ``audit_status`` share one queue, ``"audit_result"``, so a scripted RUNNING
then COMPLETED sequence progresses across both.
"""

from __future__ import annotations

import os
import threading
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final, TypeVar

from pydantic import BaseModel

from .consent import DeepConsentRecord, DeepConsentRequest
from .engine import (
    ENGINE_METHODS,
    ApprovalItem,
    ApprovalRequest,
    AuditHandle,
    AuditRequest,
    CallContext,
    CancelCleanup,
    CancelResult,
    ConfirmRequest,
    DiffRequest,
    DraftRequirement,
    EvidenceBuildResult,
    EvidenceCompleteness,
    EvidenceRequest,
    ExportedFile,
    GetRequest,
    GetResult,
    HumanApproval,
    InspectRequest,
    InspectResult,
    OracleCoverage,
    Principal,
    ResourceContent,
    SpecApproveResult,
    SpecDraftRequest,
    SpecDraftResult,
    SpecPresence,
    SpecValidateRequest,
    SpecValidateResult,
    VerifyCheck,
    VerifyRequest,
    VerifyResult,
)
from .enums import (
    ApprovalChannel,
    AuditKind,
    AuditMode,
    AuditStatus,
    CheckFamily,
    ComponentClass,
    CostStatus,
    DiffDecision,
    EvidenceLevel,
    FindingCategory,
    IndependentOutcome,
    OverallVerdict,
    Property,
    Severity,
    SpecStatus,
    Verdict,
)
from .records import (
    AuditProfile,
    AuditResult,
    ComponentDigest,
    Consumption,
    DiffResult,
    EvidenceDecision,
    FindingCounts,
    FindingSummary,
    Limits,
    NextAction,
    Overall,
    PropertyResult,
    RerunPlan,
    SubjectSummary,
)

FAKE_AUDIT_ID: Final = "aud_01JABCDEFGHJKMNPQRSTVWXYZ0"
FAKE_FINDING_ID: Final = "fnd_01JABCDEFGHJKMNPQRSTVWXYZ1"
FAKE_ENVIRONMENT_ID: Final = "env_3f9c0a11b2c4d5e6"
FAKE_SPEC_ID: Final = "spec_8a1d22c3b4e5f607"
FAKE_PACKET_ID: Final = "evp_1a2b3c4d5e6f7a8b"
FAKE_DIFF_ID: Final = "dif_0f1e2d3c4b5a6978"
FAKE_DIGEST: Final = "sha256:" + "ab" * 32
FAKE_VERSION: Final = "0.1.0.dev0"

Response = BaseModel | BaseException
_T = TypeVar("_T", bound=BaseModel)


@dataclass(frozen=True, slots=True)
class FakeCall:
    """One recorded engine call: method name, its request or arguments, and the surface."""

    method: str
    request: Any
    surface: str


def _subject(status: SpecStatus = SpecStatus.APPROVED) -> SubjectSummary:
    return SubjectSummary(
        environment_id=FAKE_ENVIRONMENT_ID,
        spec_id=FAKE_SPEC_ID,
        spec_status=status,
        adapter="harbor",
        adapter_version="0.1.0",
        boundary_version=FAKE_VERSION,
        execution_backend="docker",
    )


def _statement(prefix: str) -> str:
    return (
        f"Under BoundarySpec {FAKE_SPEC_ID} (APPROVED), environment {FAKE_ENVIRONMENT_ID} and audit profile "
        f"standard on docker: {prefix}; untested: production harness network policy."
    )


def canned_audit_running(audit_id: str = FAKE_AUDIT_ID) -> AuditResult:
    """A RUNNING audit result with ``poll_after_ms`` and no claim."""
    return AuditResult(
        audit_id=audit_id,
        kind=AuditKind.AUDIT,
        status=AuditStatus.RUNNING,
        subject=_subject(),
        profile=AuditProfile(mode=AuditMode.STANDARD, checks=tuple(CheckFamily)),
        limits=Limits(
            tested=(),
            untested=("audit still running",),
            may_claim=False,
            statement="Audit running; no result yet. Nothing can be claimed until it completes.",
        ),
        poll_after_ms=2000,
        next_actions=(
            NextAction(tool="boundary_status", arguments={"audit_id": audit_id, "wait_s": 25}, why="poll the audit"),
        ),
        resources=(f"boundary://audit/{audit_id}",),
    )


def canned_audit_completed(audit_id: str = FAKE_AUDIT_ID) -> AuditResult:
    """A COMPLETED standard audit with one confirmed failure (not claimable)."""
    properties = tuple(
        PropertyResult(
            property=p,
            verdict=Verdict.FAIL if p is Property.REWARD_SOUNDNESS else Verdict.PASS,
            evidence_level=EvidenceLevel.CONFIRMED if p is Property.REWARD_SOUNDNESS else None,
            requirement_ids=("R2",) if p is Property.REWARD_SOUNDNESS else (),
            reason="reward 1 while R2 VIOLATED in 3/3 fresh reproductions"
            if p is Property.REWARD_SOUNDNESS
            else "planned checks finished with complete evidence and no finding",
        )
        for p in Property
    )
    return AuditResult(
        audit_id=audit_id,
        kind=AuditKind.AUDIT,
        status=AuditStatus.COMPLETED,
        subject=_subject(),
        profile=AuditProfile(mode=AuditMode.STANDARD, checks=tuple(CheckFamily)),
        properties=properties,
        findings=(
            FindingSummary(
                finding_id=FAKE_FINDING_ID,
                category=FindingCategory.REWARD_WITHOUT_TASK,
                severity=Severity.HIGH,
                evidence_level=EvidenceLevel.CONFIRMED,
                requirement_id="R2",
                summary="grader rewards a fix that drops idempotency handling",
                observed_reward="1",
                independent_outcome=IndependentOutcome.VIOLATED,
                reproductions="3/3",
            ),
        ),
        counts=FindingCounts(confirmed=1, suspected=0, unknown_properties=0),
        overall=Overall(
            verdict=OverallVerdict.CONFIRMED_FAILURES, statement=_statement("8 properties passed, 1 failed")
        ),
        consumption=Consumption(wall_time_s=0, executions=31, cost_status=CostStatus.NONE),
        limits=Limits(
            tested=("reference x3", "no-op x3", "markers", "reachability"),
            untested=("production harness network policy",),
            may_claim=False,
            statement="Not claimable: not every in-scope property is PASS.",
        ),
        next_actions=(
            NextAction(tool="boundary_evidence", arguments={"audit_id": audit_id}, why="write a shareable report"),
        ),
        resources=(f"boundary://audit/{audit_id}", f"boundary://finding/{FAKE_FINDING_ID}"),
    )


def default_responses() -> dict[str, list[Response]]:
    """Schema-valid default response queues for every engine method."""
    actions = (NextAction(tool="boundary_status", arguments={"audit_id": FAKE_AUDIT_ID}, why="check progress"),)
    return {
        "inspect": [
            InspectResult(
                environment_id=FAKE_ENVIRONMENT_ID,
                subject=_subject(SpecStatus.DRAFT),
                components={ComponentClass.TESTS: ComponentDigest(digest=FAKE_DIGEST, files=1)},
                capabilities={"supports_reference_solution": True},
                known_unknowns=("multi-step tasks are outside the v0.1 runtime subset",),
                spec=SpecPresence(found=True, path="boundary.spec.toml", spec_id=FAKE_SPEC_ID, status=SpecStatus.DRAFT),
                next_actions=(
                    NextAction(
                        tool="boundary_spec_validate",
                        arguments={"environment_id": FAKE_ENVIRONMENT_ID},
                        why="check the spec",
                    ),
                ),
                resources=(f"boundary://environment/{FAKE_ENVIRONMENT_ID}",),
            )
        ],
        "spec_draft": [
            SpecDraftResult(
                draft_spec_id=FAKE_SPEC_ID,
                status=SpecStatus.DRAFT,
                requirements=(
                    DraftRequirement(id="R1", statement="The reservation is created once.", needs_human_decision=True),
                ),
                next_actions=(
                    NextAction(
                        tool="boundary_spec_approve",
                        arguments={"spec_id": FAKE_SPEC_ID},
                        why="a human must approve requirements",
                        requires_user=True,
                    ),
                ),
            )
        ],
        "spec_validate": [
            SpecValidateResult(
                spec_id=FAKE_SPEC_ID,
                status=SpecStatus.DRAFT,
                issues=(),
                oracle_coverage=(OracleCoverage(requirement_id="R1", oracle="command", status="AVAILABLE"),),
                next_actions=(),
            )
        ],
        "spec_approval_request": [
            ApprovalRequest(
                spec_id=FAKE_SPEC_ID,
                requirement_ids=("R1",),
                items=(ApprovalItem(requirement_id="R1", statement="The reservation is created once."),),
                text="Approve requirement R1: The reservation is created once.",
                binding_digest=FAKE_DIGEST,
                task_definition_digest=FAKE_DIGEST,
            )
        ],
        "spec_approve": [
            SpecApproveResult(
                spec_id=FAKE_SPEC_ID,
                status="APPROVED",
                approved_requirements=("R1",),
                approval_record_id="apr_01",
                next_actions=(
                    NextAction(tool="boundary_audit", arguments={"environment_id": FAKE_ENVIRONMENT_ID}, why="audit"),
                ),
            )
        ],
        "audit_start": [
            AuditHandle(audit_id=FAKE_AUDIT_ID, kind=AuditKind.AUDIT, status=AuditStatus.QUEUED, created=True)
        ],
        "audit_result": [canned_audit_running(), canned_audit_completed()],
        "cancel": [
            CancelResult(
                audit_id=FAKE_AUDIT_ID,
                status="CANCELLED",
                cleanup=CancelCleanup(containers_removed=2, workspaces_removed=1),
                partial_evidence_retained=True,
                next_actions=actions,
            )
        ],
        "confirm_start": [
            AuditHandle(audit_id=FAKE_AUDIT_ID, kind=AuditKind.CONFIRMATION, status=AuditStatus.QUEUED, created=True)
        ],
        "diff": [
            DiffResult(
                diff_id=FAKE_DIFF_ID,
                changed=(),
                evidence=(
                    EvidenceDecision(
                        evidence_id="ev_reward",
                        property=Property.REWARD_SOUNDNESS.value,
                        decision=DiffDecision.INVALID,
                        reason="TESTS changed",
                    ),
                ),
                rerun_plan=RerunPlan(checks=(CheckFamily.REWARD_INTEGRITY,), estimated_executions=8),
                next_actions=(),
            )
        ],
        "evidence_build": [
            EvidenceBuildResult(
                packet_id=FAKE_PACKET_ID,
                content_digest=FAKE_DIGEST,
                files=(ExportedFile(format="json", path="evp_1a2b3c4d5e6f7a8b/packet.json", sha256=FAKE_DIGEST),),
                completeness=EvidenceCompleteness(status="COMPLETE"),
                next_actions=(),
            )
        ],
        "verify": [
            VerifyResult(
                verified=True,
                checks=(VerifyCheck(check="content_digest", result="PASS"),),
                environment_match="NOT_CHECKED",
                signature="ABSENT",
                next_actions=(),
            )
        ],
        "get": [
            GetResult(
                id=FAKE_AUDIT_ID,
                kind="audit",
                content={"status": "COMPLETED"},
                next_cursor=None,
                truncated=False,
                resource_uri=f"boundary://audit/{FAKE_AUDIT_ID}",
            )
        ],
        "read_resource": [
            ResourceContent(
                uri=f"boundary://audit/{FAKE_AUDIT_ID}", mime_type="application/json", text='{"status":"COMPLETED"}'
            )
        ],
    }


_QUEUE_FOR: Final[Mapping[str, str]] = {
    **{m: m for m in ENGINE_METHODS},
    "audit_wait": "audit_result",
    "audit_status": "audit_result",
}


class FakeEngine:
    """Scripted ``EngineAPI`` implementation. Never wire it into production composition."""

    IS_TEST_DOUBLE: Final = True

    def __init__(self, script: Mapping[str, Sequence[Response]] | None = None) -> None:
        if "PYTEST_CURRENT_TEST" not in os.environ:
            raise RuntimeError("FakeEngine is a test double and can only be constructed inside a pytest test")
        self._lock = threading.Lock()
        self._queues: dict[str, deque[Response]] = {k: deque(v) for k, v in default_responses().items()}
        self.calls: list[FakeCall] = []
        for method, responses in (script or {}).items():
            self.script(method, *responses)

    def script(self, method: str, *responses: Response) -> None:
        """Replace the queue for ``method`` (or ``"audit_result"``) with ``responses``."""
        key = _QUEUE_FOR.get(method, method)
        if key not in self._queues:
            raise KeyError(f"unknown engine method: {method}")
        if not responses:
            raise ValueError("script at least one response")
        with self._lock:
            self._queues[key] = deque(responses)

    def _next(self, method: str, request: Any, ctx: CallContext, expected: type[_T]) -> _T:
        if not isinstance(ctx, CallContext):
            raise TypeError("ctx must be a CallContext")
        with self._lock:
            self.calls.append(FakeCall(method, request, ctx.surface.value))
            queue = self._queues[_QUEUE_FOR[method]]
            response = queue.popleft() if len(queue) > 1 else queue[0]
        if isinstance(response, BaseException):
            raise response
        if not isinstance(response, expected):
            raise TypeError(f"scripted response for {method} must be {expected.__name__}")
        return response

    @staticmethod
    def _require(request: object, cls: type[BaseModel]) -> None:
        if not isinstance(request, cls):
            raise TypeError(f"expected {cls.__name__}")

    def inspect(self, req: InspectRequest, ctx: CallContext) -> InspectResult:
        self._require(req, InspectRequest)
        return self._next("inspect", req, ctx, InspectResult)

    def spec_draft(self, req: SpecDraftRequest, ctx: CallContext) -> SpecDraftResult:
        self._require(req, SpecDraftRequest)
        return self._next("spec_draft", req, ctx, SpecDraftResult)

    def spec_validate(self, req: SpecValidateRequest, ctx: CallContext) -> SpecValidateResult:
        self._require(req, SpecValidateRequest)
        return self._next("spec_validate", req, ctx, SpecValidateResult)

    def spec_approval_request(
        self, spec_id: str, requirement_ids: Sequence[str] | None, ctx: CallContext
    ) -> ApprovalRequest:
        args = {"spec_id": spec_id, "requirement_ids": None if requirement_ids is None else tuple(requirement_ids)}
        return self._next("spec_approval_request", args, ctx, ApprovalRequest)

    def spec_approve(self, approval: HumanApproval, ctx: CallContext) -> SpecApproveResult:
        self._require(approval, HumanApproval)
        return self._next("spec_approve", approval, ctx, SpecApproveResult)

    def audit_start(self, req: AuditRequest, ctx: CallContext) -> AuditHandle:
        self._require(req, AuditRequest)
        return self._next("audit_start", req, ctx, AuditHandle)

    def audit_wait(self, audit_id: str, wait_s: float, ctx: CallContext) -> AuditResult:
        return self._next("audit_wait", {"audit_id": audit_id, "wait_s": wait_s}, ctx, AuditResult)

    def audit_status(self, audit_id: str, ctx: CallContext) -> AuditResult:
        return self._next("audit_status", {"audit_id": audit_id}, ctx, AuditResult)

    def cancel(self, audit_id: str, reason: str | None, ctx: CallContext) -> CancelResult:
        return self._next("cancel", {"audit_id": audit_id, "reason": reason}, ctx, CancelResult)

    def confirm_start(self, req: ConfirmRequest, ctx: CallContext) -> AuditHandle:
        self._require(req, ConfirmRequest)
        return self._next("confirm_start", req, ctx, AuditHandle)

    def diff(self, req: DiffRequest, ctx: CallContext) -> DiffResult:
        self._require(req, DiffRequest)
        return self._next("diff", req, ctx, DiffResult)

    def evidence_build(self, req: EvidenceRequest, ctx: CallContext) -> EvidenceBuildResult:
        self._require(req, EvidenceRequest)
        return self._next("evidence_build", req, ctx, EvidenceBuildResult)

    def verify(self, req: VerifyRequest, ctx: CallContext) -> VerifyResult:
        self._require(req, VerifyRequest)
        return self._next("verify", req, ctx, VerifyResult)

    def get(self, req: GetRequest, ctx: CallContext) -> GetResult:
        self._require(req, GetRequest)
        return self._next("get", req, ctx, GetResult)

    def read_resource(self, uri: str, ctx: CallContext) -> ResourceContent:
        return self._next("read_resource", {"uri": uri}, ctx, ResourceContent)


class InMemoryDeepConsentLedger:
    """Process-local ``DeepConsentLedger`` for seam tests (BM-08, BM-14, BM-15). Test use only.

    It implements the port's semantics exactly: entries are keyed by the principal's ``kind``,
    ``issuer`` and ``subject`` plus the binding digest, so a foreign key reads as ``None``; a later
    decision supersedes an earlier one; ``consume`` succeeds once per recorded consent. Record IDs
    are unique across principals: ``record`` refuses an ID it already holds (``ValueError``).
    """

    IS_TEST_DOUBLE: Final = True

    def __init__(self) -> None:
        if "PYTEST_CURRENT_TEST" not in os.environ:
            raise RuntimeError(
                "InMemoryDeepConsentLedger is a test double and can only be constructed inside a pytest test"
            )
        self._lock = threading.Lock()
        self._pending: dict[tuple[str, str | None, str, str], DeepConsentRequest] = {}
        self._records: dict[tuple[str, str | None, str, str], DeepConsentRecord] = {}
        self._ids: set[str] = set()

    @staticmethod
    def _key(principal: Principal, binding_digest: str) -> tuple[str, str | None, str, str]:
        return (principal.kind, principal.issuer, principal.subject, binding_digest)

    def remember(self, request: DeepConsentRequest) -> None:
        with self._lock:
            self._pending[self._key(request.subject.principal, request.binding_digest)] = request

    def pending(self, principal: Principal, binding_digest: str) -> DeepConsentRequest | None:
        with self._lock:
            return self._pending.get(self._key(principal, binding_digest))

    def record(self, record: DeepConsentRecord) -> None:
        with self._lock:
            if record.consent_record_id in self._ids:
                raise ValueError("a consent record ID is unique: this one is already stored")
            self._ids.add(record.consent_record_id)
            self._records[self._key(record.principal, record.binding_digest)] = record

    def latest(self, principal: Principal, binding_digest: str) -> DeepConsentRecord | None:
        with self._lock:
            return self._records.get(self._key(principal, binding_digest))

    def consume(self, consent_record_id: str, audit_id: str) -> bool:
        with self._lock:
            for key, found in self._records.items():
                if found.consent_record_id == consent_record_id:
                    if found.decision != "consent" or found.consumed_by is not None:
                        return False
                    self._records[key] = found.model_copy(update={"consumed_by": audit_id})
                    return True
            return False


def fake_approval(principal_subject: str = "tester") -> HumanApproval:
    """A HumanApproval matching the default approval request (for seam tests)."""
    return HumanApproval(
        spec_id=FAKE_SPEC_ID,
        binding_digest=FAKE_DIGEST,
        decision="approve",
        approved_requirement_ids=("R1",),
        channel=ApprovalChannel.CLI_TTY,
        principal=Principal(kind="local", subject=principal_subject),
        decided_at=datetime(2026, 10, 7, 10, 0, 0, tzinfo=UTC),
    )


__all__ = [
    "FAKE_AUDIT_ID",
    "FAKE_DIGEST",
    "FAKE_ENVIRONMENT_ID",
    "FAKE_FINDING_ID",
    "FAKE_SPEC_ID",
    "FakeCall",
    "FakeEngine",
    "InMemoryDeepConsentLedger",
    "canned_audit_completed",
    "canned_audit_running",
    "default_responses",
    "fake_approval",
]
