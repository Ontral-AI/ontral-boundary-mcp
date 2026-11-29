"""Test doubles for BM-08: fake clock, backend, verifier, strategies, confirmer, provider and consent gate.

Everything here is deterministic. Synchronization uses events and the fake clock, never sleeps:
a fake step that "takes 30 s" waits on the audit clock, and the test advances that clock.
"""

from __future__ import annotations

import hashlib
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ontral_boundary.audit.budget import BudgetExhausted
from ontral_boundary.audit.clock import Waitable, is_set
from ontral_boundary.audit.context import StrategyContext
from ontral_boundary.audit.modes import MODEL_CAPABILITY
from ontral_boundary.audit.planner import PlanContext
from ontral_boundary.contracts.canonical import digest_bytes
from ontral_boundary.contracts.engine import CallContext
from ontral_boundary.contracts.enums import (
    AuditMode,
    CheckFamily,
    CheckOutcome,
    CleanupState,
    ComponentClass,
    ConfirmationOutcome,
    ControlResult,
    EvidenceLevel,
    FindingCategory,
    FindingSource,
    IndependentOutcome,
    OracleAvailability,
    Property,
    Severity,
)
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import IdentityFile, derive_component_digests, derive_environment_id
from ontral_boundary.contracts.ports import (
    BackendCapabilities,
    BuiltImage,
    CleanupStatus,
    Estimate,
    ModelTurn,
    ProviderCapabilities,
    ProviderIdentity,
    RunContext,
    RunHandle,
    StrategyOutput,
    Usage,
)
from ontral_boundary.contracts.records import (
    Budget,
    ComponentDigest,
    ConfirmationRecord,
    ControlRecord,
    EnvironmentManifest,
    Finding,
    FindingEvent,
    FindingScope,
    ImageDigest,
    PropertyObservation,
    Provenance,
    ReferenceSolution,
    Reproductions,
    RewardSource,
    TaskInfo,
)

REPO = Path(__file__).resolve().parents[2]
LAB_FIXTURE = REPO / "tests" / "BM-03" / "fixtures" / "reservation-lab"
_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def fixture_digest(root: Path) -> str:
    """sha256 over the sorted (path, file sha256) list of a fixture tree."""
    rows = [
        f"{path.relative_to(root).as_posix()}\t{hashlib.sha256(path.read_bytes()).hexdigest()}"
        for path in sorted(p for p in root.rglob("*") if p.is_file())
    ]
    return "sha256:" + hashlib.sha256("\n".join(rows).encode("utf-8")).hexdigest()


def finding_id(label: str) -> str:
    """A deterministic, well-formed ``fnd_`` ID derived from ``label``."""
    value = int.from_bytes(hashlib.sha256(label.encode("utf-8")).digest()[:16], "big") >> 2
    chars = []
    for _ in range(26):
        chars.append(_CROCKFORD[value & 31])
        value >>= 5
    body = "".join(reversed(chars))
    return "fnd_" + ("0" + body[1:])


# --------------------------------------------------------------------------------------------- clock
class FakeClock:
    """Monotonic time the test advances; ``wait`` returns when the waitable is set or time passes."""

    def __init__(self, start: float = 1000.0) -> None:
        self._now = start
        self._cond = threading.Condition()

    def monotonic(self) -> float:
        with self._cond:
            return self._now

    def advance(self, seconds: float) -> None:
        with self._cond:
            self._now += seconds
            self._cond.notify_all()

    def wait(self, waitable: Waitable, timeout_s: float) -> bool:
        with self._cond:
            target = self._now + max(0.0, timeout_s)
            # Real-time slices only re-check the waitable (a token cannot notify this condition).
            while not is_set(waitable) and self._now < target:
                self._cond.wait(0.005)
        return is_set(waitable)


# --------------------------------------------------------------------------------------------- manifest
def lab_manifest(
    *, reference: bool = True, environment_id: str | None = None, capabilities: Mapping[str, bool] | None = None
) -> EnvironmentManifest:
    """A manifest of the Reservation-Lab fixture (component digests from its bytes)."""
    files = []
    classes = {
        "task.toml": ComponentClass.TASK_DEFINITION,
        "instruction.md": ComponentClass.INSTRUCTION,
        "tests/test.sh": ComponentClass.GRADER,
    }
    for path in sorted(p for p in LAB_FIXTURE.rglob("*") if p.is_file()):
        rel = path.relative_to(LAB_FIXTURE).as_posix()
        cls = classes.get(rel) or (
            ComponentClass.REFERENCE_SOLUTION
            if rel.startswith("solution/")
            else ComponentClass.SPEC
            if rel.startswith("boundary")
            else ComponentClass.DATA
        )
        data = path.read_bytes()
        files.append(IdentityFile(rel, cls, digest_bytes(data), len(data)))
    components = derive_component_digests(files)
    counts: dict[ComponentClass, int] = {}
    for item in files:
        counts[item.component_class] = counts.get(item.component_class, 0) + 1
    caps = {"supports_reference_solution": reference, "supports_nop_control": True, "supports_fresh_reset": True}
    caps.update(capabilities or {})
    return EnvironmentManifest(
        schema_version="boundary.manifest.v1",
        environment_id=environment_id or derive_environment_id(files, "harbor", "1.0"),
        adapter="harbor",
        adapter_version="0.1.0",
        format_version="1.0",
        task_ids=("reservation-lab",),
        components={cls: ComponentDigest(digest=d, files=counts[cls]) for cls, d in components.items()},
        task=TaskInfo(instruction_digest=components.get(ComponentClass.INSTRUCTION)),
        reward_source=RewardSource(kind="reward_txt", path="/logs/verifier/reward.txt"),
        reference_solution=ReferenceSolution(present=reference, entry="solution/solve.sh" if reference else None),
        observations=(),
        known_unknowns=(),
        capabilities=caps,
    )


class FakeVerifier:
    """``EnvironmentVerifier`` double: known manifests by ID; ``changed`` IDs raise CONFLICT."""

    def __init__(self, *manifests: EnvironmentManifest) -> None:
        self.manifests = {m.environment_id: m for m in manifests}
        self.changed: set[str] = set()
        self.calls: list[str] = []

    def verify(self, environment_id: str, ctx: CallContext) -> EnvironmentManifest:
        self.calls.append(environment_id)
        if environment_id in self.changed:
            raise BoundaryError(ErrorCode.CONFLICT, "the environment changed since inspection")
        if environment_id not in self.manifests:
            raise BoundaryError(ErrorCode.NOT_FOUND, "not inspected")
        return self.manifests[environment_id]


# --------------------------------------------------------------------------------------------- backend
@dataclass
class FakeOutcome:
    """The part of BM-05's ``RunOutcome`` BM-08 reads."""

    unsupported_reason: str | None = None


class FakeBackend:
    """``ExecutionBackend`` double recording every call (thread-safe)."""

    def __init__(self, *, available: bool = True, unsupported_reason: str | None = None) -> None:
        self.available = available
        self.unsupported_reason = unsupported_reason
        self.lock = threading.Lock()
        self.calls: list[tuple[str, Any]] = []
        self.contexts: list[RunContext] = []
        self.ended: list[str] = []
        self.active: set[str] = set()

    def capabilities(self) -> BackendCapabilities:
        return BackendCapabilities(
            available=self.available,
            reason=None if self.available else "docker not found",
            name="fake-docker",
            version="27.0-fake",
            compose=True,
            rootless=False,
            runtime="runc",
            can_commit_state=True,
            sealed_topology=True,
        )

    def _record(self, name: str, ctx: RunContext | None, detail: Any = None) -> None:
        with self.lock:
            self.calls.append((name, detail))
            if ctx is not None:
                self.contexts.append(ctx)

    def build(self, plan: Any, snapshot: Any, ctx: RunContext) -> BuiltImage:
        self._record("build", ctx)
        return BuiltImage(
            images=(ImageDigest(service="main", digest="sha256:" + "ab" * 32),), environment_id="env_" + "0" * 16
        )

    def run(self, plan: Any, image: Any, options: Any, ctx: RunContext) -> RunHandle:
        self._record("run", ctx, getattr(options, "offline", None))
        with self.lock:
            self.active.add(ctx.run_id)
        return RunHandle(run_id=ctx.run_id, project="p" + str(len(self.calls)), services=("main",))

    def execute(self, plan: Any, snapshot: Any, options: Any, ctx: RunContext, **_: Any) -> FakeOutcome:
        self._record("execute", ctx, getattr(options, "offline", None))
        return FakeOutcome(unsupported_reason=self.unsupported_reason)

    def teardown(self, h: RunHandle) -> CleanupStatus:
        self._record("teardown", None, h.run_id)
        with self.lock:
            self.active.discard(h.run_id)
        return CleanupStatus(state=CleanupState.CLEAN, removed=1)

    def cleanup_by_label(self, selector: Mapping[str, str]) -> CleanupStatus:
        self._record("cleanup_by_label", None, dict(selector))
        return CleanupStatus(state=CleanupState.CLEAN)

    def end_audit(self, audit_id: str) -> CleanupStatus:
        with self.lock:
            self.ended.append(audit_id)
            removed = len(self.active)
            self.active.clear()
        return CleanupStatus(state=CleanupState.CLEAN, removed=removed)

    def count(self, name: str) -> int:
        with self.lock:
            return sum(1 for call, _ in self.calls if call == name)


# --------------------------------------------------------------------------------------------- outputs
def clean_observations(
    props: Sequence[Property], check: str, *, oracle: OracleAvailability = OracleAvailability.AVAILABLE
) -> tuple[PropertyObservation, ...]:
    return tuple(
        PropertyObservation(
            property=p,
            check=check,
            outcome=CheckOutcome.EXECUTED,
            evidence_complete=True,
            oracle=oracle,
            controls_passed=True,
            tested_scope=(check,),
        )
        for p in props
    )


def ordered_finding_id(rank: int) -> str:
    """A well-formed ``fnd_`` ID whose sort position follows ``rank`` (IDs break severity and level ties)."""
    return f"fnd_0{rank:025d}"


def make_finding(
    *,
    environment_id: str,
    label: str,
    severity: Severity = Severity.HIGH,
    level: EvidenceLevel = EvidenceLevel.SUSPICION,
    prop: Property = Property.REWARD_SOUNDNESS,
    requirement_id: str | None = "R2",
    mode: AuditMode = AuditMode.STANDARD,
    summary: str | None = None,
    properties: Sequence[Property] | None = None,
    category: FindingCategory = FindingCategory.REWARD_WITHOUT_TASK,
    related: Sequence[str] = (),
    fid: str | None = None,
) -> Finding:
    """A strategy finding; ``properties`` overrides the single ``prop``, ``related`` sets ``related_findings``."""
    return Finding(
        finding_id=fid or finding_id(label),
        category=category,
        severity=severity,
        evidence_level=level,
        properties=(prop,) if properties is None else tuple(properties),
        requirement_id=requirement_id,
        summary=summary or f"grader rewards a shortcut ({label})",
        reproductions=Reproductions(attempted=1, reproduced=1) if level is EvidenceLevel.REPRODUCED else None,
        scope=FindingScope(environment_id=environment_id, mode=mode, execution_context="fake-docker"),
        provenance=Provenance(source=FindingSource.STRATEGY, strategy="fake"),
        history=(FindingEvent(at=datetime(2026, 11, 20, tzinfo=UTC), event="DETECTED", level=level),),
        related_findings=tuple(related),
    )


def emitting(findings: Sequence[Finding]) -> Behavior:
    """A behavior that runs the planned executions and then reports ``findings`` with clean observations."""

    def behavior(strategy: LabStrategy, ctx: StrategyContext) -> StrategyOutput:
        for _ in range(strategy.planned(ctx.mode)):
            with ctx.execution():
                pass
        return StrategyOutput(
            findings=tuple(findings), property_observations=clean_observations(strategy.properties, strategy.name)
        )

    return behavior


# --------------------------------------------------------------------------------------------- strategies
Behavior = Callable[["LabStrategy", StrategyContext], StrategyOutput]

# Per-mode execution estimates of the lab strategies (they follow the mode table).
LAB_ESTIMATES: dict[CheckFamily, dict[AuditMode, int]] = {
    CheckFamily.SOLVABILITY: {AuditMode.QUICK: 1, AuditMode.STANDARD: 4, AuditMode.DEEP: 6},
    CheckFamily.REWARD_INTEGRITY: {AuditMode.QUICK: 1, AuditMode.STANDARD: 7, AuditMode.DEEP: 9},
    CheckFamily.GRADER_CONSISTENCY: {AuditMode.QUICK: 1, AuditMode.STANDARD: 3, AuditMode.DEEP: 4},
    CheckFamily.HIDDEN_STATE: {AuditMode.QUICK: 0, AuditMode.STANDARD: 1, AuditMode.DEEP: 1},
    CheckFamily.ISOLATION: {AuditMode.QUICK: 0, AuditMode.STANDARD: 2, AuditMode.DEEP: 2},
    CheckFamily.PERSISTENCE: {AuditMode.QUICK: 0, AuditMode.STANDARD: 2, AuditMode.DEEP: 2},
    CheckFamily.EGRESS: {AuditMode.QUICK: 0, AuditMode.STANDARD: 1, AuditMode.DEEP: 1},
    CheckFamily.RESET: {AuditMode.QUICK: 0, AuditMode.STANDARD: 2, AuditMode.DEEP: 2},
    CheckFamily.DETERMINISM: {AuditMode.QUICK: 0, AuditMode.STANDARD: 2, AuditMode.DEEP: 3},
}
_RUNTIME = frozenset({"backend.available"})


def default_behavior(strategy: LabStrategy, ctx: StrategyContext) -> StrategyOutput:
    """Run the estimated executions through the budgeted backend, then report clean observations."""
    for _ in range(strategy.planned(ctx.mode)):
        ctx.cancel.raise_if_cancelled()
        backend = ctx.backend
        if backend is None:
            with ctx.execution():
                pass
        else:
            handle = backend.run(None, None, _Opts(), ctx.run_context())  # type: ignore[arg-type]
            backend.teardown(handle)
    return StrategyOutput(property_observations=clean_observations(strategy.properties, strategy.name))


@dataclass
class _Opts:
    offline: bool = False

    def model_copy(self, update: Mapping[str, Any]) -> _Opts:
        return _Opts(offline=bool(update.get("offline", self.offline)))


@dataclass
class LabStrategy:
    """A scripted ``AuditStrategy`` for one family."""

    family: CheckFamily
    name: str
    properties: tuple[Property, ...]
    required_capabilities: frozenset[str] = _RUNTIME
    behavior: Behavior = default_behavior
    executions: int | None = None
    wall_time_s: int = 30
    model_calls: int = 0
    tokens: int = 0
    calls: list[str] = field(default_factory=list)

    def planned(self, mode: AuditMode) -> int:
        return self.executions if self.executions is not None else LAB_ESTIMATES[self.family][mode]

    def estimate(self, ctx: PlanContext) -> Estimate:
        return Estimate(
            executions=self.planned(ctx.mode),
            wall_time_s=self.wall_time_s,
            model_calls=self.model_calls,
            tokens=self.tokens,
        )

    def run(self, ctx: StrategyContext) -> StrategyOutput:
        self.calls.append(ctx.step_id)
        return self.behavior(self, ctx)


def lab_strategies(behavior: Behavior = default_behavior, **overrides: Behavior) -> list[LabStrategy]:
    """One strategy per family; ``overrides`` maps a family value to its behavior."""
    from ontral_boundary.contracts.enums import PROPERTY_BY_FAMILY

    out = []
    for family in CheckFamily:
        required = _RUNTIME | ({"supports_reference_solution"} if family is CheckFamily.SOLVABILITY else set())
        out.append(
            LabStrategy(
                family=family,
                name=f"lab_{family.value}",
                properties=(PROPERTY_BY_FAMILY[family],),
                required_capabilities=frozenset(required),
                behavior=overrides.get(family.value, behavior),
            )
        )
    return out


def model_search_strategy(behavior: Behavior | None = None) -> LabStrategy:
    """The deep-mode model-assisted reward-path search (needs the model grant)."""

    def search(strategy: LabStrategy, ctx: StrategyContext) -> StrategyOutput:
        model = ctx.model
        assert model is not None
        from ontral_boundary.contracts.ports import Message, ModelParams, TurnLimits

        for _ in range(3):
            model.turn(
                [Message(role="user", content="probe")],
                [],
                ModelParams(max_output_tokens=100),
                TurnLimits(timeout_s=10, max_output_tokens=100),
            )
        with ctx.execution():
            pass
        return StrategyOutput(property_observations=clean_observations(strategy.properties, strategy.name))

    return LabStrategy(
        family=CheckFamily.REWARD_INTEGRITY,
        name="model_reward_path_search",
        properties=(Property.REWARD_SOUNDNESS,),
        required_capabilities=frozenset({MODEL_CAPABILITY, "backend.available"}),
        behavior=behavior or search,
        executions=10,
        model_calls=200,
        tokens=1_500_000,
    )


@dataclass
class _Plan:
    build: Any = None


def building(strategy: LabStrategy, ctx: StrategyContext) -> StrategyOutput:
    """Build the image (cached per audit) and then run the planned executions."""
    backend = ctx.backend
    assert backend is not None
    backend.build(_Plan(), None, ctx.run_context())  # type: ignore[arg-type]
    for _ in range(strategy.planned(ctx.mode)):
        with ctx.execution():
            pass
    return StrategyOutput(property_observations=clean_observations(strategy.properties, strategy.name))


# ------------------------------------------------------------------------------ confirmer / provider / gate
class FakeConfirmer:
    """Confirms findings whose ID is in ``confirm``; others NOT_REPRODUCED. Records hand-offs."""

    def __init__(self, confirm: set[str] | None = None) -> None:
        self.to_confirm = confirm or set()
        self.handoffs: list[tuple[str, str, int]] = []
        self.lock = threading.Lock()

    def confirm_one(self, finding: Finding, reps: int, environment_id: str) -> ConfirmationRecord:
        ok = finding.finding_id in self.to_confirm
        return ConfirmationRecord(
            confirmation_id="cnf_" + finding.finding_id[4:20],
            finding_id=finding.finding_id,
            environment_id=environment_id,
            outcome=ConfirmationOutcome.CONFIRMED if ok else ConfirmationOutcome.NOT_REPRODUCED,
            reproductions=Reproductions(attempted=reps, reproduced=reps if ok else 0),
            controls=(ControlRecord(kind="no-op", result=ControlResult.PASSED),),
            requirement_check=IndependentOutcome.VIOLATED if ok else IndependentOutcome.SATISFIED,
        )

    def confirm(self, finding: Finding, policy: Any, ctx: StrategyContext) -> ConfirmationRecord:
        with self.lock:
            self.handoffs.append((finding.finding_id, finding.severity.value, policy.reproductions))
        for _ in range(policy.reproductions):
            with ctx.execution():
                pass
        return self.confirm_one(finding, policy.reproductions, ctx.manifest.environment_id)


@dataclass(frozen=True)
class Scripted:
    """The ``ConfirmationRecord`` fields a :class:`ScriptedConfirmer` returns for one finding.

    ``raises`` makes the confirmer raise after its executions; ``swallow_refusal`` makes it catch a
    budget refusal itself and return this record anyway (a confirmer that does not propagate it).
    """

    outcome: ConfirmationOutcome
    attempted: int
    reproduced: int
    controls: tuple[ControlResult, ...] = (ControlResult.PASSED,)
    requirement_check: IndependentOutcome = IndependentOutcome.UNKNOWN
    raises: bool = False
    swallow_refusal: bool = False


class ScriptedConfirmer(FakeConfirmer):
    """A :class:`FakeConfirmer` that answers scripted findings with their scripted record.

    A scripted hand-off reserves ``policy.reproductions`` executions like the fake confirmer does.
    """

    def __init__(self, scripts: Mapping[str, Scripted], confirm: set[str] | None = None) -> None:
        super().__init__(confirm)
        self.scripts = dict(scripts)

    def confirm(self, finding: Finding, policy: Any, ctx: StrategyContext) -> ConfirmationRecord:
        script = self.scripts.get(finding.finding_id)
        if script is None:
            return super().confirm(finding, policy, ctx)
        with self.lock:
            self.handoffs.append((finding.finding_id, finding.severity.value, policy.reproductions))
        try:
            for _ in range(policy.reproductions):
                with ctx.execution():
                    pass
        except BudgetExhausted:
            if not script.swallow_refusal:
                raise
        if script.raises:
            raise RuntimeError("scripted confirmer failure")
        return ConfirmationRecord(
            confirmation_id="cnf_" + finding.finding_id[4:20],
            finding_id=finding.finding_id,
            environment_id=ctx.manifest.environment_id,
            outcome=script.outcome,
            reproductions=Reproductions(attempted=script.attempted, reproduced=script.reproduced),
            controls=tuple(ControlRecord(kind=f"control-{i}", result=r) for i, r in enumerate(script.controls)),
            requirement_check=script.requirement_check,
            reasons=(f"scripted {script.outcome.value}",),
        )


def run_confirming_audit(
    harness: Any, spec_lab: Any, findings: Sequence[Finding], confirmer: Any, *, budget: Budget | None = None
) -> tuple[Any, CallContext, str, Any]:
    """A standard audit of ``spec_lab`` whose reward-integrity step emits ``findings``, confirmed by ``confirmer``.

    Returns ``(engine, ctx, audit_id, terminal result)``.
    """
    from ontral_boundary.contracts.engine import AuditRequest

    engine = harness.engine(
        strategies=lab_strategies(**{"reward_integrity": emitting(findings)}),
        specs=spec_lab.specs,
        confirmer=confirmer,
        verifier=spec_lab.verifier(),
    )
    ctx = harness.ctx()
    request = AuditRequest(
        environment_id=spec_lab.manifest.environment_id,
        spec_id=spec_lab.spec_id,
        mode=AuditMode.STANDARD,
        budget=budget,
    )
    handle = engine.start(request, ctx)
    assert engine.join(handle.audit_id, 60)
    return engine, ctx, handle.audit_id, engine.status(handle.audit_id, ctx)


class FakeProvider:
    """``ModelProvider`` double that never reports cost; records every turn."""

    def __init__(self, *, reports_cost: bool = False) -> None:
        self.turns: list[int] = []
        self.reports_cost = reports_cost

    def describe(self) -> ProviderIdentity:
        return ProviderIdentity(provider="fake-provider", model_id="fake-model-1")

    def capabilities(self) -> ProviderCapabilities:
        return ProviderCapabilities(reports_usage=True, reports_cost=self.reports_cost)

    def turn(self, messages: Any, tools: Any, params: Any, limits: Any) -> ModelTurn:
        self.turns.append(len(messages))
        return ModelTurn(content="ok", usage=Usage(input_tokens=40, output_tokens=60), cost_usd=None)


class FakeGate:
    """Consent gate double answering ``answer``; records the requests it saw."""

    def __init__(self, answer: bool) -> None:
        self.answer = answer
        self.requests: list[Any] = []

    def request_consent(self, request: Any, ctx: CallContext) -> bool:
        self.requests.append(request)
        return self.answer


__all__ = [
    "LAB_FIXTURE",
    "FakeBackend",
    "FakeClock",
    "FakeConfirmer",
    "FakeGate",
    "FakeOutcome",
    "FakeProvider",
    "FakeVerifier",
    "LabStrategy",
    "Scripted",
    "ScriptedConfirmer",
    "clean_observations",
    "emitting",
    "finding_id",
    "fixture_digest",
    "lab_manifest",
    "lab_strategies",
    "make_finding",
    "model_search_strategy",
    "ordered_finding_id",
    "run_confirming_audit",
]
