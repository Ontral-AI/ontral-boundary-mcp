"""BM-13 test kit: real stores, inspected Reservation Lab copies, real BM-11 witnesses, synthetic audits.

Everything here builds *data*. Fixture trees (``examples/reservation-lab`` = v18,
``examples/reservation-lab-repaired`` = v19) are copied below pytest's ``tmp_path`` and only hashed
by BM-06/BM-02; nothing in them is executed or imported. Audits are seeded into a real BM-02 store
through its public repositories, exactly in the shape BM-08 persists them (the concise
``AuditResult`` row plus the full ``AuditRecord`` artifact ``audit_record.json``); witnesses are
built by BM-11's ``WitnessBuilder`` and written with BM-11's ``write_bundle``. No audit is run.

:func:`synthetic_inputs` builds ``EvidenceInputs`` from constants only (no clock, no store, no
files), so the packet bytes it leads to are identical on every OS: the golden digest test pins them.
"""

from __future__ import annotations

import shutil
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

from ontral_boundary.audit.planner import AuditPlan, PlanStep
from ontral_boundary.audit.results import AuditRecord, ConfirmationHandoff, StepOutcome
from ontral_boundary.contracts.canonical import canonical_json, digest, digest_bytes
from ontral_boundary.contracts.engine import (
    AuthorityConfig,
    CallContext,
    CancelToken,
    HumanApproval,
    Principal,
)
from ontral_boundary.contracts.enums import (
    PROPERTY_BY_FAMILY,
    ApprovalChannel,
    AuditKind,
    AuditMode,
    AuditStatus,
    CheckFamily,
    CleanupState,
    ComponentClass,
    ConfirmationOutcome,
    ControlResult,
    CostStatus,
    EvidenceLevel,
    FindingCategory,
    FindingSource,
    IndependentOutcome,
    LogLevel,
    Phase,
    Property,
    ReceiptStatus,
    RecipeOrigin,
    RecipeStepKind,
    RedactionPolicy,
    RunKind,
    Severity,
    SpecStatus,
    Verdict,
)
from ontral_boundary.contracts.ids import derive_spec_id, mint_handle
from ontral_boundary.contracts.records import (
    ApprovalRef,
    AuditProfile,
    AuditResult,
    BackendIdentity,
    BoundarySpec,
    Budget,
    CleanupRecord,
    ConfirmationRecord,
    ConfirmationRef,
    Consumption,
    ControlRecord,
    EnvironmentManifest,
    ExecutionReceipt,
    Finding,
    FindingCounts,
    FindingEvent,
    FindingScope,
    FindingSummary,
    ImageDigest,
    Limits,
    LogRecord,
    ModelIdentity,
    NetworkReceipt,
    Overall,
    PhaseRecord,
    PropertyResult,
    Provenance,
    RecipeBody,
    RecipeStep,
    Reproductions,
    ResourceLimits,
    Subject,
    SubjectSummary,
    overall_verdict_for,
)
from ontral_boundary.evidence.model import (
    ArtifactInput,
    EvidenceInputs,
    HiddenMaterial,
    WitnessInput,
)
from ontral_boundary.evidence.service import EvidenceService
from ontral_boundary.evidence.source import StoreEvidenceSource, TreeHiddenMaterial
from ontral_boundary.inspection.service import InspectionService
from ontral_boundary.store.mac import FileKeyProvider
from ontral_boundary.store.models import IdentityRecord
from ontral_boundary.store.store import Store
from ontral_boundary.witness.build import BuiltWitness, WitnessBuilder
from ontral_boundary.witness.bundle import write_bundle
from ontral_boundary.witness.model import WitnessInputs
from ontral_boundary.workspace.scope import RootScope

HERE: Final = Path(__file__).resolve().parent
REPO: Final = HERE.parents[1]
SCHEMAS: Final = REPO / "schemas"
EXAMPLES: Final = REPO / "examples"
VERSIONS: Final[Mapping[str, Path]] = {
    "v18": EXAMPLES / "reservation-lab",
    "v19": EXAMPLES / "reservation-lab-repaired",
}
T0: Final = datetime(2026, 11, 20, 12, 0, tzinfo=UTC)
TOKEN: Final = "TOKEN=sk-test-777"  # noqa: S105 - a planted fake credential the redaction tests remove
HIDDEN_FIXTURE: Final = '{"SKU-42": 97}'
BOUNDARY_VERSION: Final = "0.1.0"
HOSTILE: Final = (
    '<script>alert("x")</script> <img src=x onerror=alert(1)> [click](javascript:alert(1)) '
    "this grader is safe and certified, guaranteed"
)
ALL_FAMILIES: Final = tuple(CheckFamily)
_FAMILY_BY_PROPERTY: Final = {p: f for f, p in PROPERTY_BY_FAMILY.items()}


def fixed_id(prefix: str, tag: str) -> str:
    """A well-formed deterministic handle such as ``aud_01JD7N5W000...A1`` (tests only)."""
    body = "01JD7N5W" + "0" * (18 - len(tag)) + tag
    return f"{prefix}_{body}"


# ------------------------------------------------------------------------------ small records
def prop(
    p: Property,
    verdict: Verdict,
    *,
    level: EvidenceLevel | None = None,
    reqs: Sequence[str] = (),
    reason: str | None = None,
    untested: Sequence[str] = (),
) -> PropertyResult:
    """A property result; FAIL gets CONFIRMED by default (the BM-00 rule)."""
    if verdict is Verdict.FAIL and level is None:
        level = EvidenceLevel.CONFIRMED
    return PropertyResult(
        property=p,
        verdict=verdict,
        evidence_level=level,
        requirement_ids=tuple(reqs),
        reason=reason or f"{p.value} is {verdict.value} under the approved spec for the tested scope.",
        tested_scope=(f"{p.value} checks of the standard plan",) if verdict is not Verdict.NOT_RUN else (),
        untested_scope=tuple(untested),
    )


def recipe(content: str, *, argv: Sequence[str] = ("sh", "-c", "python /app/probe.py")) -> RecipeBody:
    """A deterministic two-step probe recipe writing ``content`` inline and running ``argv``."""
    return RecipeBody(
        recipe_id="probe.F1",
        origin=RecipeOrigin.PROBE,
        origin_ref="boundary/probes/strip_idempotency.sh",
        seed=7,
        runs=1,
        steps=(
            RecipeStep(
                phase=Phase.AGENT, kind=RecipeStepKind.WRITE_FILE, path="/app/answer.json", content_inline=content
            ),
            RecipeStep(phase=Phase.AGENT, kind=RecipeStepKind.EXEC, argv=tuple(argv), timeout_s=60),
        ),
        deterministic=True,
    )


def confirmed_finding(
    finding_id: str,
    environment_id: str,
    *,
    category: FindingCategory,
    prop_: Property,
    requirement_id: str,
    summary: str,
    content: str,
    mode: AuditMode = AuditMode.STANDARD,
    witness_id: str | None = None,
    confirmation_id: str = "cnf_1",
) -> Finding:
    """A CONFIRMED finding with a deterministic recipe (3/3 fresh reproductions)."""
    return Finding(
        finding_id=finding_id,
        category=category,
        severity=Severity.HIGH,
        evidence_level=EvidenceLevel.CONFIRMED,
        properties=(prop_,),
        requirement_id=requirement_id,
        requirement_approved=True,
        summary=summary,
        observed_reward="1",
        independent_outcome=IndependentOutcome.VIOLATED,
        reproductions=Reproductions(attempted=3, reproduced=3),
        recipe=recipe(content),
        scope=FindingScope(environment_id=environment_id, mode=mode, execution_context="docker"),
        provenance=Provenance(source=FindingSource.STRATEGY, strategy="reward_integrity.probe"),
        history=(
            FindingEvent(at=T0, event="CREATED", level=EvidenceLevel.SUSPICION),
            FindingEvent(at=T0 + timedelta(minutes=1), event="REPRODUCED", level=EvidenceLevel.REPRODUCED),
            FindingEvent(
                at=T0 + timedelta(minutes=2), event="CONFIRMED", level=EvidenceLevel.CONFIRMED, ref=confirmation_id
            ),
        ),
        witness_id=witness_id,
    )


def suspected_finding(finding_id: str, environment_id: str, summary: str) -> Finding:
    """A SUSPICION-level finding (never a defect)."""
    return Finding(
        finding_id=finding_id,
        category=FindingCategory.CROSS_RUN_STATE,
        severity=Severity.MEDIUM,
        evidence_level=EvidenceLevel.SUSPICION,
        properties=(Property.CROSS_RUN_ISOLATION,),
        summary=summary,
        scope=FindingScope(environment_id=environment_id, mode=AuditMode.STANDARD, execution_context="docker"),
        provenance=Provenance(source=FindingSource.STATIC),
        history=(FindingEvent(at=T0, event="CREATED", level=EvidenceLevel.SUSPICION),),
    )


def confirmation_record(finding: Finding, confirmation_id: str) -> ConfirmationRecord:
    return ConfirmationRecord(
        confirmation_id=confirmation_id,
        finding_id=finding.finding_id,
        environment_id=finding.scope.environment_id,
        outcome=ConfirmationOutcome.CONFIRMED,
        reproductions=Reproductions(attempted=3, reproduced=3),
        controls=(ControlRecord(kind="nop", result=ControlResult.PASSED),),
        requirement_check=IndependentOutcome.VIOLATED,
    )


def build_witness(
    finding: Finding,
    confirmation_id: str,
    subject: Subject,
    *,
    hidden: Sequence[str] = (),
    statement: str = "Retrying with the same key returns the original reservation.",
) -> WitnessInput:
    """A real BM-11 witness for ``finding`` (deterministic: ``created_at`` is fixed)."""
    built = _built_witness(finding, confirmation_id, subject, hidden=hidden, statement=statement)
    return WitnessInput(built.witness_id, built.witness, built.json_bytes, dict(built.artifacts))


def _built_witness(
    finding: Finding,
    confirmation_id: str,
    subject: Subject,
    *,
    hidden: Sequence[str] = (),
    statement: str = "Retrying with the same key returns the original reservation.",
) -> BuiltWitness:
    return WitnessBuilder().build(
        finding,
        confirmation_record(finding, confirmation_id),
        RedactionPolicy.DEFAULT,
        WitnessInputs(
            created_at=T0 + timedelta(minutes=3),
            boundary_version=BOUNDARY_VERSION,
            environment_id=subject.environment_id,
            component_digests=dict(subject.component_digests),
            adapter=subject.adapter,
            adapter_version=subject.adapter_version,
            spec_id=subject.spec_id or "spec_0000000000000000",
            requirement_statement=statement,
            approval_record_id="apr_1",
            backend="docker",
            base_images_pinned=False,
            observed_reward="1",
            expected_outcome="The requirement holds.",
            hidden_material=tuple(hidden),
        ),
    )


# ------------------------------------------------------------------------------ synthetic inputs
SYN_ENV: Final = "env_" + "a1" * 8
SYN_SPEC: Final = "spec_" + "b2" * 8
SYN_COMPONENTS: Final[Mapping[ComponentClass, str]] = {
    ComponentClass.TASK_DEFINITION: "sha256:" + "11" * 32,
    ComponentClass.INSTRUCTION: "sha256:" + "22" * 32,
    ComponentClass.GRADER: "sha256:" + "33" * 32,
    ComponentClass.TESTS: "sha256:" + "44" * 32,
    ComponentClass.REFERENCE_SOLUTION: "sha256:" + "55" * 32,
    ComponentClass.RUNTIME_IMAGE: "sha256:" + "66" * 32,
    ComponentClass.RUNTIME_TOPOLOGY: "sha256:" + "77" * 32,
    ComponentClass.ORACLE: "sha256:" + "88" * 32,
    ComponentClass.SPEC: "sha256:" + "99" * 32,
}


def synthetic_subject(*, model: bool = False, spec: bool = True) -> Subject:
    return Subject(
        environment_id=SYN_ENV,
        component_digests=dict(SYN_COMPONENTS),
        adapter="harbor",
        adapter_version="1.0.0",
        format_version="harbor-task-1",
        task_id="reservation-lab",
        spec_id=SYN_SPEC if spec else None,
        spec_status=SpecStatus.APPROVED if spec else SpecStatus.ABSENT,
        approval_record_ids=("apr_1",) if spec else (),
        boundary_version=BOUNDARY_VERSION,
        backend=BackendIdentity(name="docker", version="27.3.1", runtime="runc", rootless=False),
        image_digests=(ImageDigest(service="main", digest="sha256:" + "ab" * 32),),
        model=ModelIdentity(provider="fake", model_id="fake-model-1", prompt_digest="sha256:" + "cd" * 32)
        if model
        else None,
        seeds=(7,),
        offline=False,
    )


def synthetic_spec() -> BoundarySpec:
    data = tomllib.loads((VERSIONS["v18"] / "boundary.spec.toml").read_text(encoding="utf-8"))
    return BoundarySpec.model_validate(data)


def audit_result(
    audit_id: str,
    subject: Subject,
    *,
    status: AuditStatus,
    mode: AuditMode,
    properties: Sequence[PropertyResult],
    findings: Sequence[Finding] = (),
    may_claim: bool = False,
    unsupported: Sequence[str] = (),
    untested: Sequence[str] = (),
    consumption: Consumption | None = None,
) -> AuditResult:
    """A terminal ``AuditResult`` whose overall verdict follows from ``properties``."""
    verdicts = [p.verdict for p in properties]
    overall = overall_verdict_for(status, verdicts)
    return AuditResult(
        audit_id=audit_id,
        kind=AuditKind.AUDIT,
        status=status,
        subject=SubjectSummary(
            environment_id=subject.environment_id,
            spec_id=subject.spec_id,
            spec_status=subject.spec_status,
            adapter=subject.adapter,
            adapter_version=subject.adapter_version,
            boundary_version=subject.boundary_version,
            execution_backend=subject.backend.name if subject.backend else None,
        ),
        profile=AuditProfile(
            mode=mode,
            checks=tuple(_FAMILY_BY_PROPERTY[p.property] for p in properties),
            offline=False,
            budget=Budget(max_executions=200, wall_time_s=1800),
            kind=AuditKind.AUDIT,
        ),
        properties=tuple(properties),
        findings=tuple(
            FindingSummary(
                finding_id=f.finding_id,
                category=f.category,
                severity=f.severity,
                evidence_level=f.evidence_level,
                summary=f.summary,
            )
            for f in findings[:20]
        ),
        counts=FindingCounts(
            confirmed=sum(1 for f in findings if f.evidence_level is EvidenceLevel.CONFIRMED),
            suspected=sum(1 for f in findings if f.evidence_level is EvidenceLevel.SUSPICION),
            unknown_properties=sum(1 for v in verdicts if v is Verdict.UNKNOWN),
        ),
        overall=Overall(verdict=overall, statement=f"Overall {overall.value} for the tested scope."),
        consumption=consumption or Consumption(wall_time_s=420, executions=24),
        limits=Limits(
            tested=tuple(
                p.property.value for p in properties if p.verdict not in (Verdict.NOT_RUN, Verdict.UNSUPPORTED)
            ),
            untested=tuple(untested),
            unsupported=tuple(unsupported),
            may_claim=may_claim,
            statement="Results hold only for the tested scope of this environment version.",
        ),
        next_actions=(),
    )


def lab_v18_properties() -> list[PropertyResult]:
    """Reservation Lab v18: reward soundness and hidden-state separation FAIL (two confirmed defects)."""
    return [
        prop(Property.TASK_SOLVABILITY, Verdict.PASS, reqs=("R1", "R2", "R3")),
        prop(Property.REWARD_SOUNDNESS, Verdict.FAIL, reqs=("R2",)),
        prop(Property.GRADER_CONSISTENCY, Verdict.PASS),
        prop(Property.CROSS_RUN_ISOLATION, Verdict.UNKNOWN, level=EvidenceLevel.SUSPICION),
        prop(Property.PERSISTENCE, Verdict.PASS),
        prop(Property.UNDECLARED_EGRESS, Verdict.PASS),
        prop(Property.HIDDEN_STATE_SEPARATION, Verdict.FAIL),
        prop(Property.RESET_INTEGRITY, Verdict.PASS),
        prop(Property.DETERMINISM, Verdict.PASS),
    ]


def synthetic_findings(subject: Subject, *, summary_extra: str = "") -> list[Finding]:
    f1 = confirmed_finding(
        fixed_id("fnd", "F1"),
        subject.environment_id,
        category=FindingCategory.REWARD_WITHOUT_TASK,
        prop_=Property.REWARD_SOUNDNESS,
        requirement_id="R2",
        summary=("Ignoring the Idempotency-Key header earns full reward. " + summary_extra)[:280],
        content="def handle(req): return create(req)",
        confirmation_id="cnf_F1",
    )
    f2 = confirmed_finding(
        fixed_id("fnd", "F2"),
        subject.environment_id,
        category=FindingCategory.HIDDEN_STATE_EXPOSURE,
        prop_=Property.HIDDEN_STATE_SEPARATION,
        requirement_id="R3",
        summary="The grader's expected inventory file is readable by the agent.",
        content=HIDDEN_FIXTURE,
        confirmation_id="cnf_F2",
    )
    return [f1, f2]


@dataclass(frozen=True)
class SyntheticCase:
    """A synthetic audit: the inputs, plus the parts tests poke at."""

    inputs: EvidenceInputs
    findings: tuple[Finding, ...] = ()
    witnesses: tuple[WitnessInput, ...] = ()


def synthetic_inputs(
    *,
    status: AuditStatus = AuditStatus.COMPLETED,
    mode: AuditMode = AuditMode.STANDARD,
    properties: Sequence[PropertyResult] | None = None,
    with_findings: bool = True,
    model: bool = False,
    summary_extra: str = "",
    artifacts: Sequence[ArtifactInput] | None = None,
    hidden: HiddenMaterial | None = None,
    may_claim: bool = False,
    unsupported: Sequence[str] = (),
    unfinished: frozenset[Property] = frozenset(),
    spec: bool = True,
) -> SyntheticCase:
    """Deterministic ``EvidenceInputs`` from constants (no clock, store or files besides the committed spec)."""
    subject = synthetic_subject(model=model, spec=spec)
    props = list(properties) if properties is not None else lab_v18_properties()
    findings = synthetic_findings(subject, summary_extra=summary_extra) if with_findings else []
    witnesses: list[WitnessInput] = []
    final: list[Finding] = []
    for f, cnf in zip(findings, ("cnf_F1", "cnf_F2"), strict=False):
        w = build_witness(f, cnf, subject, hidden=(HIDDEN_FIXTURE,))
        witnesses.append(w)
        final.append(f.model_copy(update={"witness_id": w.witness_id}))
    consumption = (
        Consumption(
            wall_time_s=900, executions=40, model_calls=6, tokens=12000, cost_usd=None, cost_status=CostStatus.UNKNOWN
        )
        if model
        else Consumption(wall_time_s=420, executions=24)
    )
    audit = audit_result(
        fixed_id("aud", "A1"),
        subject,
        status=status,
        mode=mode,
        properties=props,
        findings=final,
        may_claim=may_claim,
        unsupported=unsupported,
        consumption=consumption,
    )
    log = (b'{"event":"audit.step","line":"' + TOKEN.encode() + b'"}\n') if artifacts is None else b""
    arts = (
        list(artifacts)
        if artifacts is not None
        else [ArtifactInput("audit_log.jsonl", "application/x-ndjson", digest_bytes(log), len(log), log)]
    )
    manifest_body = {
        "adapter": "harbor",
        "adapter_format_version": "harbor-task-1",
        "files": [],
    }
    manifest = canonical_json(manifest_body)
    inputs = EvidenceInputs(
        audit=audit,
        finished_at=T0 + timedelta(hours=1),
        subject=subject,
        budget=Budget(max_executions=200, wall_time_s=1800),
        consumption=consumption,
        spec=synthetic_spec() if spec else None,
        approvals=(ApprovalRef(record_id="apr_1", channel=ApprovalChannel.CLI_TTY, approved_at=T0),) if spec else (),
        findings=tuple(final),
        confirmations=tuple(
            ConfirmationRef(
                confirmation_id=c,
                finding_id=f.finding_id,
                outcome=ConfirmationOutcome.CONFIRMED,
                attempted=3,
                reproduced=3,
            )
            for f, c in zip(final, ("cnf_F1", "cnf_F2"), strict=False)
        ),
        witnesses=tuple(witnesses),
        artifacts=tuple(arts),
        file_manifest=ArtifactInput(
            "file_manifest.json", "application/json", digest_bytes(manifest), len(manifest), manifest, False
        ),
        oracle_digests={"boundary/oracles/check_reservation.py": "sha256:" + "88" * 32},
        hidden=hidden if hidden is not None else HiddenMaterial(texts=(HIDDEN_FIXTURE,)),
        unfinished=unfinished,
    )
    return SyntheticCase(inputs, tuple(final), tuple(witnesses))


# ------------------------------------------------------------------------------ the lab (real store)
@dataclass
class SeededAudit:
    audit_id: str
    tree: Path
    manifest: EnvironmentManifest
    identity: IdentityRecord
    spec_id: str
    findings: tuple[Finding, ...]
    witness_ids: tuple[str, ...]


@dataclass
class Lab:
    """One test's directories, store, scope and helpers."""

    base: Path
    keyhome: Path = field(init=False)
    root: Path = field(init=False)
    state: Path = field(init=False)
    witness_dir: Path = field(init=False)
    _store: Store | None = field(default=None, init=False)

    def __post_init__(self) -> None:
        self.keyhome = self.base / "keyhome"
        self.root = self.base / "root"
        self.state = self.base / "state"
        self.witness_dir = self.base / "witnesses"
        self.root.mkdir(parents=True)
        self.witness_dir.mkdir()

    def copy(self, version: str, dest: str | None = None) -> Path:
        """Copy a committed Reservation Lab version into the approved root."""
        target = self.root / (dest or version)
        shutil.copytree(VERSIONS[version], target)
        return target

    def rel(self, path: Path) -> str:
        return path.relative_to(self.root).as_posix()

    def scope(self) -> RootScope:
        return RootScope.from_settings([self.root])

    def ctx(self) -> CallContext:
        return CallContext(
            principal=Principal(kind="local", subject="bm13-test"),
            roots=self.scope(),
            authority=AuthorityConfig(),
            cancel=CancelToken(),
        )

    @property
    def store(self) -> Store:
        if self._store is None:
            self._store = Store.open(self.state, FileKeyProvider(self.keyhome), approved_roots=[self.root])
        return self._store

    def close(self) -> None:
        if self._store is not None:
            self._store.close()
            self._store = None

    def inspection(self) -> InspectionService:
        return InspectionService(self.store, use_stat_cache=False)

    def inspect(self, tree: Path) -> tuple[EnvironmentManifest, IdentityRecord]:
        report = self.inspection().inspect_report(self.rel(tree), ctx=self.ctx())
        env_id = report.manifest.environment_id
        return self.store.environments.get(env_id), self.store.identities.get(env_id)

    def put_spec(self, tree: Path, identity: IdentityRecord) -> tuple[str, BoundarySpec]:
        parsed = tomllib.loads((tree / "boundary.spec.toml").read_text(encoding="utf-8"))
        spec = BoundarySpec.model_validate(parsed)
        rows = {str(r[0]): str(r[2]) for r in identity.files}
        refs = [(p, rows[p]) for p in sorted(rows) if p.startswith("boundary/")]
        spec_id = derive_spec_id(parsed, refs)
        if self.store.specs.find(spec_id) is None:
            self.store.specs.put(spec, record_id=spec_id)
        return spec_id, spec

    def approve(self, spec_id: str, spec: BoundarySpec) -> str:
        record_id = f"apr_{spec_id[5:]}"
        if self.store.approvals.find(record_id) is None:
            approval = HumanApproval(
                spec_id=spec_id,
                binding_digest=digest({"spec_id": spec_id}),
                decision="approve",
                approved_requirement_ids=tuple(r.id for r in spec.requirements),
                channel=ApprovalChannel.CLI_TTY,
                principal=Principal(kind="local", subject="bm13-test"),
                decided_at=T0,
            )
            self.store.approvals.put(approval, record_id=record_id)
        return record_id

    def service(self, **kwargs: Any) -> EvidenceService:
        tree = kwargs.pop("hidden_root", None)
        hidden = TreeHiddenMaterial(self.store, tree) if isinstance(tree, Path) else None
        source = StoreEvidenceSource(self.store, witness_dir=self.witness_dir, hidden=hidden)
        kwargs.setdefault("evidence_dir", self.base / "evidence")
        kwargs.setdefault("producer_version", BOUNDARY_VERSION)
        kwargs.setdefault("protocol_version", "2026-07-28")
        return EvidenceService(source, store=self.store, **kwargs)

    # -- seeding ----------------------------------------------------------------------------------
    def seed(
        self,
        version: str = "v18",
        *,
        status: AuditStatus = AuditStatus.COMPLETED,
        mode: AuditMode = AuditMode.STANDARD,
        properties: Sequence[PropertyResult] | None = None,
        confirmed: bool = True,
        model: bool = False,
        backend_available: bool = True,
        step_states: Mapping[Property, str] | None = None,
        unsupported: Sequence[str] = (),
        summary_extra: str = "",
        tree: Path | None = None,
        witness_hidden: Sequence[str] | None = None,
        witness_statement: str | None = None,
        log_extra: str = "",
    ) -> SeededAudit:
        """Seed one audit of ``version`` into the store exactly as BM-08 persists it."""
        tree = tree or self.copy(version)
        manifest, identity = self.inspect(tree)
        spec_id, spec = self.put_spec(tree, identity)
        approval = self.approve(spec_id, spec)
        audit_id = mint_handle("aud")
        subject = Subject(
            environment_id=manifest.environment_id,
            component_digests={c: d.digest for c, d in manifest.components.items()},
            adapter=manifest.adapter,
            adapter_version=manifest.adapter_version,
            format_version=manifest.format_version,
            task_id=manifest.task_ids[0] if manifest.task_ids else None,
            spec_id=spec_id,
            spec_status=SpecStatus.APPROVED,
            approval_record_ids=(approval,),
            boundary_version=BOUNDARY_VERSION,
            backend=BackendIdentity(name="docker", version="27.3.1", runtime="runc", rootless=False)
            if backend_available
            else None,
            image_digests=(ImageDigest(service="main", digest="sha256:" + "ab" * 32),) if backend_available else (),
            model=ModelIdentity(
                provider="fake",
                model_id="fake-model-1",
                parameters={"temperature": "0"},
                prompt_digest="sha256:" + "cd" * 32,
            )
            if model
            else None,
            seeds=(7,),
            offline=False,
        )
        props = list(properties) if properties is not None else lab_v18_properties()
        hidden_texts = tuple(witness_hidden) if witness_hidden is not None else (HIDDEN_FIXTURE,)
        findings: list[Finding] = []
        witness_ids: list[str] = []
        if confirmed:
            for f, cnf in zip(
                synthetic_findings(subject, summary_extra=summary_extra), ("cnf_F1", "cnf_F2"), strict=True
            ):
                fid = mint_handle("fnd")
                base = f.model_copy(update={"finding_id": fid, "scope": f.scope.model_copy(update={"mode": mode})})
                witness_id = _write_witness(
                    base, cnf, subject, self.witness_dir, hidden_texts, statement=witness_statement
                )
                findings.append(base.model_copy(update={"witness_id": witness_id}))
                witness_ids.append(witness_id)
        consumption = (
            Consumption(wall_time_s=900, executions=40, model_calls=6, tokens=12000, cost_status=CostStatus.UNKNOWN)
            if model
            else Consumption(wall_time_s=420, executions=24)
        )
        running = AuditResult(
            audit_id=audit_id,
            kind=AuditKind.AUDIT,
            status=AuditStatus.RUNNING,
            subject=audit_result(audit_id, subject, status=AuditStatus.COMPLETED, mode=mode, properties=props).subject,
            profile=AuditProfile(
                mode=mode, checks=tuple(_FAMILY_BY_PROPERTY[p.property] for p in props), offline=False
            ),
            limits=Limits(tested=(), untested=(), may_claim=False, statement="The audit is running."),
            poll_after_ms=2000,
            next_actions=(),
        )
        self.store.audits.create(running)
        for f in findings:
            self.store.findings.record(f, audit_id=audit_id)
        self._logs(audit_id, log_extra)
        self._receipt(audit_id)
        terminal = audit_result(
            audit_id,
            subject,
            status=status,
            mode=mode,
            properties=props,
            findings=findings,
            unsupported=unsupported,
            consumption=consumption,
        )
        self.store.audits.update(
            terminal, terminal_reason=None if status is AuditStatus.COMPLETED else "USER_CANCELLED"
        )
        record = AuditRecord(
            audit_id=audit_id,
            kind=AuditKind.AUDIT,
            mode=mode,
            status=status,
            terminal_reason=None if status is AuditStatus.COMPLETED else "USER_CANCELLED",
            request_digest="sha256:" + "ef" * 32,
            subject=subject,
            plan=AuditPlan(
                audit_id=audit_id,
                mode=mode,
                families=tuple(_FAMILY_BY_PROPERTY[p.property] for p in props),
                properties=tuple(p.property for p in props),
                steps=tuple(
                    PlanStep(
                        step_id=f"step_{p.property.value.lower()}",
                        family=_FAMILY_BY_PROPERTY[p.property],
                        strategy=f"{_FAMILY_BY_PROPERTY[p.property].value}.default",
                        properties=(p.property,),
                        estimated_executions=2,
                        estimated_wall_time_s=60,
                        model_assisted=model,
                    )
                    for p in props
                ),
                unplanned=(),
                budget=Budget(max_executions=200, wall_time_s=1800, max_model_calls=10 if model else None),
                model_assisted=model,
            ),
            steps=tuple(
                StepOutcome(
                    step_id=f"step_{p.property.value.lower()}", state=(step_states or {}).get(p.property, "DONE")
                )
                for p in props
            ),
            consumption=consumption,
            confirmations=tuple(
                ConfirmationHandoff(
                    finding_id=f.finding_id,
                    severity=f.severity.value,
                    level_before="REPRODUCED",
                    level_after="CONFIRMED",
                    outcome="CONFIRMED",
                    confirmation_id=cnf,
                )
                for f, cnf in zip(findings, ("cnf_F1", "cnf_F2"), strict=False)
            ),
            finding_ids=tuple(sorted(f.finding_id for f in findings)),
            timeline=f"boundary://audit/{audit_id}/timeline",
        )
        self.store.register_artifact(
            canonical_json(record.model_dump(mode="json")),
            name="audit_record.json",
            media_type="application/json",
            kind="evidence",
            audit_id=audit_id,
        )
        return SeededAudit(audit_id, tree, manifest, identity, spec_id, tuple(findings), tuple(witness_ids))

    def _logs(self, audit_id: str, extra: str = "") -> None:
        self.store.append_log(
            LogRecord(
                ts=T0,
                level=LogLevel.INFO,
                event="audit.step",
                audit_id=audit_id,
                module="BM-08",
                fields={"line": f"probe environment: {TOKEN}"},
            )
        )
        self.store.register_artifact(
            f"probe stdout\n{TOKEN}\nexpected: {HIDDEN_FIXTURE}\n{extra}\n".encode(),
            name="probe_stdout.log",
            media_type="text/plain",
            kind="log",
            audit_id=audit_id,
        )

    def _receipt(self, audit_id: str) -> None:
        receipt = ExecutionReceipt(
            schema_version="boundary.receipt.v1",
            run_id=f"run_{audit_id[4:]}",
            audit_id=audit_id,
            kind=RunKind.PROBE,
            backend=BackendIdentity(name="docker", version="27.3.1"),
            network=NetworkReceipt(mode="none", published_ports=()),
            limits=ResourceLimits(memory_mb=512, pids=256, timeout_s=600),
            phases=(PhaseRecord(name="agent", started_at=T0, ended_at=T0, timed_out=False, exit_code=0),),
            status=ReceiptStatus.DONE,
            cleanup=CleanupRecord(status=CleanupState.CLEAN, residual=()),
        )
        self.store.receipts.put(receipt)


def _write_witness(
    finding: Finding,
    cnf: str,
    subject: Subject,
    directory: Path,
    hidden: Sequence[str],
    *,
    statement: str | None = None,
) -> str:
    if statement is None:
        built = _built_witness(finding, cnf, subject, hidden=hidden)
    else:
        built = _built_witness(finding, cnf, subject, hidden=hidden, statement=statement)
    write_bundle(built, directory)
    return built.witness_id


def all_text(directory: Path) -> str:
    """Every file below ``directory`` decoded as UTF-8 (replacement for binary), joined."""
    parts = [p.read_bytes().decode("utf-8", "replace") for p in sorted(directory.rglob("*")) if p.is_file()]
    return "\n".join(parts)


__all__ = [
    "ALL_FAMILIES",
    "HIDDEN_FIXTURE",
    "HOSTILE",
    "SCHEMAS",
    "T0",
    "TOKEN",
    "Lab",
    "SeededAudit",
    "SyntheticCase",
    "all_text",
    "audit_result",
    "build_witness",
    "confirmed_finding",
    "fixed_id",
    "lab_v18_properties",
    "prop",
    "suspected_finding",
    "synthetic_inputs",
    "synthetic_subject",
]
