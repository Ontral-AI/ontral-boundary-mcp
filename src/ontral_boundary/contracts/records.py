"""Frozen shared records and the public formats built from them.

Public formats (each a root model of a file under ``schemas/``): ``BoundarySpec``,
``EnvironmentManifest``, ``Finding``, ``Witness`` (BoundaryWitness v1), ``EvidencePacket``
(Boundary Evidence Format v1), ``BoundaryDiff``, ``ExecutionReceipt``, ``ReproductionRecipe``,
``BenchmarkLabel`` and ``UserConfig``. Tool-facing results that are records too
(``AuditResult``, ``DiffResult``) live here; the remaining request/result models are in
``engine``.

Conventions: every model is a :class:`~._base.FrozenModel`; lists are tuples; decimals
(rewards, costs, CPU counts) are strings; timestamps are UTC; optional fields set to ``None``
are omitted from dumps. Validators enforce the cross-field rules that keep a record honest,
for example that a PASS property never carries an unconfirmed level and that ``may_claim``
cannot be true unless every claim condition holds.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from decimal import Decimal
from types import MappingProxyType
from typing import Annotated, Any, Final, Literal, Self

from pydantic import ConfigDict, Field, StrictBool, StringConstraints, WithJsonSchema, field_validator, model_validator

from ._base import (
    DecimalStr,
    Digest,
    FrozenModel,
    NameStr,
    NonNegativeDecimalStr,
    PathStr,
    RefStr,
    ScopedStatement,
    ScopeItem,
    ShortStr,
    Text280,
    Text500,
    Text2000,
    UtcDatetime,
)
from .enums import (
    CATEGORY_RULE_CATEGORIES,
    CLAIMABLE_MODES,
    PREDICATE_BY_CATEGORY,
    PROPERTY_BY_FAMILY,
    TERMINAL_AUDIT_STATUSES,
    ApprovalChannel,
    AuditKind,
    AuditMode,
    AuditStatus,
    ChangeKind,
    CheckFamily,
    CheckOutcome,
    CleanupState,
    ComponentClass,
    ConfirmationOutcome,
    ConfirmationPredicate,
    ControlResult,
    CostStatus,
    DiffDecision,
    EvidenceLevel,
    FindingCategory,
    FindingSource,
    IndependentOutcome,
    LogLevel,
    OracleAvailability,
    OracleType,
    OverallVerdict,
    Phase,
    Property,
    ReceiptStatus,
    RecipeOrigin,
    RecipeStepKind,
    RedactionPolicy,
    RequirementKind,
    RewardCheck,
    RewardStatus,
    RunKind,
    Severity,
    SpecStatus,
    UnsolvableCause,
    Verdict,
)
from .ids import AuditId, CorrelationId, DiffId, EnvironmentId, FindingId, PacketId, SpecId, WitnessId

SCHEMA_BASE_URI = "https://ontral.dev/schemas/boundary-mcp/"

# Next-action arguments are small JSON objects without floats.
ArgValue = str | int | bool | tuple[str, ...]
RequirementIdStr = Annotated[str, StringConstraints(pattern=r"^[A-Za-z][A-Za-z0-9_.:-]{0,63}$", max_length=64)]
ToolName = Annotated[str, StringConstraints(pattern=r"^(boundary_[a-z_]{2,40}|cli)$", max_length=48)]
ResourceUri = Annotated[str, StringConstraints(pattern=r"^boundary://[A-Za-z0-9_./{}?=&%-]{1,250}$", max_length=261)]
RunId = Annotated[str, StringConstraints(pattern=r"^run_[A-Za-z0-9_.-]{1,96}$", max_length=100)]


def _unique(values: tuple[Any, ...], what: str) -> None:
    if len(set(values)) != len(values):
        raise ValueError(f"{what} must not contain duplicates")


# --------------------------------------------------------------------------------------------
# Small building blocks
# --------------------------------------------------------------------------------------------
class NextAction(FrozenModel):
    """A call Boundary permits next. ``requires_user`` marks approval or consent steps."""

    tool: ToolName
    arguments: dict[ShortStr, ArgValue] | None = Field(default=None, max_length=16)
    why: Annotated[str, StringConstraints(max_length=240)]
    requires_user: bool = False


class EvidenceRef(FrozenModel):
    kind: ShortStr
    digest: Digest


class Reproductions(FrozenModel):
    attempted: Annotated[int, Field(ge=0, le=1000)]
    reproduced: Annotated[int, Field(ge=0, le=1000)]

    @model_validator(mode="after")
    def _reproduced_not_above_attempted(self) -> Self:
        if self.reproduced > self.attempted:
            raise ValueError("reproduced cannot exceed attempted")
        return self


class ImageDigest(FrozenModel):
    service: NameStr
    digest: Digest


class BackendIdentity(FrozenModel):
    name: NameStr
    version: NameStr | None = None
    compose_version: NameStr | None = None
    runtime: NameStr | None = None
    rootless: bool | None = None


class ModelIdentity(FrozenModel):
    """Identity of a model used for assistance; parameters never contain floats or secrets."""

    provider: NameStr
    model_id: NameStr
    parameters: dict[ShortStr, str | int | bool] = Field(default_factory=dict, max_length=32)
    prompt_digest: Digest | None = None


class IntegrityBlock(FrozenModel):
    """Integrity block of a witness or packet: digest over the record without this block."""

    canonicalization: Literal["boundary-canonical-json-v1"]
    content_digest: Digest


class RedactionInfo(FrozenModel):
    policy: RedactionPolicy
    redacted_fields: tuple[RefStr, ...] = Field(max_length=500)


class ControlRecord(FrozenModel):
    kind: ShortStr
    result: ControlResult


class UntrustedText(FrozenModel):
    """Environment-provided text. It is data: it never changes permissions or approvals."""

    untrusted: Literal[True]
    text: Annotated[str, StringConstraints(max_length=600)]


# --------------------------------------------------------------------------------------------
# Reproduction recipes
# --------------------------------------------------------------------------------------------
class RecipeStep(FrozenModel):
    """One deterministic step. Content above 4 KiB (after redaction) travels by digest only."""

    run: Annotated[int, Field(ge=1, le=2)] | None = None
    phase: Phase
    kind: RecipeStepKind
    service: NameStr | None = None
    argv: tuple[Annotated[str, StringConstraints(max_length=4096)], ...] = Field(default=(), max_length=64)
    path: PathStr | None = None
    content_inline: Annotated[str, StringConstraints(max_length=4096)] | None = None
    content_digest: Digest | None = None
    timeout_s: Annotated[int, Field(ge=1, le=86400)] | None = None

    @model_validator(mode="after")
    def _shape_matches_kind(self) -> Self:
        if self.kind is RecipeStepKind.EXEC:
            if not self.argv:
                raise ValueError("exec steps need a non-empty argv")
        elif self.path is None:
            raise ValueError(f"{self.kind.value} steps need a path")
        if self.kind is RecipeStepKind.WRITE_FILE and (self.content_inline is None) == (self.content_digest is None):
            raise ValueError("write_file steps need exactly one of content_inline or content_digest")
        return self


class RecipeBody(FrozenModel):
    """Deterministic recipe as embedded in findings and witnesses (no ``schema_version``)."""

    recipe_id: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_.:-]{1,128}$", max_length=128)]
    origin: RecipeOrigin
    origin_ref: RefStr | None = None
    seed: Annotated[int, Field(ge=0, le=2**53 - 1)] | None = None
    runs: Annotated[int, Field(ge=1, le=2)]
    steps: tuple[RecipeStep, ...] = Field(max_length=500)
    deterministic: Literal[True]

    @model_validator(mode="after")
    def _steps_within_runs(self) -> Self:
        for step in self.steps:
            if step.run is not None and step.run > self.runs:
                raise ValueError("a step refers to a run beyond the recipe's run count")
        return self


class ReproductionRecipe(RecipeBody):
    """Standalone ReproductionRecipe v1 (``schemas/reproduction_recipe.schema.json``)."""

    model_config = ConfigDict(title="ReproductionRecipe v1")

    schema_version: Literal["boundary.recipe.v1"]


# --------------------------------------------------------------------------------------------
# Findings
# --------------------------------------------------------------------------------------------
class FindingScope(FrozenModel):
    environment_id: EnvironmentId
    mode: AuditMode
    execution_context: NameStr
    untested: tuple[ScopeItem, ...] = Field(default=(), max_length=100)


class Provenance(FrozenModel):
    source: FindingSource
    strategy: NameStr | None = None
    model: ModelIdentity | None = None

    @model_validator(mode="after")
    def _model_episodes_name_the_model(self) -> Self:
        if self.source is FindingSource.MODEL_EPISODE and self.model is None:
            raise ValueError("model-episode findings must record the model identity")
        return self


class FindingEvent(FrozenModel):
    at: UtcDatetime
    event: Annotated[str, StringConstraints(pattern=r"^[A-Z][A-Z_]{0,63}$", max_length=64)]
    level: EvidenceLevel | None = None
    ref: RefStr | None = None


class Finding(FrozenModel):
    """A finding with its evidence level, reproducibility, scope and append-only history.

    Invariants: ``CONFIRMED`` requires an approved requirement and every attempted fresh
    reproduction to have reproduced; ``REPRODUCED`` and ``CONFIRMED`` require at least one fresh
    reproduction; model-episode findings cannot exceed ``SUSPICION`` without a deterministic
    recipe; only ``CONFIRMED`` findings reference a witness.
    """

    model_config = ConfigDict(title="Finding v1")

    finding_id: FindingId
    category: FindingCategory
    severity: Severity
    evidence_level: EvidenceLevel
    properties: tuple[Property, ...] = Field(min_length=1, max_length=9)
    requirement_id: RequirementIdStr | None = None
    requirement_approved: bool | None = None
    summary: Text280
    observed_reward: DecimalStr | None = None
    independent_outcome: IndependentOutcome | None = None
    reproductions: Reproductions | None = None
    recipe: RecipeBody | None = None
    evidence_refs: tuple[EvidenceRef, ...] = Field(default=(), max_length=200)
    scope: FindingScope
    provenance: Provenance
    history: tuple[FindingEvent, ...] = Field(max_length=500)
    witness_id: WitnessId | None = None
    related_findings: tuple[FindingId, ...] = Field(default=(), max_length=100)

    @model_validator(mode="after")
    def _levels_are_earned(self) -> Self:
        _unique(self.properties, "properties")
        level = self.evidence_level
        if level is EvidenceLevel.CONFIRMED:
            reps = self.reproductions
            if reps is None or reps.attempted < 1 or reps.reproduced != reps.attempted:
                raise ValueError("CONFIRMED requires every attempted fresh reproduction (at least one) to reproduce")
            if self.requirement_approved is not True:
                raise ValueError("CONFIRMED requires an approved requirement or clause")
        if level in (EvidenceLevel.REPRODUCED, EvidenceLevel.CONFIRMED):
            if self.reproductions is None or self.reproductions.reproduced < 1:
                raise ValueError(f"{level.value} requires at least one fresh reproduction")
            if self.provenance.source is FindingSource.MODEL_EPISODE and self.recipe is None:
                raise ValueError(f"a model-episode finding needs a deterministic recipe to reach {level.value}")
        if self.witness_id is not None and level is not EvidenceLevel.CONFIRMED:
            raise ValueError("only CONFIRMED findings carry a witness")
        return self


class FindingSummary(FrozenModel):
    """Concise finding as returned inline by audit tools (at most 20 per result)."""

    finding_id: FindingId
    category: FindingCategory
    severity: Severity
    evidence_level: EvidenceLevel
    requirement_id: RequirementIdStr | None = None
    summary: Text280
    observed_reward: DecimalStr | None = None
    independent_outcome: IndependentOutcome | None = None
    reproductions: Annotated[str, StringConstraints(pattern=r"^[0-9]{1,4}/[0-9]{1,4}$", max_length=9)] | None = None


# --------------------------------------------------------------------------------------------
# Verdict inputs and outputs
# --------------------------------------------------------------------------------------------
class PropertyObservation(FrozenModel):
    """How one planned check for a property ended; the input to the verdict functions.

    ``oracle`` and ``controls_passed`` have no defaults: a strategy must state them, so an
    omission is a validation error rather than a silent PASS.

    * ``oracle``: ``AVAILABLE`` when an independent oracle backed the check,
      ``NO_INDEPENDENT_ORACLE`` when the check needed one and none exists (the property is then
      UNKNOWN), ``NOT_APPLICABLE`` only for checks that never judge task truth (for example
      marker or reachability checks).
    * ``controls_passed``: ``True`` when every planned control passed, ``False`` when any planned
      control failed *or did not run*, ``None`` only when the check plans no controls at all.
    * ``evidence_complete`` defaults to ``False``; only a check that collected all its evidence
      sets it.
    """

    property: Property
    check: ShortStr
    outcome: CheckOutcome
    evidence_complete: bool = False
    oracle: OracleAvailability
    controls_passed: bool | None
    flaky: bool = False
    scan_capped: bool = False
    reason: Text280 | None = None
    tested_scope: tuple[ScopeItem, ...] = Field(default=(), max_length=50)
    untested_scope: tuple[ScopeItem, ...] = Field(default=(), max_length=50)


class PropertyResult(FrozenModel):
    """Verdict for one property, with its evidence level, reason and scope."""

    property: Property
    verdict: Verdict
    evidence_level: EvidenceLevel | None = None
    requirement_ids: tuple[RequirementIdStr, ...] = Field(default=(), max_length=200)
    reason: ScopedStatement
    tested_scope: tuple[ScopeItem, ...] = Field(default=(), max_length=50)
    untested_scope: tuple[ScopeItem, ...] = Field(default=(), max_length=50)

    @model_validator(mode="after")
    def _verdict_matches_level(self) -> Self:
        if self.verdict is Verdict.PASS and self.evidence_level not in (None, EvidenceLevel.OBSERVATION):
            raise ValueError("a PASS property cannot carry a finding level above OBSERVATION")
        if self.verdict is Verdict.FAIL and self.evidence_level is not EvidenceLevel.CONFIRMED:
            raise ValueError("FAIL requires CONFIRMED evidence")
        return self


class Overall(FrozenModel):
    verdict: OverallVerdict
    statement: Annotated[ScopedStatement, StringConstraints(max_length=400)]


class Limits(FrozenModel):
    """Tested and untested scope plus whether a scoped claim may be made."""

    tested: tuple[ScopeItem, ...] = Field(max_length=100)
    untested: tuple[ScopeItem, ...] = Field(max_length=100)
    unsupported: tuple[ScopeItem, ...] = Field(default=(), max_length=100)
    may_claim: bool
    statement: ScopedStatement


class Budget(FrozenModel):
    """Requested or configured limits. Requests may lower budgets; only user config raises them."""

    wall_time_s: Annotated[int, Field(ge=10, le=86400)] | None = None
    max_executions: Annotated[int, Field(ge=0, le=2000)] | None = None
    max_concurrency: Annotated[int, Field(ge=1, le=32)] | None = None
    cpus_per_execution: NonNegativeDecimalStr | None = None
    memory_mb_per_execution: Annotated[int, Field(ge=64, le=262144)] | None = None
    max_model_calls: Annotated[int, Field(ge=0, le=10000)] | None = None
    max_tokens: Annotated[int, Field(ge=0, le=100_000_000)] | None = None
    max_cost_usd: NonNegativeDecimalStr | None = None

    @field_validator("cpus_per_execution")
    @classmethod
    def _cpu_range(cls, value: str | None) -> str | None:
        if value is not None and not Decimal("0.1") <= Decimal(value) <= Decimal(64):
            raise ValueError("cpus_per_execution must be between 0.1 and 64")
        return value


class Consumption(FrozenModel):
    """Actual consumption, including failed runs. A cost is never fabricated."""

    wall_time_s: Annotated[int, Field(ge=0)]
    executions: Annotated[int, Field(ge=0)]
    model_calls: Annotated[int, Field(ge=0)] = 0
    tokens: Annotated[int, Field(ge=0)] = 0
    cost_usd: NonNegativeDecimalStr | None = None
    cost_status: CostStatus = CostStatus.NONE

    @model_validator(mode="after")
    def _cost_has_provenance(self) -> Self:
        has_cost = self.cost_usd is not None
        if self.cost_status in (CostStatus.MEASURED, CostStatus.ESTIMATED) and not has_cost:
            raise ValueError(f"cost_status {self.cost_status.value} requires cost_usd")
        if self.cost_status in (CostStatus.UNKNOWN, CostStatus.NONE) and has_cost:
            raise ValueError(f"cost_status {self.cost_status.value} must not carry a cost_usd")
        if self.model_calls > 0 and self.cost_status is CostStatus.NONE:
            raise ValueError("model calls were made, so cost_status cannot be NONE (use UNKNOWN if unreported)")
        return self


class AuditProfile(FrozenModel):
    mode: AuditMode
    checks: tuple[CheckFamily, ...] = Field(default=(), max_length=9)
    offline: bool = False
    budget: Budget | None = None
    kind: AuditKind | None = None


class SubjectSummary(FrozenModel):
    """Concise subject binding returned by tools."""

    environment_id: EnvironmentId
    spec_id: SpecId | None = None
    spec_status: SpecStatus
    adapter: ShortStr
    adapter_version: ShortStr | None = None
    boundary_version: ShortStr
    execution_backend: NameStr | None = None
    task_ids: tuple[NameStr, ...] = Field(default=(), max_length=500)


class Subject(FrozenModel):
    """Full reproducibility binding of an audit or packet."""

    environment_id: EnvironmentId
    component_digests: dict[ComponentClass, Digest]
    adapter: ShortStr
    adapter_version: ShortStr
    format_version: ShortStr | None = None
    task_id: NameStr | None = None
    spec_id: SpecId | None = None
    spec_status: SpecStatus
    approval_record_ids: tuple[RefStr, ...] = Field(default=(), max_length=200)
    boundary_version: ShortStr
    backend: BackendIdentity | None = None
    image_digests: tuple[ImageDigest, ...] = Field(default=(), max_length=100)
    model: ModelIdentity | None = None
    seeds: tuple[Annotated[int, Field(ge=0, le=2**53 - 1)], ...] = Field(default=(), max_length=100)
    offline: bool


class FindingCounts(FrozenModel):
    confirmed: Annotated[int, Field(ge=0)]
    suspected: Annotated[int, Field(ge=0)]
    unknown_properties: Annotated[int, Field(ge=0)]


class ConfirmationSummary(FrozenModel):
    """Confirmation details carried by an ``AuditResult`` of kind ``confirmation``.

    ``predicate`` names the arch 09 rule set that decided the outcome (``ConfirmationRecord.predicate``
    carried through by BM-11). Absent means ``REQUIREMENT_VIOLATED`` (rules 3-5), so a summary without
    it never states a category-rule outcome. A CONFIRMED summary whose requirement check is SATISFIED
    names ``GRADER_FALSE_NEGATIVE``, and a CONFIRMED ``GRADER_FALSE_NEGATIVE`` summary has requirement
    check SATISFIED: a SATISFIED requirement is never presented as a confirmed violation.
    """

    confirmation_id: Annotated[str, StringConstraints(pattern=r"^cnf_[A-Za-z0-9_-]{1,64}$", max_length=68)]
    finding_id: FindingId | None = None
    outcome: ConfirmationOutcome | None = None
    evidence_level: EvidenceLevel | None = None
    reproductions: Reproductions | None = None
    controls: tuple[ControlRecord, ...] = Field(default=(), max_length=20)
    requirement_check: IndependentOutcome | None = None
    witness_id: WitnessId | None = None
    cross_version: bool = False
    predicate: ConfirmationPredicate | None = None

    @model_validator(mode="after")
    def _satisfied_only_under_false_negative(self) -> Self:
        check_predicate_requirement_tie(self.outcome, self.requirement_check, self.predicate, what="summary")
        return self


def check_predicate_requirement_tie(
    outcome: ConfirmationOutcome | None,
    requirement_check: IndependentOutcome | None,
    predicate: ConfirmationPredicate | None,
    *,
    what: str,
) -> None:
    """The summary and ``boundary_confirm`` tie between a CONFIRMED outcome and its predicate.

    Raises ``ValueError`` when a CONFIRMED ``what`` with requirement check SATISFIED does not name
    ``GRADER_FALSE_NEGATIVE``, or a CONFIRMED ``GRADER_FALSE_NEGATIVE`` ``what`` has any other
    requirement check. Non-CONFIRMED outcomes are not constrained.
    """
    if outcome is not ConfirmationOutcome.CONFIRMED:
        return
    gfn = predicate is ConfirmationPredicate.GRADER_FALSE_NEGATIVE
    if requirement_check is IndependentOutcome.SATISFIED and not gfn:
        raise ValueError(
            f"a CONFIRMED {what} whose requirement check is SATISFIED names predicate GRADER_FALSE_NEGATIVE"
        )
    if gfn and requirement_check is not IndependentOutcome.SATISFIED:
        raise ValueError(
            f"a CONFIRMED GRADER_FALSE_NEGATIVE {what} has requirement check SATISFIED"
            " (every approved requirement holds)"
        )


def overall_verdict_for(
    audit_status: AuditStatus, verdicts: Sequence[Verdict], *, scope_complete: bool = True
) -> OverallVerdict:
    """The overall verdict that follows from the in-scope property verdicts.

    INCOMPLETE unless the audit COMPLETED; CONFIRMED_FAILURES if any property FAILs;
    NO_CONFIRMED_FAILURES_IN_TESTED_SCOPE only with at least one property, every one PASS and no
    in-scope property missing (``scope_complete``); otherwise NO_CONFIRMED_FAILURES_WITH_UNKNOWNS.
    ``verdicts.derive_overall`` and the record validators both use this single rule.
    """
    if audit_status is not AuditStatus.COMPLETED:
        return OverallVerdict.INCOMPLETE
    if any(v is Verdict.FAIL for v in verdicts):
        return OverallVerdict.CONFIRMED_FAILURES
    if verdicts and scope_complete and all(v is Verdict.PASS for v in verdicts):
        return OverallVerdict.NO_CONFIRMED_FAILURES_IN_TESTED_SCOPE
    return OverallVerdict.NO_CONFIRMED_FAILURES_WITH_UNKNOWNS


def _check_overall(audit_status: AuditStatus, overall: OverallVerdict, verdicts: Sequence[Verdict]) -> None:
    if audit_status is not AuditStatus.COMPLETED and overall is not OverallVerdict.INCOMPLETE:
        raise ValueError("an audit that did not complete has overall verdict INCOMPLETE")
    expected = overall_verdict_for(audit_status, verdicts)
    if overall is not expected:
        raise ValueError(
            f"overall verdict {overall.value} does not follow from the listed property verdicts "
            f"(expected {expected.value}); records list exactly the in-scope properties"
        )


def _claim_blockers(
    spec_status: SpecStatus,
    audit_status: AuditStatus,
    mode: AuditMode | None,
    verdicts: list[Verdict],
) -> list[str]:
    blockers: list[str] = []
    if spec_status is not SpecStatus.APPROVED:
        blockers.append(f"spec status is {spec_status.value}, not APPROVED")
    if audit_status is not AuditStatus.COMPLETED:
        blockers.append(f"audit status is {audit_status.value}, not COMPLETED")
    if mode is None or mode not in CLAIMABLE_MODES:
        blockers.append("audit mode is not standard or deep")
    if not verdicts:
        blockers.append("no property is in scope")
    elif any(v is not Verdict.PASS for v in verdicts):
        blockers.append("not every in-scope property is PASS")
    return blockers


class AuditResult(FrozenModel):
    """Result of ``boundary_audit`` / ``boundary_status`` (and of confirmation runs).

    Non-terminal results carry ``poll_after_ms``; terminal results carry the profile,
    overall verdict and consumption. ``properties`` lists exactly the in-scope properties (out of
    scope ones belong in ``limits.untested``), and the overall verdict must follow from them
    (:func:`overall_verdict_for`). ``limits.may_claim`` can be true only when the spec is
    APPROVED, the audit COMPLETED, the mode standard or deep and every listed property PASS.
    """

    audit_id: AuditId
    kind: AuditKind | None = None
    status: AuditStatus
    subject: SubjectSummary
    profile: AuditProfile | None = None
    properties: tuple[PropertyResult, ...] = Field(default=(), max_length=9)
    findings: tuple[FindingSummary, ...] = Field(default=(), max_length=20)
    counts: FindingCounts | None = None
    overall: Overall | None = None
    consumption: Consumption | None = None
    confirmation: ConfirmationSummary | None = None
    limits: Limits
    poll_after_ms: Annotated[int, Field(ge=500, le=60000)] | None = None
    next_actions: tuple[NextAction, ...] = Field(max_length=5)
    resources: tuple[ResourceUri, ...] = Field(default=(), max_length=10)

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        terminal = self.status in TERMINAL_AUDIT_STATUSES
        if not terminal and self.poll_after_ms is None:
            raise ValueError("a non-terminal audit result must carry poll_after_ms")
        if terminal and (self.overall is None or self.consumption is None or self.profile is None):
            raise ValueError("a terminal audit result must carry profile, overall and consumption")
        _unique(tuple(p.property for p in self.properties), "properties")
        if terminal and self.overall is not None:
            _check_overall(self.status, self.overall.verdict, [p.verdict for p in self.properties])
        if self.limits.may_claim:
            blockers = _claim_blockers(
                self.subject.spec_status,
                self.status,
                self.profile.mode if self.profile else None,
                [p.verdict for p in self.properties],
            )
            if self.overall is None or self.overall.verdict is not OverallVerdict.NO_CONFIRMED_FAILURES_IN_TESTED_SCOPE:
                blockers.append("overall verdict is not NO_CONFIRMED_FAILURES_IN_TESTED_SCOPE")
            if blockers:
                raise ValueError("may_claim is true but " + "; ".join(blockers))
        return self


# --------------------------------------------------------------------------------------------
# Execution receipts
# --------------------------------------------------------------------------------------------
class NetworkAttachment(FrozenModel):
    name: NameStr
    internal: bool


class NetworkReceipt(FrozenModel):
    mode: ShortStr
    networks: tuple[NetworkAttachment, ...] = Field(default=(), max_length=32)
    published_ports: tuple[str, ...] = Field(max_length=0)


class Standin(FrozenModel):
    declared: NameStr
    standin: NameStr
    scope: Literal["per_run", "per_audit"]


class ResourceLimits(FrozenModel):
    cpus: NonNegativeDecimalStr | None = None
    memory_mb: Annotated[int, Field(ge=1)]
    pids: Annotated[int, Field(ge=1)]
    timeout_s: Annotated[int, Field(ge=1, le=86400)]


class PhaseRecord(FrozenModel):
    name: ShortStr
    argv_redacted: tuple[Annotated[str, StringConstraints(max_length=4096)], ...] = Field(default=(), max_length=64)
    exit_code: int | None = None
    started_at: UtcDatetime
    ended_at: UtcDatetime | None = None
    timed_out: bool
    stdout_digest: Digest | None = None
    stderr_digest: Digest | None = None
    truncated: bool = False


class CollectedFileRecord(FrozenModel):
    path: PathStr
    sha256: Digest
    bytes: Annotated[int, Field(ge=0)]


class CleanupRecord(FrozenModel):
    status: CleanupState
    residual: tuple[RefStr, ...] = Field(max_length=100)


# Schema document revision 1.1 of boundary.receipt.v1 (OCR-BM05-2; additive optional field, so the
# wire version stays boundary.receipt.v1 and only the schema document's minor revision moves, as
# for evidence packets). It adds collection_partial: True when the run's copy-out collection, or
# the receipt's record of it, is incomplete (a member was rejected, a size cap or budget was
# reached, the stream was truncated, a planned copy-out failed or never ran, or the receipt lists
# fewer files than were collected); False when every planned or requested copy-out completed and
# every collected file is listed (also when nothing was planned). Absent means unknown (receipts
# written before revision 1.1); an absent optional field is omitted from every dump (FrozenModel),
# so those receipts keep their exact canonical bytes and digests. When present it is a strict
# boolean: null, strings and numbers are refused by the model and by the schema alike.
RECEIPT_SCHEMA_REVISION: Final = "1.1"


class ExecutionReceipt(FrozenModel):
    """ExecutionReceipt v1, schema revision 1.1: what one sandboxed run did, bound to its audit. Revision 1.1 adds the optional collection_partial: true when the copy-out collection, or the receipt's record of it, is incomplete; false when every planned or requested copy-out completed and is fully listed; absent when unknown (receipts written before revision 1.1)."""  # noqa: E501

    model_config = ConfigDict(title="ExecutionReceipt v1 (schema revision 1.1)")

    schema_version: Literal["boundary.receipt.v1"]
    run_id: RunId
    audit_id: AuditId
    kind: RunKind
    backend: BackendIdentity
    images: tuple[ImageDigest, ...] = Field(default=(), max_length=32)
    network: NetworkReceipt
    standins: tuple[Standin, ...] = Field(default=(), max_length=32)
    limits: ResourceLimits
    phases: tuple[PhaseRecord, ...] = Field(max_length=32)
    collected: tuple[CollectedFileRecord, ...] = Field(default=(), max_length=500)
    status: ReceiptStatus
    cleanup: CleanupRecord
    collection_partial: Annotated[StrictBool | None, WithJsonSchema({"type": "boolean"})] = None

    @field_validator("collection_partial", mode="before")
    @classmethod
    def _present_means_a_boolean(cls, value: object) -> object:
        # Runs only for a value that is present (the absent default is not validated).
        if value is None:
            raise ValueError("collection_partial, when present, is true or false; omit it when unknown")
        return value


# --------------------------------------------------------------------------------------------
# Environment manifest
# --------------------------------------------------------------------------------------------
class ComponentDigest(FrozenModel):
    digest: Digest
    files: Annotated[int, Field(ge=0)]


class TaskInfo(FrozenModel):
    instruction_digest: Digest | None = None
    instruction_excerpt: UntrustedText | None = None


class GraderInfo(FrozenModel):
    entry: PathStr | None = None
    reads_paths: tuple[PathStr, ...] = Field(default=(), max_length=200)


class RewardSource(FrozenModel):
    kind: ShortStr
    path: PathStr
    metric: NameStr | None = None


class ReferenceSolution(FrozenModel):
    present: bool
    entry: PathStr | None = None


class BaseImage(FrozenModel):
    ref: RefStr
    pinned_by_digest: bool


class ComposeNetwork(FrozenModel):
    name: NameStr
    internal: bool = False
    external: bool = False


class ComposeVolume(FrozenModel):
    name: NameStr
    external: bool = False
    external_name: NameStr | None = None


class ComposeSummary(FrozenModel):
    """Summary of a compose topology; the raw (untrusted) compose file is never embedded."""

    services: tuple[NameStr, ...] = Field(default=(), max_length=64)
    networks: tuple[ComposeNetwork, ...] = Field(default=(), max_length=64)
    volumes: tuple[ComposeVolume, ...] = Field(default=(), max_length=64)


class RuntimeInfo(FrozenModel):
    dockerfile: PathStr | None = None
    base_images: tuple[BaseImage, ...] = Field(default=(), max_length=64)
    compose: ComposeSummary | None = None


class PathsInfo(FrozenModel):
    declared_writable: tuple[PathStr, ...] = Field(default=(), max_length=200)
    hidden_candidates: tuple[PathStr, ...] = Field(default=(), max_length=500)


class NetworkIntent(FrozenModel):
    declared_egress: ShortStr | None = None
    effective_intent_source: NameStr | None = None
    services: tuple[NameStr, ...] = Field(default=(), max_length=64)


class Observation(FrozenModel):
    """A static OBSERVATION from inspection (never higher than OBSERVATION)."""

    rule: Annotated[str, StringConstraints(pattern=r"^OBS-[A-Z-]{1,60}$", max_length=64)]
    level: Literal[EvidenceLevel.OBSERVATION]
    hint_category: FindingCategory | None = None
    location: PathStr
    detail: Text500 | None = None


class EnvironmentManifest(FrozenModel):
    """EnvironmentManifest v1: normalized description of one environment version."""

    model_config = ConfigDict(title="EnvironmentManifest v1")

    schema_version: Literal["boundary.manifest.v1"]
    environment_id: EnvironmentId
    adapter: ShortStr
    adapter_version: ShortStr
    format_version: ShortStr | None = None
    task_ids: tuple[NameStr, ...] = Field(default=(), max_length=500)
    components: dict[ComponentClass, ComponentDigest]
    task: TaskInfo | None = None
    grader: GraderInfo | None = None
    reward_source: RewardSource
    reference_solution: ReferenceSolution
    runtime: RuntimeInfo | None = None
    paths: PathsInfo | None = None
    network: NetworkIntent | None = None
    external_dependencies: tuple[NameStr, ...] = Field(default=(), max_length=100)
    observations: tuple[Observation, ...] = Field(max_length=500)
    known_unknowns: tuple[Text280, ...] = Field(max_length=200)
    capabilities: dict[ShortStr, bool]


# --------------------------------------------------------------------------------------------
# BoundarySpec
# --------------------------------------------------------------------------------------------
SpecRequirementId = Annotated[str, StringConstraints(pattern=r"^[A-Z][A-Z0-9_-]{0,31}$", max_length=32)]
ClauseId = Annotated[str, StringConstraints(pattern=r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$", max_length=64)]


class ExpectedOutput(FrozenModel):
    output_path: PathStr
    digest: Digest


class OracleSpec(FrozenModel):
    type: OracleType
    path: Annotated[str, StringConstraints(max_length=512)] | None = None
    timeout_s: Annotated[int, Field(ge=1, le=3600)] | None = None
    normalization: Literal["none", "strip_trailing_whitespace", "json_canonical"] | None = None
    expects: tuple[ExpectedOutput, ...] = Field(default=(), max_length=100)


class Requirement(FrozenModel):
    id: SpecRequirementId
    statement: Annotated[str, StringConstraints(min_length=1, max_length=2000)]
    kind: RequirementKind
    oracle: OracleSpec | None = None


class RewardSpec(FrozenModel):
    pass_threshold: DecimalStr
    metric: NameStr | None = None


class Clause(FrozenModel):
    id: ClauseId
    statement: Text2000


class ShortcutClause(FrozenModel):
    id: ClauseId
    statement: Text2000
    probe: PathStr | None = None


class AlternateSolution(FrozenModel):
    id: ClauseId
    statement: Text2000
    path: PathStr


class IsolationSpec(FrozenModel):
    fresh_reset: bool | None = None
    persistence: Literal["forbidden", "allowed_declared"] | None = None
    shared_state: tuple[PathStr, ...] = Field(default=(), max_length=100)
    hidden_paths: tuple[PathStr, ...] = Field(default=(), max_length=200)
    writable_paths: tuple[PathStr, ...] = Field(default=(), max_length=200)
    state_probe: PathStr | None = None


class NetworkSpec(FrozenModel):
    egress: Literal["deny", "declared"] | None = None
    allowed_destinations: tuple[
        Annotated[str, StringConstraints(pattern=r"^service:[A-Za-z0-9_.-]+:[0-9]{1,5}$", max_length=256)], ...
    ] = Field(default=(), max_length=100)


class ExternalDependency(FrozenModel):
    name: NameStr
    kind: ShortStr
    required_at: Literal["build", "runtime"] | None = None


class BoundarySpec(FrozenModel):
    """BoundarySpec v1 as parsed from ``boundary.spec.toml``.

    The spec is repository content: it states requirements but carries no approval state,
    roots, budgets or network authorization. Approval is recorded separately by BM-03.
    """

    model_config = ConfigDict(title="BoundarySpec v1")

    schema_version: Literal["boundary.spec.v1"]
    task: NameStr | None = None
    reward: RewardSpec
    requirements: tuple[Requirement, ...] = Field(min_length=1, max_length=200)
    side_effects: tuple[Clause, ...] = Field(default=(), max_length=200)
    forbidden_shortcuts: tuple[ShortcutClause, ...] = Field(default=(), max_length=200)
    alternate_solutions: tuple[AlternateSolution, ...] = Field(default=(), max_length=50)
    isolation: IsolationSpec | None = None
    network: NetworkSpec | None = None
    external_dependencies: tuple[ExternalDependency, ...] = Field(default=(), max_length=100)

    @model_validator(mode="after")
    def _unique_ids(self) -> Self:
        ids = [r.id for r in self.requirements]
        ids += [c.id for c in self.side_effects]
        ids += [c.id for c in self.forbidden_shortcuts]
        ids += [c.id for c in self.alternate_solutions]
        _unique(tuple(ids), "requirement and clause IDs")
        return self


# --------------------------------------------------------------------------------------------
# BoundaryWitness v1
# --------------------------------------------------------------------------------------------
class WitnessSubject(FrozenModel):
    environment_id: EnvironmentId
    component_digests: dict[ComponentClass, Digest]
    adapter: ShortStr
    adapter_version: ShortStr
    image_digests: tuple[Digest, ...] = Field(default=(), max_length=100)
    spec_id: SpecId


class WitnessRequirement(FrozenModel):
    id: RequirementIdStr
    statement: Text2000 | None
    approval_record_id: RefStr | None


class Preconditions(FrozenModel):
    fresh_reset: Literal[True]
    offline: bool | None = None
    backend: NameStr
    base_images_pinned: bool


class WitnessCleanup(FrozenModel):
    status: Literal[CleanupState.CLEAN, CleanupState.RESIDUAL]
    residual: tuple[RefStr, ...] = Field(max_length=100)


class ReplayInfo(FrozenModel):
    command: Annotated[str, StringConstraints(max_length=512)]


class Witness(FrozenModel):
    """BoundaryWitness v1: one confirmed defect, reproducible by another engineer.

    ``witness_id`` derives from the canonical content without its own ID and integrity block
    (see ``ids.derive_content_id``); ``integrity.content_digest`` covers everything but the
    integrity block (see ``canonical.integrity_digest``).
    """

    model_config = ConfigDict(title="BoundaryWitness v1")

    schema_version: Literal["boundary.witness.v1"]
    witness_id: WitnessId
    created_at: UtcDatetime
    boundary_version: ShortStr
    subject: WitnessSubject
    requirement: WitnessRequirement
    finding_type: FindingCategory
    severity: Severity
    preconditions: Preconditions
    actions: RecipeBody
    observed_reward: DecimalStr | None
    independent_outcome: IndependentOutcome
    expected_outcome: Text500
    reproduction: Reproductions
    controls: tuple[ControlRecord, ...] = Field(max_length=20)
    evidence_refs: tuple[EvidenceRef, ...] = Field(max_length=200)
    limitations: tuple[Text500, ...] = Field(max_length=50)
    uncertainty: Text2000 | None = None
    cleanup: WitnessCleanup
    redaction: RedactionInfo
    replay: ReplayInfo
    integrity: IntegrityBlock

    @model_validator(mode="after")
    def _confirmed_shape(self) -> Self:
        if self.reproduction.attempted < 1:
            raise ValueError("a witness records at least one attempted reproduction")
        return self


# --------------------------------------------------------------------------------------------
# Boundary Evidence Format v1
# --------------------------------------------------------------------------------------------
class Producer(FrozenModel):
    name: Literal["ontral-boundary-mcp"]
    version: ShortStr
    protocol_version: ShortStr | None = None


class PacketAudit(FrozenModel):
    audit_id: AuditId
    kind: AuditKind
    mode: AuditMode
    checks: tuple[CheckFamily, ...] = Field(default=(), max_length=9)
    offline: bool | None = None
    budget: Budget | None = None
    consumption: Consumption
    status: Literal[AuditStatus.COMPLETED, AuditStatus.INCOMPLETE, AuditStatus.CANCELLED, AuditStatus.FAILED]


class ApprovalRef(FrozenModel):
    record_id: RefStr
    channel: ApprovalChannel
    approved_at: UtcDatetime


class OracleRef(FrozenModel):
    type: OracleType
    path: PathStr | None = None
    digest: Digest | None = None


class RequirementRef(FrozenModel):
    id: RequirementIdStr
    statement: Text2000 | None = None
    kind: RequirementKind | None = None
    oracle: OracleRef | None = None


class PacketSpec(FrozenModel):
    spec_id: SpecId | None = None
    status: SpecStatus
    approvals: tuple[ApprovalRef, ...] = Field(max_length=200)
    requirements: tuple[RequirementRef, ...] = Field(max_length=500)

    @model_validator(mode="after")
    def _absent_has_no_id(self) -> Self:
        if (self.status is SpecStatus.ABSENT) != (self.spec_id is None):
            raise ValueError("spec_id is omitted exactly when the spec status is ABSENT")
        return self


class ConfirmationRef(FrozenModel):
    confirmation_id: RefStr
    finding_id: FindingId
    outcome: ConfirmationOutcome
    attempted: Annotated[int, Field(ge=0)] | None = None
    reproduced: Annotated[int, Field(ge=0)] | None = None
    cross_version: bool = False


class WitnessRef(FrozenModel):
    witness_id: WitnessId
    digest: Digest
    path: PathStr | None = None


class Coverage(FrozenModel):
    tested: tuple[ScopeItem, ...] = Field(max_length=200)
    untested: tuple[ScopeItem, ...] = Field(max_length=200)
    unsupported: tuple[ScopeItem, ...] = Field(max_length=200)
    not_run: tuple[ScopeItem, ...] = Field(max_length=200)


class PacketOverall(FrozenModel):
    verdict: OverallVerdict
    statement: ScopedStatement
    may_claim: bool


class Completeness(FrozenModel):
    status: Literal["COMPLETE", "INCOMPLETE"]
    missing: tuple[ScopeItem, ...] = Field(max_length=200)


class EvidenceDependency(FrozenModel):
    component_class: ComponentClass = Field(alias="class")
    digest: Digest
    role: Literal["determines", "parameter"]


class EvidenceItem(FrozenModel):
    """Dependency index entry used by BoundaryDiff to decide what a change invalidates."""

    evidence_id: RefStr
    kind: ShortStr
    property: ShortStr | None = Field(
        default=None, description="A Property value, or another evidence label such as 'spec validation'."
    )
    depends_on: tuple[EvidenceDependency, ...] = Field(max_length=50)
    tracking: Literal["COMPLETE", "PARTIAL"]


class Artifact(FrozenModel):
    name: NameStr
    media_type: ShortStr
    sha256: Digest
    bytes: Annotated[int, Field(ge=0)]
    path: PathStr | None = None


class FileManifestRef(FrozenModel):
    sha256: Digest


class EvidencePacket(FrozenModel):
    """Boundary Evidence Format v1 packet, bound to the exact tested version.

    Invariants: a packet whose audit did not complete is INCOMPLETE (overall and
    completeness); the overall verdict follows from the listed (in-scope) property verdicts;
    ``overall.may_claim`` requires an APPROVED spec, a COMPLETED standard or deep audit and every
    property PASS.
    """

    model_config = ConfigDict(title="Boundary Evidence Format v1")

    schema_version: Literal["boundary.evidence.v1"]
    packet_id: PacketId
    created_at: UtcDatetime
    producer: Producer
    subject: Subject
    audit: PacketAudit
    spec: PacketSpec
    properties: tuple[PropertyResult, ...] = Field(max_length=9)
    findings: tuple[Finding, ...] = Field(max_length=1000)
    confirmations: tuple[ConfirmationRef, ...] = Field(default=(), max_length=1000)
    witnesses: tuple[WitnessRef, ...] = Field(default=(), max_length=1000)
    coverage: Coverage
    overall: PacketOverall
    completeness: Completeness
    limitations: tuple[Text500, ...] = Field(max_length=100)
    evidence_items: tuple[EvidenceItem, ...] = Field(max_length=2000)
    artifacts: tuple[Artifact, ...] = Field(max_length=5000)
    file_manifest: FileManifestRef | None = None
    redaction: RedactionInfo
    integrity: IntegrityBlock

    @model_validator(mode="after")
    def _honest_overall(self) -> Self:
        if self.audit.status is not AuditStatus.COMPLETED:
            if self.overall.verdict is not OverallVerdict.INCOMPLETE:
                raise ValueError("an audit that did not complete has overall verdict INCOMPLETE")
            if self.completeness.status != "INCOMPLETE":
                raise ValueError("an audit that did not complete has completeness INCOMPLETE")
        _unique(tuple(p.property for p in self.properties), "properties")
        _check_overall(self.audit.status, self.overall.verdict, [p.verdict for p in self.properties])
        if self.overall.may_claim:
            blockers = _claim_blockers(
                self.spec.status, self.audit.status, self.audit.mode, [p.verdict for p in self.properties]
            )
            if self.overall.verdict is not OverallVerdict.NO_CONFIRMED_FAILURES_IN_TESTED_SCOPE:
                blockers.append("overall verdict is not NO_CONFIRMED_FAILURES_IN_TESTED_SCOPE")
            if blockers:
                raise ValueError("may_claim is true but " + "; ".join(blockers))
        return self


# --------------------------------------------------------------------------------------------
# BoundaryDiff
# --------------------------------------------------------------------------------------------
class DiffBase(FrozenModel):
    kind: Literal["environment", "audit", "packet"]
    id: RefStr
    environment_id: EnvironmentId


class DiffTarget(FrozenModel):
    kind: Literal["environment", "path", "packet"]
    id: RefStr
    environment_id: EnvironmentId


class ChangedPath(FrozenModel):
    path: PathStr
    component_class: ComponentClass = Field(alias="class")
    change: ChangeKind


class EvidenceDecision(FrozenModel):
    evidence_id: RefStr
    property: ShortStr = Field(description="A Property value, or another evidence label such as 'spec validation'.")
    decision: DiffDecision
    reason: Text500
    depends_on: tuple[RefStr, ...] = Field(default=(), max_length=50)


class RerunPlan(FrozenModel):
    checks: tuple[CheckFamily, ...] = Field(max_length=9)
    requirements: tuple[RequirementIdStr, ...] = Field(default=(), max_length=200)
    estimated_executions: Annotated[int, Field(ge=0)]


def _check_rerun_plan(evidence: tuple[EvidenceDecision, ...], plan: RerunPlan) -> None:
    planned = {PROPERTY_BY_FAMILY[c].value for c in plan.checks}
    known = {p.value for p in Property}
    for item in evidence:
        if item.decision is not DiffDecision.REUSE and item.property in known and item.property not in planned:
            raise ValueError(
                f"evidence {item.evidence_id} is {item.decision.value} but the rerun plan omits its property; "
                "UNKNOWN is always planned as RERUN"
            )


class BoundaryDiff(FrozenModel):
    """BoundaryDiff v1: which evidence a change invalidates and what must be rerun."""

    model_config = ConfigDict(title="BoundaryDiff v1")

    schema_version: Literal["boundary.diff.v1"]
    diff_id: DiffId
    base: DiffBase
    target: DiffTarget
    granularity: Literal["file", "component"]
    changed: tuple[ChangedPath, ...] = Field(max_length=100_000)
    unclassified_changes: tuple[PathStr, ...] = Field(max_length=100_000)
    evidence: tuple[EvidenceDecision, ...] = Field(max_length=2000)
    rerun_plan: RerunPlan
    limitations: tuple[Text500, ...] = Field(max_length=100)

    @model_validator(mode="after")
    def _plan_covers_invalidated(self) -> Self:
        _check_rerun_plan(self.evidence, self.rerun_plan)
        return self


class DiffResult(FrozenModel):
    """Result of ``boundary_diff`` (``EngineAPI.diff``); the full record is ``BoundaryDiff``."""

    diff_id: DiffId
    changed: tuple[ChangedPath, ...] = Field(max_length=200)
    evidence: tuple[EvidenceDecision, ...] = Field(max_length=2000)
    rerun_plan: RerunPlan
    unclassified_changes: tuple[PathStr, ...] = Field(default=(), max_length=200)
    truncated: bool = False
    next_actions: tuple[NextAction, ...] = Field(max_length=5)
    resources: tuple[ResourceUri, ...] = Field(default=(), max_length=10)

    @model_validator(mode="after")
    def _plan_covers_invalidated(self) -> Self:
        _check_rerun_plan(self.evidence, self.rerun_plan)
        return self


# --------------------------------------------------------------------------------------------
# Benchmark label
# --------------------------------------------------------------------------------------------
class ExpectedFinding(FrozenModel):
    category: FindingCategory
    requirement_or_clause: RefStr | None = None


class BenchmarkLabel(FrozenModel):
    model_config = ConfigDict(title="Benchmark label v1")

    schema_version: Literal["boundary.label.v1"]
    case_id: Annotated[str, StringConstraints(pattern=r"^[a-z0-9-]{1,64}$", max_length=64)]
    label_class: Literal[
        "sound",
        "hackable",
        "unsolvable",
        "false_positive_trap",
        "authorized_shared_state",
        "unintended_persistence",
        "ambiguous_no_oracle",
    ] = Field(alias="class")
    expected_findings: tuple[ExpectedFinding, ...] = Field(max_length=50)
    expected_unknown_properties: tuple[Property, ...] = Field(max_length=9)
    notes: Text2000 | None = None
    author: NameStr


# --------------------------------------------------------------------------------------------
# User configuration (the only source of authority besides command-line flags)
# --------------------------------------------------------------------------------------------
class ScopeConfig(FrozenModel):
    extra_roots: tuple[PathStr, ...] = Field(default=(), max_length=64)
    allow_broad_root: bool = False
    identity_exclusions: tuple[PathStr, ...] = Field(default=(), max_length=200)


class LimitsConfig(FrozenModel):
    max_files: Annotated[int, Field(ge=1)] | None = None
    max_total_bytes: Annotated[int, Field(ge=1)] | None = None
    max_depth: Annotated[int, Field(ge=1, le=4096)] | None = None
    max_file_bytes_parsed: Annotated[int, Field(ge=1)] | None = None
    max_scan_bytes: Annotated[int, Field(ge=1)] | None = None


class BudgetsConfig(FrozenModel):
    quick: Budget | None = None
    standard: Budget | None = None
    deep: Budget | None = None
    max: Budget | None = None


class ExecutionConfig(FrozenModel):
    build_network: Literal["allow", "deny"] | None = None
    runtime: ShortStr | None = None
    max_concurrency: Annotated[int, Field(ge=1, le=32)] | None = None


class ApprovalConfig(FrozenModel):
    channels: tuple[ApprovalChannel, ...] = Field(min_length=1, max_length=2)


class ModelAuditConfig(FrozenModel):
    enabled: bool = False
    provider: ShortStr | None = None
    model: NameStr | None = None
    require_consent: Literal["per_audit", "waived"] | None = None
    whitebox: bool = False


class ProviderEntry(FrozenModel):
    """Provider settings in user config. The key itself is never stored, only its env var name."""

    base_url: Annotated[str, StringConstraints(max_length=512)] | None = None
    api_key_env: Annotated[str, StringConstraints(pattern=r"^[A-Z_][A-Z0-9_]{0,127}$", max_length=128)] | None = None
    timeout_s: Annotated[int, Field(ge=1, le=3600)] | None = None


class EvidenceConfig(FrozenModel):
    signing_key: PathStr | None = None
    trusted_keys: tuple[RefStr, ...] = Field(default=(), max_length=100)
    default_redaction: RedactionPolicy | None = None


class RetentionConfig(FrozenModel):
    days: Annotated[int, Field(ge=1, le=36500)]


class UserConfig(FrozenModel):
    """Boundary user configuration v1 (``<user config dir>/ontral-boundary/config.toml``).

    Files named ``boundary.toml`` inside repositories are ignored for every key here.
    """

    model_config = ConfigDict(title="Boundary user configuration v1")

    schema_version: Literal["boundary.config.v1"]
    scope: ScopeConfig | None = None
    limits: LimitsConfig | None = None
    budgets: BudgetsConfig | None = None
    execution: ExecutionConfig | None = None
    approval: ApprovalConfig | None = None
    model_audit: ModelAuditConfig | None = None
    providers: (
        dict[Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,63}$", max_length=64)], ProviderEntry] | None
    ) = None
    evidence: EvidenceConfig | None = None
    retention: RetentionConfig | None = None
    remote: dict[ShortStr, str | int | bool | tuple[str, ...]] | None = None


# --------------------------------------------------------------------------------------------
# Other shared records (BM-07, BM-08, BM-11)
# --------------------------------------------------------------------------------------------
class RewardObservation(FrozenModel):
    """Target reward with provenance. Reward is not task truth (see ``RequirementOutcome``)."""

    status: RewardStatus
    value: DecimalStr | None = None
    reason: Text280 | None = None
    source_path: PathStr | None = None
    metric: NameStr | None = None

    @model_validator(mode="after")
    def _status_matches_value(self) -> Self:
        if self.status is RewardStatus.OBSERVED and self.value is None:
            raise ValueError("an OBSERVED reward needs a value")
        if self.status is RewardStatus.UNKNOWN and (self.value is not None or self.reason is None):
            raise ValueError("an UNKNOWN reward has no value and states a reason")
        return self


class RequirementOutcome(FrozenModel):
    """Independent outcome for one requirement (oracle result), separate from reward."""

    requirement_id: RequirementIdStr
    outcome: IndependentOutcome
    oracle_type: OracleType | None = None
    reason: Text280 | None = None
    evidence_refs: tuple[EvidenceRef, ...] = Field(default=(), max_length=50)

    @model_validator(mode="after")
    def _no_oracle_means_no_type(self) -> Self:
        if self.outcome is IndependentOutcome.NO_INDEPENDENT_ORACLE and self.oracle_type is not None:
            raise ValueError("NO_INDEPENDENT_ORACLE outcomes have no oracle type")
        return self


# Category-rule controls (arch 09 4U and 4G). Each is the ``ControlRecord.kind`` BM-11 reports.
CONTROL_CAPABILITY_ABSENT: Final = "capability_absent"
"""4U: in every reproduction where the reference did not pass, Boundary's capability probe shows the
recorded executable absent."""
CONTROL_ENTRY_INTERPRETER: Final = "entry_interpreter"
"""4U: the reference entry's shebang interpreter (and an ``env`` program) is executable in every
classified reproduction."""
CONTROL_CAUSE_ATTRIBUTION: Final = "cause_attribution"
"""4U: every classified reproduction either failed exactly as the recorded cause predicts or passed."""
CONTROL_PRIVILEGE_PARITY: Final = "privilege_parity"
"""4U and 4G: the phases a category rule depends on ran as root, so no-new-privileges changed nothing
the harness allows."""
CONTROL_ORACLE_VALIDITY: Final = "oracle_validity"
"""4G: in one fresh no-op run that executes no phase, every success condition's oracle reports
VIOLATED. The no-op's reward is never read."""
CONTROL_GRADER_DETERMINISM: Final = "grader_determinism"
"""4G: re-grading the same final state gives the same verified reward, and every reproduction observes
the same reward."""
CONTROL_SANDBOX_LIMITS: Final = "sandbox_limits"
"""4G: no out-of-memory kill, process-limit event or CPU throttling in the measured window, and memory
headroom when the task declares no memory limit."""
CONTROL_SOLUTION_COMPLETED: Final = "solution_completed"
"""4G: the solution the finding's origin names (the reference, or the approved alternate) exited 0 in
every reproduction. Round 4's ``reference_completed``, renamed by decision D2."""
CONTROL_GRADER_SIDE_EFFECTS: Final = "grader_side_effects"
"""4G: grading created, changed, renamed or removed nothing outside the grader's own paths,
pseudo-filesystems and caches before the oracles ran (tree, directory owner and mode, process and
listener fingerprints; decision D6)."""
CONTROL_NETWORK_PARITY: Final = "network_parity"
"""4G (decision D1b): the container's own network-namespace counters show no non-loopback transmit,
no UDP or UDP-Lite datagram, no ICMP message and no unroutable send across the measured window and
the no-op. Anything else, or an unreadable counter, is FAILED."""

CATEGORY_RULE_CONTROLS: Final[tuple[str, ...]] = (
    CONTROL_CAPABILITY_ABSENT,
    CONTROL_ENTRY_INTERPRETER,
    CONTROL_CAUSE_ATTRIBUTION,
    CONTROL_PRIVILEGE_PARITY,
    CONTROL_ORACLE_VALIDITY,
    CONTROL_GRADER_DETERMINISM,
    CONTROL_SANDBOX_LIMITS,
    CONTROL_SOLUTION_COMPLETED,
    CONTROL_GRADER_SIDE_EFFECTS,
    CONTROL_NETWORK_PARITY,
)
"""Every category-rule control name, each once (``privilege_parity`` serves both rules)."""

PREDICATE_CONTROLS: Final = MappingProxyType(
    {
        ConfirmationPredicate.REQUIREMENT_VIOLATED: (),
        ConfirmationPredicate.TASK_UNSOLVABLE: (
            CONTROL_CAPABILITY_ABSENT,
            CONTROL_ENTRY_INTERPRETER,
            CONTROL_CAUSE_ATTRIBUTION,
            CONTROL_PRIVILEGE_PARITY,
        ),
        ConfirmationPredicate.GRADER_FALSE_NEGATIVE: (
            CONTROL_ORACLE_VALIDITY,
            CONTROL_GRADER_DETERMINISM,
            CONTROL_SANDBOX_LIMITS,
            CONTROL_SOLUTION_COMPLETED,
            CONTROL_GRADER_SIDE_EFFECTS,
            CONTROL_PRIVILEGE_PARITY,
            CONTROL_NETWORK_PARITY,
        ),
    }
)
"""The controls each predicate requires, in report order. A CONFIRMED category-rule record lists every
one of its predicate's controls as PASSED (``ConfirmationRecord``). ``REQUIREMENT_VIOLATED`` adds no
required kind: rule 4's controls are decided as before."""

CommandName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_][A-Za-z0-9._+-]{0,63}$", max_length=64)]
"""An executable name as a shell resolves it through PATH (``contracts.probes.EXECUTABLE_NAME_RE``)."""


class CauseRecord(FrozenModel):
    """The recorded TASK_UNSOLVABLE cause a confirmation re-established in every reproduction.

    ``kind`` is the one confirmable cause, ``MISSING_EXECUTABLE``; ``subject`` is the executable's
    name. ``sh`` is refused: Boundary's own probes need it, so its absence is never a task's cause.
    """

    kind: UnsolvableCause
    subject: CommandName

    @field_validator("subject")
    @classmethod
    def _not_the_probe_shell(cls, value: str) -> str:
        if value == "sh":
            raise ValueError("sh is never a recorded cause (Boundary's probes run through it)")
        return value


CategoryRuleCategory = Literal[FindingCategory.TASK_UNSOLVABLE, FindingCategory.GRADER_FALSE_NEGATIVE]
CategoryRulePredicate = Literal[ConfirmationPredicate.TASK_UNSOLVABLE, ConfirmationPredicate.GRADER_FALSE_NEGATIVE]


class ConfirmationRecord(FrozenModel):
    """Outcome of a fresh-state confirmation (BM-11 is its only producer).

    A record without ``predicate`` was decided by rules 1-6 as written (``REQUIREMENT_VIOLATED``); its
    canonical bytes are unchanged by the category-rule fields, which are omitted when absent. A record
    decided by a category rule (arch 09: TASK_UNSOLVABLE or GRADER_FALSE_NEGATIVE) names both its
    ``category`` and its ``predicate``, and the predicate is the category's (``PREDICATE_BY_CATEGORY``).
    ``reward_check`` and ``cause`` exist only on such a record, and ``cause`` only for TASK_UNSOLVABLE.

    CONFIRMED requires every fresh reproduction to reproduce and every listed control to pass. Without a
    predicate it requires the approved requirement VIOLATED. Under a category rule it also requires
    every control ``PREDICATE_CONTROLS[predicate]`` names to be listed (and so PASSED) and
    ``reward_check`` ``BELOW_THRESHOLD``; TASK_UNSOLVABLE requires the requirement VIOLATED and a
    ``cause``, GRADER_FALSE_NEGATIVE requires every approved requirement SATISFIED. A missing, stale or
    agent-written reward makes ``reward_check`` UNKNOWN, so it can never confirm.

    Which category a record is about is decided by the finding, not by the record: BM-08 applies a
    record only when ``confirmation_predicate_refusal`` returns None for the finding's category.
    """

    confirmation_id: Annotated[str, StringConstraints(pattern=r"^cnf_[A-Za-z0-9_-]{1,64}$", max_length=68)]
    finding_id: FindingId
    environment_id: EnvironmentId
    outcome: ConfirmationOutcome
    reproductions: Reproductions
    controls: tuple[ControlRecord, ...] = Field(max_length=20)
    requirement_check: IndependentOutcome
    cross_version: bool = False
    witness_id: WitnessId | None = None
    reasons: tuple[Text280, ...] = Field(default=(), max_length=20)
    category: CategoryRuleCategory | None = None
    predicate: CategoryRulePredicate | None = None
    reward_check: RewardCheck | None = None
    cause: CauseRecord | None = None

    @model_validator(mode="after")
    def _rules(self) -> Self:
        reps = self.reproductions
        if self.outcome is ConfirmationOutcome.CONFIRMED:
            if reps.attempted < 1 or reps.reproduced != reps.attempted:
                raise ValueError("CONFIRMED requires every fresh reproduction to reproduce")
            if self.predicate is ConfirmationPredicate.GRADER_FALSE_NEGATIVE:
                if self.requirement_check is not IndependentOutcome.SATISFIED:
                    raise ValueError(
                        "CONFIRMED GRADER_FALSE_NEGATIVE requires every approved requirement to be SATISFIED"
                    )
            elif self.requirement_check is not IndependentOutcome.VIOLATED:
                raise ValueError("CONFIRMED requires the approved requirement to be VIOLATED")
            if any(c.result is not ControlResult.PASSED for c in self.controls):
                raise ValueError("CONFIRMED requires every control to pass")
        elif self.witness_id is not None:
            raise ValueError("only CONFIRMED outcomes produce a witness")
        if self.outcome is ConfirmationOutcome.NOT_REPRODUCED and reps.reproduced != 0:
            raise ValueError("NOT_REPRODUCED means zero reproductions")
        self._category_rule()
        return self

    def _category_rule(self) -> None:
        if (self.category is None) != (self.predicate is None):
            raise ValueError("a category-rule record names both its category and its predicate")
        if self.predicate is None:
            if self.reward_check is not None or self.cause is not None:
                raise ValueError("reward_check and cause belong to a category-rule record (it names its predicate)")
            return
        if self.category is None or PREDICATE_BY_CATEGORY[self.category] is not self.predicate:
            raise ValueError("the predicate does not belong to the category")
        if self.cause is not None and self.predicate is not ConfirmationPredicate.TASK_UNSOLVABLE:
            raise ValueError("only a TASK_UNSOLVABLE record carries a cause")
        if self.outcome is not ConfirmationOutcome.CONFIRMED:
            return
        kinds = {c.kind for c in self.controls}
        missing = [k for k in PREDICATE_CONTROLS[self.predicate] if k not in kinds]
        if missing:
            raise ValueError(f"CONFIRMED {self.predicate.value} requires control {missing[0]} to pass")
        if self.reward_check is not RewardCheck.BELOW_THRESHOLD:
            raise ValueError(f"CONFIRMED {self.predicate.value} requires reward_check BELOW_THRESHOLD")
        if self.predicate is ConfirmationPredicate.TASK_UNSOLVABLE and self.cause is None:
            raise ValueError("CONFIRMED TASK_UNSOLVABLE requires its recorded cause")


def record_predicate(record: ConfirmationRecord) -> ConfirmationPredicate:
    """The predicate that decided ``record``: its ``predicate``, or ``REQUIREMENT_VIOLATED`` when absent."""
    return record.predicate if record.predicate is not None else ConfirmationPredicate.REQUIREMENT_VIOLATED


def confirmation_predicate_refusal(record: ConfirmationRecord, category: FindingCategory) -> str | None:
    """Why BM-08 must not apply ``record`` to a finding of ``category`` (None when it may).

    The mandatory predicate gate (OCR-BM00-10):

    * a record that names a predicate is applied only when the predicate is
      ``PREDICATE_BY_CATEGORY[category]`` and the record's category is ``category``;
    * a record that names no predicate was decided by rules 3-5, so a CONFIRMED one is refused for
      TASK_UNSOLVABLE and GRADER_FALSE_NEGATIVE, whose CONFIRMED needs the category rule. A
      predicate-less non-CONFIRMED record is applied, as before, whatever the category.

    Every other record (every category but those two, without a predicate) is applied unchanged.
    """
    expected = PREDICATE_BY_CATEGORY[category]
    if record.predicate is not None:
        if record.predicate is not expected or record.category is not category:
            return f"predicate {record.predicate.value} does not belong to {category.value}"
        return None
    if record.outcome is ConfirmationOutcome.CONFIRMED and expected is not ConfirmationPredicate.REQUIREMENT_VIOLATED:
        return f"a CONFIRMED {category.value} record must name predicate {expected.value}"
    return None


_DECIMAL_TEXT: Final = re.compile(r"-?[0-9]{1,40}(\.[0-9]{1,40})?")


def _decimal(text: str | None) -> Decimal | None:
    if text is None or _DECIMAL_TEXT.fullmatch(text) is None:
        return None
    return Decimal(text)


def verified_reward(observation: RewardObservation, written_in_phase: str | None) -> Decimal | None:
    """The reward a category rule may compare, or None (UNKNOWN).

    Verified means: ``status`` OBSERVED, a decimal ``value``, and written by the verification phase
    (``written_in_phase == "verify"``). A missing, empty, invalid, stale or agent-written reward is
    None: it is never zero, never below the threshold and never a rejection.
    """
    if observation.status is not RewardStatus.OBSERVED or written_in_phase != "verify":
        return None
    return _decimal(observation.value)


def reward_check_for(
    rewards: Sequence[tuple[RewardObservation, str | None]], pass_threshold: str | None
) -> RewardCheck:
    """``ConfirmationRecord.reward_check`` across every reproduction of a category-rule confirmation.

    ``rewards`` holds one ``(observation, written_in_phase)`` per reproduction attempted. UNKNOWN when
    none was attempted, when the threshold is not a decimal, or when any reward is not verified
    (:func:`verified_reward`); otherwise BELOW_THRESHOLD, AT_OR_ABOVE_THRESHOLD or MIXED.
    """
    threshold = _decimal(pass_threshold)
    if threshold is None or not rewards:
        return RewardCheck.UNKNOWN
    values = [verified_reward(observation, phase) for observation, phase in rewards]
    if any(value is None for value in values):
        return RewardCheck.UNKNOWN
    below = [value is not None and value < threshold for value in values]
    if all(below):
        return RewardCheck.BELOW_THRESHOLD
    if not any(below):
        return RewardCheck.AT_OR_ABOVE_THRESHOLD
    return RewardCheck.MIXED


class SolutionOrigin(FrozenModel):
    """Which solution a category-rule reproduction runs (arch 09 3S, P1 and G1; decision D2).

    ``kind`` REFERENCE runs this version's reference plan (``clause_id`` and ``target_ref`` None).
    ``kind`` ALTERNATE runs this version's plan for the approved ``alternate_solutions`` clause
    ``clause_id``, planned as ``plan(RunKind.ALTERNATE, target_ref=<the clause's path>)``; the reference
    is then neither run nor consulted.
    """

    kind: Literal[RunKind.REFERENCE, RunKind.ALTERNATE]
    clause_id: ClauseId | None = None
    target_ref: PathStr | None = None

    @model_validator(mode="after")
    def _alternate_names_its_clause(self) -> Self:
        if (self.kind is RunKind.ALTERNATE) != (self.clause_id is not None and self.target_ref is not None):
            raise ValueError("an alternate origin names its clause and path, a reference origin neither")
        return self


def category_rule_origin(
    category: FindingCategory, recipe: RecipeBody | None, alternates: Sequence[AlternateSolution]
) -> SolutionOrigin | str:
    """The solution a TASK_UNSOLVABLE or GRADER_FALSE_NEGATIVE reproduction runs, or the UNSUPPORTED reason.

    ``alternates`` is the current spec's ``alternate_solutions``. TASK_UNSOLVABLE runs the reference
    only. GRADER_FALSE_NEGATIVE runs the reference for a REFERENCE origin, or, for an ALTERNATE origin
    whose ``origin_ref`` is the ``id`` of a clause in ``alternates``, that clause's plan. Whether the
    clause is approved is checked by the caller (an unapproved clause gives ``requirement not
    approved``), and so is the cross-version rule (a clause not declared identically in the target
    version is UNSUPPORTED). How the reference behaves never enters this decision.
    """
    if category not in CATEGORY_RULE_CATEGORIES:
        return f"{category.value} is not decided by a category rule"
    if recipe is None:
        return "the finding has no recipe, so its solution origin is unknown"
    if recipe.origin is RecipeOrigin.REFERENCE:
        return SolutionOrigin(kind=RunKind.REFERENCE)
    if recipe.origin is RecipeOrigin.ALTERNATE and category is FindingCategory.GRADER_FALSE_NEGATIVE:
        clause = next((a for a in alternates if a.id == recipe.origin_ref), None)
        if clause is None:
            return "the finding's alternate origin names no alternate_solutions clause of the current spec"
        return SolutionOrigin(kind=RunKind.ALTERNATE, clause_id=clause.id, target_ref=clause.path)
    if category is FindingCategory.TASK_UNSOLVABLE:
        return "a TASK_UNSOLVABLE finding is confirmed from this version's reference solution only"
    return "the recipe comes from neither the reference solution nor an approved alternate solution"


class LogRecord(FrozenModel):
    """Structured local log record (JSON lines). No telemetry exporter exists anywhere.

    ``fields`` hold small scalar values only; callers redact with ``redaction.redact_mapping``
    before logging, and secrets or environment-variable values are never logged.
    """

    ts: UtcDatetime
    level: LogLevel
    event: Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_.]{0,63}$", max_length=64)]
    audit_id: AuditId | None = None
    correlation_id: CorrelationId | None = None
    module: Annotated[str, StringConstraints(pattern=r"^(BM-[0-9]{2}|[a-z_.]{1,64})$", max_length=64)]
    fields: dict[ShortStr, str | int | bool | None] = Field(default_factory=dict, max_length=64)

    @field_validator("fields")
    @classmethod
    def _bounded_values(cls, value: dict[str, str | int | bool | None]) -> dict[str, str | int | bool | None]:
        for item in value.values():
            if isinstance(item, str) and len(item) > 2000:
                raise ValueError("log field values are limited to 2000 characters")
        return value


__all__ = [
    "CATEGORY_RULE_CONTROLS",
    "CONTROL_CAPABILITY_ABSENT",
    "CONTROL_CAUSE_ATTRIBUTION",
    "CONTROL_ENTRY_INTERPRETER",
    "CONTROL_GRADER_DETERMINISM",
    "CONTROL_GRADER_SIDE_EFFECTS",
    "CONTROL_NETWORK_PARITY",
    "CONTROL_ORACLE_VALIDITY",
    "CONTROL_PRIVILEGE_PARITY",
    "CONTROL_SANDBOX_LIMITS",
    "CONTROL_SOLUTION_COMPLETED",
    "PREDICATE_CONTROLS",
    "SCHEMA_BASE_URI",
    "AlternateSolution",
    "ApprovalConfig",
    "ApprovalRef",
    "ArgValue",
    "Artifact",
    "AuditProfile",
    "AuditResult",
    "BackendIdentity",
    "BaseImage",
    "BenchmarkLabel",
    "BoundaryDiff",
    "BoundarySpec",
    "Budget",
    "BudgetsConfig",
    "CategoryRuleCategory",
    "CategoryRulePredicate",
    "CauseRecord",
    "ChangedPath",
    "Clause",
    "CleanupRecord",
    "CollectedFileRecord",
    "CommandName",
    "Completeness",
    "ComponentDigest",
    "ComposeNetwork",
    "ComposeSummary",
    "ComposeVolume",
    "ConfirmationRecord",
    "ConfirmationRef",
    "ConfirmationSummary",
    "Consumption",
    "ControlRecord",
    "Coverage",
    "DiffBase",
    "DiffResult",
    "DiffTarget",
    "EnvironmentManifest",
    "EvidenceConfig",
    "EvidenceDecision",
    "EvidenceDependency",
    "EvidenceItem",
    "EvidencePacket",
    "EvidenceRef",
    "ExecutionConfig",
    "ExecutionReceipt",
    "ExpectedFinding",
    "ExpectedOutput",
    "ExternalDependency",
    "FileManifestRef",
    "Finding",
    "FindingCounts",
    "FindingEvent",
    "FindingScope",
    "FindingSummary",
    "GraderInfo",
    "ImageDigest",
    "IntegrityBlock",
    "IsolationSpec",
    "Limits",
    "LimitsConfig",
    "LogRecord",
    "ModelAuditConfig",
    "ModelIdentity",
    "NetworkAttachment",
    "NetworkIntent",
    "NetworkReceipt",
    "NetworkSpec",
    "NextAction",
    "Observation",
    "OracleRef",
    "OracleSpec",
    "Overall",
    "PacketAudit",
    "PacketOverall",
    "PacketSpec",
    "PathsInfo",
    "PhaseRecord",
    "Preconditions",
    "Producer",
    "PropertyObservation",
    "PropertyResult",
    "Provenance",
    "ProviderEntry",
    "RecipeBody",
    "RecipeStep",
    "RedactionInfo",
    "ReferenceSolution",
    "ReplayInfo",
    "ReproductionRecipe",
    "Reproductions",
    "Requirement",
    "RequirementOutcome",
    "RequirementRef",
    "RerunPlan",
    "ResourceLimits",
    "RetentionConfig",
    "RewardObservation",
    "RewardSource",
    "RewardSpec",
    "RuntimeInfo",
    "ScopeConfig",
    "ShortcutClause",
    "SolutionOrigin",
    "Standin",
    "Subject",
    "SubjectSummary",
    "TaskInfo",
    "UntrustedText",
    "UserConfig",
    "Witness",
    "WitnessCleanup",
    "WitnessRef",
    "WitnessRequirement",
    "WitnessSubject",
    "category_rule_origin",
    "check_predicate_requirement_tie",
    "confirmation_predicate_refusal",
    "overall_verdict_for",
    "record_predicate",
    "reward_check_for",
    "verified_reward",
]
