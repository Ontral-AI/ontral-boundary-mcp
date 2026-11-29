"""Label-blind scoring of finished benchmark audits.

``score(results, suite)`` runs only after every audit of the suite has finished: it refuses a
duplicate, unknown or missing case ID and an unfinished audit, and only then reads the labels
(``suite.read_labels``). It never feeds anything back into an audit.

Definitions (per case, then summed per class, per category and overall):

* A finding *matches* an expected finding when the categories are equal and the reference
  agrees: no reference matches any finding of that category; a reference equal to the finding's
  ``requirement_id`` matches; a clause reference (it contains a ``.``, for example
  ``isolation.persistence``) also matches a finding with no ``requirement_id``, because
  ``FindingSummary`` carries no clause field. Expected and observed findings are paired by a
  maximum matching (each used at most once), first against CONFIRMED findings, then the expected
  findings left over against the unconfirmed ones; ties are broken by label order, then result
  order. The detection, miss and false-positive counts never depend on either order. In a tie,
  *which* left-over expected finding counts as suspected only can (a limit, documented).
* **True positive**: a CONFIRMED finding matching an expected finding.
* **Suspected only**: an expected finding matched only by unconfirmed findings (SUSPICION,
  REPRODUCED, OBSERVATION or a terminal non-confirmation). It is *not* a true positive: it is
  counted as a miss, and the suspected-only count says how many of the misses it accounts for.
* **Miss**: an expected finding with no CONFIRMED match.
* **False positive**: a CONFIRMED finding that matches no expected finding of its case. On sound,
  trap and authorized-shared-state cases every CONFIRMED finding is one.
* **Unconfirmed findings** are counted by level and never as detections or false positives.
* **Unknown properties**: properties with verdict UNKNOWN. An expected-unknown property reported
  PASS or FAIL is counted as an *unknown overclaim*.
* **Cost** comes only from each result's ``consumption``: executions, wall time, model calls and
  tokens are summed; money is summed only when every case reports it, and its status is the
  weakest of the cases' statuses (UNKNOWN if any case's cost is unknown). Nothing is estimated.

A report is a statement about Boundary on this suite only, never about other environments.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Mapping, Sequence
from decimal import Decimal
from typing import Annotated, Final, Literal

from pydantic import BaseModel, ConfigDict, Field

from ontral_boundary import __version__
from ontral_boundary.contracts.enums import (
    TERMINAL_AUDIT_STATUSES,
    CostStatus,
    EvidenceLevel,
    FindingCategory,
    Property,
    Verdict,
)
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.records import AuditResult, BenchmarkLabel, ExpectedFinding, FindingSummary

from .suite import Suite, read_labels

SCOPE_STATEMENT: Final = (
    "A measurement of Boundary on the benchmark suite named here, under the audit results given; "
    "it says nothing about other environments."
)
NonNegative = Annotated[int, Field(ge=0)]
Outcome = Literal["DETECTED", "SUSPECTED_ONLY", "MISSED"]


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class FindingRef(_Frozen):
    """A finding as the report shows it."""

    category: FindingCategory
    requirement_id: str | None = None
    evidence_level: EvidenceLevel
    finding_id: str


class ExpectedOutcome(_Frozen):
    """What happened to one expected finding."""

    category: FindingCategory
    requirement_or_clause: str | None = None
    outcome: Outcome
    matched_by: str | None = None


class CaseCost(_Frozen):
    executions: NonNegative
    wall_time_s: NonNegative
    model_calls: NonNegative
    tokens: NonNegative
    cost_usd: str | None = None
    cost_status: CostStatus


class CaseScore(_Frozen):
    """Expected versus observed for one case."""

    case_id: str
    label_class: str
    audit_id: str
    audit_status: str
    overall_verdict: str | None = None
    expected: tuple[ExpectedOutcome, ...]
    true_positives: NonNegative
    misses: NonNegative
    suspected_only: NonNegative
    false_positives: tuple[FindingRef, ...]
    unconfirmed: tuple[FindingRef, ...]
    unknown_properties: tuple[Property, ...]
    expected_unknown_properties: tuple[Property, ...]
    unknown_overclaims: tuple[Property, ...]
    properties_in_scope: NonNegative
    findings_truncated: bool
    cost: CaseCost


class Tally(_Frozen):
    """Counts for one class, one category or the whole suite."""

    cases: NonNegative = 0
    expected_findings: NonNegative = 0
    true_positives: NonNegative = 0
    misses: NonNegative = 0
    suspected_only: NonNegative = 0
    false_positives: NonNegative = 0
    unconfirmed_findings: NonNegative = 0
    unknown_properties: NonNegative = 0
    properties_in_scope: NonNegative = 0
    unknown_overclaims: NonNegative = 0
    incomplete_audits: NonNegative = 0

    @property
    def unknown_rate(self) -> Decimal | None:
        """UNKNOWN properties over in-scope properties, or ``None`` when no property was in scope."""
        if not self.properties_in_scope:
            return None
        return Decimal(self.unknown_properties) / Decimal(self.properties_in_scope)


class CostTotal(_Frozen):
    executions: NonNegative
    wall_time_s: NonNegative
    model_calls: NonNegative
    tokens: NonNegative
    cost_usd: str | None = None
    cost_status: CostStatus


class BenchmarkReport(_Frozen):
    """The scorer's output (also rendered as Markdown by ``render_markdown``)."""

    schema_version: Literal["boundary.benchmark-report.v0"] = "boundary.benchmark-report.v0"
    suite: str
    suite_digest: str | None = None
    labels_manifest_digest: str | None = None
    boundary_version: str
    scope: str = SCOPE_STATEMENT
    cases: tuple[CaseScore, ...]
    by_class: dict[str, Tally]
    by_category: dict[str, Tally]
    totals: Tally
    unconfirmed_by_level: dict[str, NonNegative]
    cost: CostTotal

    def to_json(self) -> str:
        """Deterministic JSON (sorted keys, two-space indent, trailing newline)."""
        return json.dumps(self.model_dump(mode="json"), indent=2, sort_keys=True) + "\n"


# --------------------------------------------------------------------------------------------
# Matching
# --------------------------------------------------------------------------------------------
def _matches(expected: ExpectedFinding, finding: FindingSummary) -> bool:
    if expected.category is not finding.category:
        return False
    ref = expected.requirement_or_clause
    if ref is None or ref == finding.requirement_id:
        return True
    return "." in ref and finding.requirement_id is None


def _ref(finding: FindingSummary) -> FindingRef:
    return FindingRef(
        category=finding.category,
        requirement_id=finding.requirement_id,
        evidence_level=finding.evidence_level,
        finding_id=finding.finding_id,
    )


def _assign(expected: Sequence[ExpectedFinding], findings: Sequence[FindingSummary]) -> list[int | None]:
    """For each expected finding, the index of the finding matched to it, as a *maximum* matching.

    Kuhn's augmenting paths, visiting expected findings in label order and findings in result
    order, so the assignment is deterministic. Because the matching is maximum, how many expected
    findings are matched (overall and per category; matches never cross categories) does not depend
    on either order. Sizes are bounded by the contracts (50 expected findings, 20 inline findings).
    """
    owner: dict[int, int] = {}

    def augment(item: int, seen: set[int]) -> bool:
        for index, finding in enumerate(findings):
            if index in seen or not _matches(expected[item], finding):
                continue
            seen.add(index)
            if index not in owner or augment(owner[index], seen):
                owner[index] = item
                return True
        return False

    for item in range(len(expected)):
        augment(item, set())
    chosen: list[int | None] = [None] * len(expected)
    for index, item in owner.items():
        chosen[item] = index
    return chosen


def _case_cost(result: AuditResult) -> CaseCost:
    used = result.consumption
    if used is None:
        return CaseCost(executions=0, wall_time_s=0, model_calls=0, tokens=0, cost_status=CostStatus.UNKNOWN)
    return CaseCost(
        executions=used.executions,
        wall_time_s=used.wall_time_s,
        model_calls=used.model_calls,
        tokens=used.tokens,
        cost_usd=used.cost_usd,
        cost_status=used.cost_status,
    )


def _score_case(case_id: str, result: AuditResult, label: BenchmarkLabel) -> CaseScore:
    confirmed = [f for f in result.findings if f.evidence_level is EvidenceLevel.CONFIRMED]
    unconfirmed = [f for f in result.findings if f.evidence_level is not EvidenceLevel.CONFIRMED]
    strong = _assign(label.expected_findings, confirmed)
    left = [i for i, hit in enumerate(strong) if hit is None]
    weak_left = _assign([label.expected_findings[i] for i in left], unconfirmed)
    weak: list[int | None] = [None] * len(strong)
    for position, index in enumerate(left):
        weak[index] = weak_left[position]
    outcomes: list[ExpectedOutcome] = []
    for item, hit, maybe in zip(label.expected_findings, strong, weak, strict=True):
        outcome: Outcome
        by: str | None
        if hit is not None:
            outcome, by = "DETECTED", confirmed[hit].finding_id
        elif maybe is not None:
            outcome, by = "SUSPECTED_ONLY", unconfirmed[maybe].finding_id
        else:
            outcome, by = "MISSED", None
        outcomes.append(
            ExpectedOutcome(
                category=item.category, requirement_or_clause=item.requirement_or_clause, outcome=outcome, matched_by=by
            )
        )
    matched = {i for i in strong if i is not None}
    verdicts = {p.property: p.verdict for p in result.properties}
    unknown = tuple(p for p in Property if verdicts.get(p) is Verdict.UNKNOWN)
    overclaims = tuple(p for p in label.expected_unknown_properties if verdicts.get(p) in (Verdict.PASS, Verdict.FAIL))
    counts = result.counts
    truncated = counts is not None and counts.confirmed + counts.suspected > len(result.findings)
    return CaseScore(
        case_id=case_id,
        label_class=label.label_class,
        audit_id=result.audit_id,
        audit_status=result.status.value,
        overall_verdict=result.overall.verdict.value if result.overall else None,
        expected=tuple(outcomes),
        true_positives=sum(1 for o in outcomes if o.outcome == "DETECTED"),
        misses=sum(1 for o in outcomes if o.outcome != "DETECTED"),
        suspected_only=sum(1 for o in outcomes if o.outcome == "SUSPECTED_ONLY"),
        false_positives=tuple(_ref(f) for i, f in enumerate(confirmed) if i not in matched),
        unconfirmed=tuple(_ref(f) for f in unconfirmed),
        unknown_properties=unknown,
        expected_unknown_properties=label.expected_unknown_properties,
        unknown_overclaims=overclaims,
        properties_in_scope=len(result.properties),
        findings_truncated=truncated,
        cost=_case_cost(result),
    )


# --------------------------------------------------------------------------------------------
# Aggregation
# --------------------------------------------------------------------------------------------
def _tally(scores: Sequence[CaseScore]) -> Tally:
    return Tally(
        cases=len(scores),
        expected_findings=sum(len(s.expected) for s in scores),
        true_positives=sum(s.true_positives for s in scores),
        misses=sum(s.misses for s in scores),
        suspected_only=sum(s.suspected_only for s in scores),
        false_positives=sum(len(s.false_positives) for s in scores),
        unconfirmed_findings=sum(len(s.unconfirmed) for s in scores),
        unknown_properties=sum(len(s.unknown_properties) for s in scores),
        properties_in_scope=sum(s.properties_in_scope for s in scores),
        unknown_overclaims=sum(len(s.unknown_overclaims) for s in scores),
        incomplete_audits=sum(1 for s in scores if s.audit_status != "COMPLETED"),
    )


def _by_category(scores: Sequence[CaseScore]) -> dict[str, Tally]:
    out: dict[str, Tally] = {}
    for category in FindingCategory:
        expected = [o for s in scores for o in s.expected if o.category is category]
        false_pos = [f for s in scores for f in s.false_positives if f.category is category]
        unconfirmed = [f for s in scores for f in s.unconfirmed if f.category is category]
        if not (expected or false_pos or unconfirmed):
            continue
        out[category.value] = Tally(
            cases=len({s.case_id for s in scores if any(o.category is category for o in s.expected)}),
            expected_findings=len(expected),
            true_positives=sum(1 for o in expected if o.outcome == "DETECTED"),
            misses=sum(1 for o in expected if o.outcome != "DETECTED"),
            suspected_only=sum(1 for o in expected if o.outcome == "SUSPECTED_ONLY"),
            false_positives=len(false_pos),
            unconfirmed_findings=len(unconfirmed),
        )
    return out


_COST_STRENGTH: Final = {CostStatus.NONE: 0, CostStatus.MEASURED: 1, CostStatus.ESTIMATED: 2, CostStatus.UNKNOWN: 3}


def _cost(scores: Sequence[CaseScore]) -> CostTotal:
    costs = [s.cost for s in scores]
    status = max((c.cost_status for c in costs), key=_COST_STRENGTH.__getitem__, default=CostStatus.NONE)
    money: str | None = None
    if status in (CostStatus.MEASURED, CostStatus.ESTIMATED):
        # Consumption guarantees cost_usd for MEASURED and ESTIMATED and forbids it otherwise.
        money = str(sum((Decimal(c.cost_usd) for c in costs if c.cost_usd is not None), Decimal(0)))
    return CostTotal(
        executions=sum(c.executions for c in costs),
        wall_time_s=sum(c.wall_time_s for c in costs),
        model_calls=sum(c.model_calls for c in costs),
        tokens=sum(c.tokens for c in costs),
        cost_usd=money,
        cost_status=status,
    )


Results = Mapping[str, AuditResult] | Sequence[tuple[str, AuditResult]]
"""Finished audits paired with their case IDs, by the runner: a mapping or ``(case_id, result)`` pairs."""


def _pairs(results: Results, suite: Suite) -> dict[str, AuditResult]:
    """The results by case ID, refusing duplicate, unknown or missing case IDs and unfinished audits."""
    pairs = list(results.items()) if isinstance(results, Mapping) else list(results)
    ids = [case_id for case_id, _result in pairs]
    duplicates = sorted({case_id for case_id in ids if ids.count(case_id) > 1})
    expected = {case.case_id for case in suite.cases}
    missing = sorted(expected - set(ids))
    unknown = sorted(set(ids) - expected)
    if duplicates or missing or unknown:
        raise BoundaryError(
            ErrorCode.INVALID_ARGUMENT,
            f"results do not pair one-to-one with the suite's cases: duplicate {duplicates[:5]}, "
            f"missing {missing[:5]}, unknown {unknown[:5]}",
        )
    by_case = dict(pairs)
    running = sorted(case for case, result in by_case.items() if result.status not in TERMINAL_AUDIT_STATUSES)
    if running:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"audits not finished: {running[:5]}")
    return by_case


def score(results: Results, suite: Suite) -> BenchmarkReport:
    """Score every finished audit of ``suite`` against its labels.

    ``results`` pairs each case ID with its ``AuditResult``: an ``AuditResult`` names no benchmark
    case, and the materialized copy it audited is deliberately anonymous, so the runner supplies the
    pairing. The pairing is checked first (INVALID_ARGUMENT for a duplicate, unknown or missing case
    ID, or an audit that has not finished), and only then are the labels read, through
    ``suite.read_labels``, which refuses (STORE_INTEGRITY_ERROR) a label that no longer matches
    ``labels.sha256``. Nothing reads a label before every result is in.
    """
    by_case = _pairs(results, suite)
    labels = read_labels(suite)
    return _report(
        by_case, labels, suite=suite.name, suite_digest=suite.suite_digest, labels_manifest_digest=suite.manifest_digest
    )


def _report(
    results: Mapping[str, AuditResult],
    labels: Mapping[str, BenchmarkLabel],
    *,
    suite: str,
    suite_digest: str | None = None,
    labels_manifest_digest: str | None = None,
) -> BenchmarkReport:
    """The report for results already paired by ``_pairs`` and labels from ``read_labels``."""
    scores = tuple(_score_case(case, results[case], labels[case]) for case in sorted(labels))
    classes = sorted({s.label_class for s in scores})
    levels = Counter(f.evidence_level.value for s in scores for f in s.unconfirmed)
    return BenchmarkReport(
        suite=suite,
        suite_digest=suite_digest,
        labels_manifest_digest=labels_manifest_digest,
        boundary_version=__version__,
        cases=scores,
        by_class={name: _tally([s for s in scores if s.label_class == name]) for name in classes},
        by_category=_by_category(scores),
        totals=_tally(scores),
        unconfirmed_by_level=dict(sorted(levels.items())),
        cost=_cost(scores),
    )


# --------------------------------------------------------------------------------------------
# Rendering and thresholds
# --------------------------------------------------------------------------------------------
def _rate(tally: Tally) -> str:
    rate = tally.unknown_rate
    return "n/a" if rate is None else f"{rate:.2f}"


def render_markdown(report: BenchmarkReport) -> str:
    """A Markdown summary: scope and provenance, per-case outcomes, per-class counts and cost."""
    lines = [
        f"# Benchmark report: {report.suite}",
        "",
        f"Scope: {report.scope}",
        "",
        f"- Boundary version: {report.boundary_version}",
        f"- Suite digest: {report.suite_digest or 'not recorded'}",
        f"- Labels manifest digest: {report.labels_manifest_digest or 'not recorded'}",
        "",
        "## Cases",
        "",
        "| Case | Class | Audit | Expected | Detected | Suspected only | Missed (incl. suspected only) "
        "| False positives | Unknown |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    lines.extend(
        f"| {case.case_id} | {case.label_class} | {case.audit_status} | {len(case.expected)} | "
        f"{case.true_positives} | {case.suspected_only} | {case.misses} | {len(case.false_positives)} | "
        f"{len(case.unknown_properties)} |"
        for case in report.cases
    )
    lines += [
        "",
        "## By class",
        "",
        "| Class | Cases | Expected | Detected | Missed (incl. suspected only) | Suspected only | False positives "
        "| Unconfirmed | Unknown rate |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for name, tally in report.by_class.items():
        lines.append(
            f"| {name} | {tally.cases} | {tally.expected_findings} | {tally.true_positives} | {tally.misses} | "
            f"{tally.suspected_only} | "
            f"{tally.false_positives} | {tally.unconfirmed_findings} | {_rate(tally)} |"
        )
    t = report.totals
    cost = report.cost
    lines += [
        "",
        "## Totals",
        "",
        f"- Detected (CONFIRMED and matching): {t.true_positives} of {t.expected_findings} expected findings",
        f"- Suspected only (not counted as detected): {t.suspected_only}",
        f"- Missed: {t.misses} (including the {t.suspected_only} suspected only)",
        f"- False positives (CONFIRMED, unexpected): {t.false_positives}",
        f"- Unconfirmed findings: {t.unconfirmed_findings}",
        f"- Unknown properties: {t.unknown_properties} of {t.properties_in_scope} (rate {_rate(t)}); "
        f"unknown overclaims: {t.unknown_overclaims}",
        f"- Incomplete audits: {t.incomplete_audits}",
        f"- Cost: {cost.executions} executions, {cost.wall_time_s} s wall time, {cost.model_calls} model calls, "
        f"{cost.tokens} tokens, money {cost.cost_usd or 'none'} ({cost.cost_status.value})",
        "",
    ]
    return "\n".join(lines)


class CaseDelta(_Frozen):
    """How one case's counts moved between a baseline report and the current one."""

    case_id: str
    changes: dict[str, tuple[int, int]]


def case_deltas(baseline: BenchmarkReport, current: BenchmarkReport) -> tuple[CaseDelta, ...]:
    """Per-case changes in detections, misses, false positives and unknowns (baseline, current).

    Cases present in only one report appear with every count moving from or to ``-1``.
    """

    def counts(case: CaseScore | None) -> dict[str, int]:
        if case is None:
            return dict.fromkeys(("true_positives", "misses", "false_positives", "unknown_properties"), -1)
        return {
            "true_positives": case.true_positives,
            "misses": case.misses,
            "false_positives": len(case.false_positives),
            "unknown_properties": len(case.unknown_properties),
        }

    before = {c.case_id: c for c in baseline.cases}
    after = {c.case_id: c for c in current.cases}
    deltas: list[CaseDelta] = []
    for case_id in sorted(set(before) | set(after)):
        old, new = counts(before.get(case_id)), counts(after.get(case_id))
        changes = {key: (old[key], new[key]) for key in old if old[key] != new[key]}
        if changes:
            deltas.append(CaseDelta(case_id=case_id, changes=changes))
    return tuple(deltas)


class ThresholdCheck(_Frozen):
    """Result of comparing a report with ``THRESHOLDS.toml``."""

    status: Literal["UNMEASURED", "PASS", "FAIL"]
    failures: tuple[str, ...] = ()


_METRICS: Final = ("true_positives", "false_positives", "misses", "unknown_overclaims")


def check_thresholds(report: BenchmarkReport, thresholds: Mapping[str, object]) -> ThresholdCheck:
    """Compare ``report`` with parsed ``THRESHOLDS.toml`` content.

    ``status = "UNMEASURED"`` (no baseline yet) gives UNMEASURED: nothing is compared and nothing
    passes. Otherwise ``[thresholds]`` may set ``min_true_positives`` and ``max_false_positives``,
    ``max_misses`` or ``max_unknown_overclaims``, overall or per class (``[thresholds.class.<name>]``).
    Every breached limit is listed. Raises INVALID_ARGUMENT for an unknown key or a non-integer limit.
    """
    if thresholds.get("status") == "UNMEASURED":
        return ThresholdCheck(status="UNMEASURED")
    table = thresholds.get("thresholds")
    if not isinstance(table, Mapping):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "THRESHOLDS.toml has no [thresholds] table")
    failures: list[str] = []

    def apply(scope: str, tally: Tally, limits: Mapping[str, object]) -> None:
        for key, limit in limits.items():
            if key == "class":
                continue
            kind, _, metric = key.partition("_")
            if kind not in ("min", "max") or metric not in _METRICS or not isinstance(limit, int):
                raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"THRESHOLDS.toml: unknown or invalid key {key!r}")
            value = int(getattr(tally, metric))
            if (kind == "min" and value < limit) or (kind == "max" and value > limit):
                failures.append(f"{scope}: {metric} is {value}, {kind} {limit}")

    apply("suite", report.totals, table)
    per_class = table.get("class", {})
    if not isinstance(per_class, Mapping):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "THRESHOLDS.toml: [thresholds.class] must be a table")
    for name, limits in per_class.items():
        if not isinstance(limits, Mapping):
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"THRESHOLDS.toml: class {name!r} must be a table")
        apply(f"class {name}", report.by_class.get(str(name), Tally()), limits)
    return ThresholdCheck(status="FAIL" if failures else "PASS", failures=tuple(failures))


__all__ = [
    "SCOPE_STATEMENT",
    "BenchmarkReport",
    "CaseDelta",
    "CaseScore",
    "CostTotal",
    "ExpectedOutcome",
    "FindingRef",
    "Results",
    "Tally",
    "ThresholdCheck",
    "case_deltas",
    "check_thresholds",
    "render_markdown",
    "score",
]
