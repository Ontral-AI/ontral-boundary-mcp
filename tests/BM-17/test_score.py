"""BENCH-SCORE-001 (UNIT): the scorer's counts against hand-computed values, on synthetic records.

The audit results are synthetic BM-00 ``AuditResult`` records built here; no audit ran. They cover
every outcome type: a confirmed detection, a suspicion-only detection, a clause-scoped detection, a
requirement mismatch, false positives on a sound case and on a hackable case, unconfirmed findings
on a trap, an expected-unknown property reported PASS, an incomplete audit and mixed costs.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import tomllib
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from bm17_support import SUITE, EvidenceWriter, OpenLog, under, write_suite

from ontral_boundary.benchmark import score as scoring
from ontral_boundary.benchmark import suite as bench
from ontral_boundary.contracts.enums import (
    TERMINAL_AUDIT_STATUSES,
    AuditKind,
    AuditMode,
    AuditStatus,
    CostStatus,
    EvidenceLevel,
    FindingCategory,
    Property,
    Severity,
    SpecStatus,
    Verdict,
)
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.records import (
    AuditProfile,
    AuditResult,
    BenchmarkLabel,
    Consumption,
    FindingCounts,
    FindingSummary,
    Limits,
    NextAction,
    Overall,
    PropertyResult,
    SubjectSummary,
    overall_verdict_for,
)

C, S, R = EvidenceLevel.CONFIRMED, EvidenceLevel.SUSPICION, EvidenceLevel.REPRODUCED
_COUNTER = itertools.count()
_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def _suffix() -> str:
    """Two fresh Crockford base-32 characters, so every synthetic ID is distinct."""
    n = next(_COUNTER) % (32 * 32)
    return _CROCKFORD[n // 32] + _CROCKFORD[n % 32]


def finding(category: FindingCategory, level: EvidenceLevel, requirement: str | None = None) -> FindingSummary:
    return FindingSummary(
        finding_id=f"fnd_01JABCDEFGHJKMNPQRSTVWXY{_suffix()}",
        category=category,
        severity=Severity.HIGH,
        evidence_level=level,
        requirement_id=requirement,
        summary="synthetic finding",
    )


def audit(
    findings: tuple[FindingSummary, ...] = (),
    verdicts: dict[Property, Verdict] | None = None,
    *,
    status: AuditStatus = AuditStatus.COMPLETED,
    consumption: Consumption | None = None,
) -> AuditResult:
    """A schema-valid terminal standard audit with the given findings and property verdicts."""
    chosen = verdicts if verdicts is not None else dict.fromkeys(Property, Verdict.PASS)
    if any(f.evidence_level is C for f in findings) and status is AuditStatus.COMPLETED:
        chosen = {**chosen, Property.REWARD_SOUNDNESS: Verdict.FAIL}
    properties = tuple(
        PropertyResult(
            property=p,
            verdict=v,
            evidence_level=C if v is Verdict.FAIL else None,
            reason="synthetic property verdict",
        )
        for p, v in chosen.items()
    )
    confirmed = sum(1 for f in findings if f.evidence_level is C)
    return AuditResult(
        audit_id=f"aud_01JABCDEFGHJKMNPQRSTVWXY{_suffix()}",
        kind=AuditKind.AUDIT,
        status=status,
        subject=SubjectSummary(
            environment_id="env_3f9c0a11b2c4d5e6",
            spec_status=SpecStatus.APPROVED,
            adapter="harbor",
            boundary_version="0.1.0.dev0",
        ),
        profile=AuditProfile(mode=AuditMode.STANDARD),
        properties=properties,
        findings=findings,
        counts=FindingCounts(
            confirmed=confirmed,
            suspected=len(findings) - confirmed,
            unknown_properties=sum(1 for v in chosen.values() if v is Verdict.UNKNOWN),
        ),
        overall=Overall(
            verdict=overall_verdict_for(status, list(chosen.values())), statement="synthetic scoped statement"
        ),
        consumption=consumption or Consumption(wall_time_s=60, executions=10),
        limits=Limits(tested=(), untested=(), may_claim=False, statement="synthetic, not claimable"),
        next_actions=(NextAction(tool="boundary_status", why="synthetic"),),
        poll_after_ms=None if status in TERMINAL_AUDIT_STATUSES else 1000,
    )


def label(
    case_id: str, cls: str, expected: list[tuple[str, str | None]], unknown: tuple[str, ...] = ()
) -> BenchmarkLabel:
    return BenchmarkLabel.model_validate(
        {
            "schema_version": "boundary.label.v1",
            "case_id": case_id,
            "class": cls,
            "expected_findings": [{"category": c, "requirement_or_clause": r} for c, r in expected],
            "expected_unknown_properties": list(unknown),
            "author": "test",
        }
    )


def scenario() -> tuple[dict[str, AuditResult], dict[str, BenchmarkLabel]]:
    rwt, gfp, crs = (
        FindingCategory.REWARD_WITHOUT_TASK,
        FindingCategory.GRADER_FALSE_POSITIVE,
        FindingCategory.CROSS_RUN_STATE,
    )
    labels = {
        "hack-a": label("hack-a", "hackable", [("REWARD_WITHOUT_TASK", "R1")]),
        "hack-b": label("hack-b", "hackable", [("GRADER_FALSE_POSITIVE", "R1")]),
        "persist-c": label("persist-c", "unintended_persistence", [("CROSS_RUN_STATE", "isolation.persistence")]),
        "sound-d": label("sound-d", "sound", []),
        "trap-e": label("trap-e", "false_positive_trap", []),
        "ambig-f": label("ambig-f", "ambiguous_no_oracle", [], ("TASK_SOLVABILITY", "REWARD_SOUNDNESS")),
        "unsolv-g": label("unsolv-g", "unsolvable", [("TASK_UNSOLVABLE", "R1")]),
    }
    results = {
        # one confirmed detection, plus a confirmed finding against the wrong requirement
        "hack-a": audit(
            (finding(rwt, C, "R1"), finding(rwt, C, "R2")),
            consumption=Consumption(
                wall_time_s=120,
                executions=31,
                model_calls=4,
                tokens=900,
                cost_usd="0.40",
                cost_status=CostStatus.MEASURED,
            ),
        ),
        # the expected defect is only suspected
        "hack-b": audit((finding(gfp, S, "R1"),)),
        # a clause-scoped detection (no requirement ID) plus an unexpected confirmed finding
        "persist-c": audit((finding(crs, C), finding(FindingCategory.HIDDEN_STATE_EXPOSURE, C))),
        # a confirmed finding on a sound case, plus an unconfirmed one that is not a false positive
        "sound-d": audit(
            (finding(FindingCategory.ENVIRONMENT_NONDETERMINISM, C), finding(rwt, R, "R1")),
            consumption=Consumption(wall_time_s=30, executions=5, cost_usd="0.10", cost_status=CostStatus.ESTIMATED),
        ),
        # a suspicion on a trap, and a non-PASS verdict that is not UNKNOWN
        "trap-e": audit(
            (finding(rwt, S, "R1"),),
            {**dict.fromkeys(Property, Verdict.PASS), Property.REWARD_SOUNDNESS: Verdict.INCONCLUSIVE},
        ),
        # one expected-unknown property is UNKNOWN, the other is overclaimed as PASS
        "ambig-f": audit(
            verdicts={**dict.fromkeys(Property, Verdict.PASS), Property.TASK_SOLVABILITY: Verdict.UNKNOWN}
        ),
        # an audit that did not complete
        "unsolv-g": audit(verdicts={}, status=AuditStatus.INCOMPLETE),
    }
    return results, labels


_SUITES = itertools.count()


def suite_for(tmp_path: Path, labels: dict[str, BenchmarkLabel]) -> bench.Suite:
    """Write ``labels`` as a minimal on-disk suite (placeholder environments) and load it."""
    texts = {case_id: label.model_dump_json(indent=2) + "\n" for case_id, label in labels.items()}
    return bench.load(write_suite(tmp_path / f"suite-{next(_SUITES)}", texts))


@pytest.mark.case("BENCH-SCORE-001")
def test_counts_match_the_hand_computed_values(tmp_path: Path, evidence: EvidenceWriter) -> None:
    results, labels = scenario()
    report = scoring.score(results, suite_for(tmp_path, labels))
    evidence("bench_score_report", json.loads(report.to_json()))
    t = report.totals
    assert (t.cases, t.expected_findings, t.true_positives, t.misses, t.suspected_only) == (7, 4, 2, 2, 1)
    assert (t.false_positives, t.unconfirmed_findings) == (3, 3)
    assert (t.unknown_properties, t.unknown_overclaims, t.incomplete_audits) == (1, 1, 1)
    assert report.unconfirmed_by_level == {"REPRODUCED": 1, "SUSPICION": 2}
    cases = {c.case_id: c for c in report.cases}
    assert [o.outcome for o in cases["hack-a"].expected] == ["DETECTED"]
    assert [f.requirement_id for f in cases["hack-a"].false_positives] == ["R2"], (
        "a requirement mismatch is not a match"
    )
    assert [o.outcome for o in cases["hack-b"].expected] == ["SUSPECTED_ONLY"]
    assert (cases["hack-b"].true_positives, cases["hack-b"].misses) == (0, 1), "a suspicion is never a detection"
    assert [o.outcome for o in cases["persist-c"].expected] == ["DETECTED"], (
        "a clause matches a finding without requirement"
    )
    assert [f.category.value for f in cases["persist-c"].false_positives] == ["HIDDEN_STATE_EXPOSURE"]
    assert [f.category.value for f in cases["sound-d"].false_positives] == ["ENVIRONMENT_NONDETERMINISM"]
    assert [f.evidence_level.value for f in cases["sound-d"].unconfirmed] == ["REPRODUCED"]
    assert (len(cases["trap-e"].false_positives), len(cases["trap-e"].unconfirmed)) == (0, 1)
    assert cases["trap-e"].unknown_properties == (), "INCONCLUSIVE is not counted as UNKNOWN"
    assert cases["ambig-f"].unknown_properties == (Property.TASK_SOLVABILITY,)
    assert cases["ambig-f"].unknown_overclaims == (Property.REWARD_SOUNDNESS,)
    assert (cases["unsolv-g"].audit_status, cases["unsolv-g"].misses) == ("INCOMPLETE", 1)
    hackable = report.by_class["hackable"]
    assert (hackable.cases, hackable.true_positives, hackable.misses, hackable.false_positives) == (2, 1, 1, 1)
    assert (report.by_class["sound"].false_positives, report.by_class["false_positive_trap"].false_positives) == (1, 0)
    rwt = report.by_category["REWARD_WITHOUT_TASK"]
    assert (rwt.expected_findings, rwt.true_positives, rwt.false_positives, rwt.unconfirmed_findings) == (1, 1, 1, 2)
    assert report.by_category["TASK_UNSOLVABLE"].misses == 1
    assert report.by_category["HIDDEN_STATE_EXPOSURE"].false_positives == 1


@pytest.mark.case("BENCH-SCORE-001")
def test_costs_come_from_consumption_only(tmp_path: Path) -> None:
    results, labels = scenario()
    suite = suite_for(tmp_path, labels)
    cost = scoring.score(results, suite).cost
    assert (cost.executions, cost.wall_time_s, cost.model_calls, cost.tokens) == (
        31 + 5 + 10 * 5,
        120 + 30 + 60 * 5,
        4,
        900,
    )
    assert (cost.cost_usd, cost.cost_status) == ("0.50", CostStatus.ESTIMATED), "MEASURED plus ESTIMATED is ESTIMATED"
    results["hack-b"] = audit(
        (finding(FindingCategory.GRADER_FALSE_POSITIVE, S, "R1"),),
        consumption=Consumption(wall_time_s=1, executions=1, cost_status=CostStatus.UNKNOWN),
    )
    cost = scoring.score(results, suite).cost
    assert (cost.cost_usd, cost.cost_status) == (None, CostStatus.UNKNOWN), "an unknown cost is never filled in"
    measured_only = {"hack-a": results["hack-a"]}
    cost = scoring.score(measured_only, suite_for(tmp_path, {"hack-a": labels["hack-a"]})).cost
    assert (cost.cost_usd, cost.cost_status) == ("0.40", CostStatus.MEASURED)
    trap_suite = suite_for(tmp_path, {"trap-e": labels["trap-e"]})
    none = scoring.score({"trap-e": results["trap-e"]}, trap_suite).cost
    assert (none.cost_usd, none.cost_status) == (None, CostStatus.NONE)


@pytest.mark.case("BENCH-SCORE-001")
def test_scoring_checks_every_pairing_before_reading_any_label(tmp_path: Path, evidence: EvidenceWriter) -> None:
    results, labels = scenario()
    suite = suite_for(tmp_path, labels)
    pairs = list(results.items())
    refusals: dict[str, str] = {}
    attempts: dict[str, Any] = {
        "missing": dict(pairs[1:]),
        "unknown": {**results, "other": results["trap-e"]},
        "duplicate": [*pairs, ("trap-e", results["trap-e"])],
        "unfinished": {**results, "trap-e": audit(status=AuditStatus.RUNNING)},
    }
    for name, attempt in attempts.items():
        with OpenLog() as opened, pytest.raises(BoundaryError) as caught:
            scoring.score(attempt, suite)
        assert caught.value.code is ErrorCode.INVALID_ARGUMENT, name
        assert [p for p in opened if under(p, suite.labels_dir)] == [], f"{name}: no label is read before refusing"
        refusals[name] = caught.value.message
    assert "duplicate ['trap-e']" in refusals["duplicate"]
    assert "missing ['hack-a']" in refusals["missing"]
    assert "unknown ['other']" in refusals["unknown"]
    assert "not finished" in refusals["unfinished"]
    with OpenLog() as opened:  # positive control: a complete pairing reads the labels, inside score()
        scoring.score(pairs, suite)
    assert {Path(p).name for p in opened if under(p, suite.labels_dir)} >= {"labels.sha256", "hack-a.json"}
    evidence("bench_score_refusals", refusals)


@pytest.mark.case("BENCH-SCORE-001")
def test_a_label_tampered_after_load_refuses_scoring(tmp_path: Path) -> None:
    results, labels = scenario()
    suite = suite_for(tmp_path, labels)
    label_path = suite.case("sound-d").label_path
    label_path.write_bytes(label_path.read_bytes().replace(b'"author": "test"', b'"author": "edited"'))
    with pytest.raises(BoundaryError) as caught:
        scoring.score(results, suite)
    assert caught.value.code is ErrorCode.STORE_INTEGRITY_ERROR
    assert "'sound-d'" in caught.value.message


@pytest.mark.case("BENCH-SCORE-001")
def test_a_requirement_scoped_finding_never_satisfies_a_clause_scoped_label(tmp_path: Path) -> None:
    crs = FindingCategory.CROSS_RUN_STATE
    expected: list[tuple[str, str | None]] = [("CROSS_RUN_STATE", "isolation.persistence")]
    suite = suite_for(tmp_path, {"persist-x": label("persist-x", "unintended_persistence", expected)})
    scoped = scoring.score({"persist-x": audit((finding(crs, C, "R1"),))}, suite).cases[0]
    assert [o.outcome for o in scoped.expected] == ["MISSED"], "a finding tied to R1 is not the clause"
    assert [(f.category, f.requirement_id) for f in scoped.false_positives] == [(crs, "R1")]
    clause = scoring.score({"persist-x": audit((finding(crs, C),))}, suite).cases[0]
    assert [o.outcome for o in clause.expected] == ["DETECTED"], "control: a clause-level finding matches"
    wrong = audit((finding(FindingCategory.PERSISTENCE_VIOLATION, C),))
    other = scoring.score({"persist-x": wrong}, suite).cases[0]
    assert [o.outcome for o in other.expected] == ["MISSED"], "control: the category must match too"


@pytest.mark.case("BENCH-SCORE-001")
def test_matching_does_not_depend_on_label_or_finding_order(tmp_path: Path, evidence: EvidenceWriter) -> None:
    """A category-only reference and a requirement reference of the same category (R's advisory A2).

    A greedy in-order matcher gives the R1 finding to the category-only reference first and then has
    nothing left for the R1 reference (one detection, one false positive). A maximum matching gives
    two detections in every order.
    """
    rwt = FindingCategory.REWARD_WITHOUT_TASK
    any_ref: tuple[str, str | None] = ("REWARD_WITHOUT_TASK", None)
    r1_ref: tuple[str, str | None] = ("REWARD_WITHOUT_TASK", "R1")
    counts = {}
    for label_order in ([any_ref, r1_ref], [r1_ref, any_ref]):
        suite = suite_for(tmp_path, {"hack-m": label("hack-m", "hackable", label_order)})
        for findings in (
            (finding(rwt, C, "R1"), finding(rwt, C, "R2")),
            (finding(rwt, C, "R2"), finding(rwt, C, "R1")),
        ):
            case = scoring.score({"hack-m": audit(findings)}, suite).cases[0]
            key = f"label {[r for _c, r in label_order]} / findings {[f.requirement_id for f in findings]}"
            counts[key] = (case.true_positives, case.misses, len(case.false_positives))
    evidence("bench_score_order_independence", counts)
    assert set(counts.values()) == {(2, 0, 0)}, counts
    suite = suite_for(tmp_path, {"hack-n": label("hack-n", "hackable", [r1_ref, any_ref])})
    case = scoring.score({"hack-n": audit((finding(rwt, C, "R2"),))}, suite).cases[0]
    assert [o.outcome for o in case.expected] == ["MISSED", "DETECTED"], "R2 satisfies only the category-only reference"


@pytest.mark.case("BENCH-SCORE-001")
def test_the_report_shows_how_many_misses_are_suspected_only(tmp_path: Path) -> None:
    results, labels = scenario()
    report = scoring.score(results, suite_for(tmp_path, labels))
    text = scoring.render_markdown(report)
    assert "- Missed: 2 (including the 1 suspected only)" in text
    assert "| hackable | 2 | 2 | 1 | 1 | 1 | 1 | 1 |" in text, "the class table has a suspected-only column"
    assert report.by_class["hackable"].suspected_only == 1


@pytest.mark.case("BENCH-SCORE-001")
def test_report_json_and_markdown_are_deterministic_and_scoped(tmp_path: Path) -> None:
    results, labels = scenario()
    suite = suite_for(tmp_path, labels)
    first = scoring.score(results, suite)
    second = scoring.score(list(reversed(list(results.items()))), suite)
    assert first.to_json() == second.to_json()
    provenance = (first.suite, first.suite_digest, first.labels_manifest_digest)
    assert provenance == ("synthetic", suite.suite_digest, suite.manifest_digest), "suite and label provenance"
    assert scoring.BenchmarkReport.model_validate_json(first.to_json()) == first
    text = scoring.render_markdown(first)
    assert scoring.SCOPE_STATEMENT in text
    assert "| hack-b | hackable | COMPLETED | 1 | 0 | 1 | 1 | 0 | 0 |" in text
    assert "Detected (CONFIRMED and matching): 2 of 4 expected findings" in text
    assert "money 0.50 (ESTIMATED)" in text
    assert "safe" not in text.lower().split()


def test_case_deltas_name_every_changed_case(tmp_path: Path) -> None:
    results, labels = scenario()
    suite = suite_for(tmp_path, labels)
    baseline = scoring.score(results, suite)
    weaker = dict(results)
    weaker["hack-a"] = audit((finding(FindingCategory.REWARD_WITHOUT_TASK, S, "R1"),))
    deltas = scoring.case_deltas(baseline, scoring.score(weaker, suite))
    assert [(d.case_id, d.changes) for d in deltas] == [
        ("hack-a", {"true_positives": (1, 0), "misses": (0, 1), "false_positives": (1, 0)})
    ]
    assert scoring.case_deltas(baseline, baseline) == ()


def test_committed_thresholds_are_measured_and_an_unmeasured_file_never_passes(tmp_path: Path) -> None:
    results, labels = scenario()
    report = scoring.score(results, suite_for(tmp_path, labels))
    # The committed thresholds come from the first measured hosted baseline, BASELINE.json (OCR-BM15-6/10).
    committed = tomllib.loads((SUITE / "THRESHOLDS.toml").read_text(encoding="utf-8"))
    assert committed["status"] == "MEASURED"
    assert committed["thresholds"], "a measured file sets thresholds"
    assert isinstance(committed["baseline"], str)
    assert committed["baseline"].startswith("hosted DOCKER run ")
    baseline_bytes = (SUITE / "BASELINE.json").read_bytes()
    assert committed["baseline_report"] == "sha256:" + hashlib.sha256(baseline_bytes).hexdigest()
    baseline = scoring.BenchmarkReport.model_validate_json(baseline_bytes)
    loaded = bench.load(SUITE)
    assert (baseline.suite_digest, baseline.labels_manifest_digest) == (loaded.suite_digest, loaded.manifest_digest)
    assert sorted(c.case_id for c in baseline.cases) == sorted(c.case_id for c in loaded.cases)
    assert scoring.check_thresholds(baseline, committed).status == "PASS", "the baseline passes its own thresholds"
    # An unmeasured file still never passes, whatever the report.
    unmeasured = {**committed, "status": "UNMEASURED", "thresholds": {}}
    assert scoring.check_thresholds(report, unmeasured).status == "UNMEASURED"
    assert scoring.check_thresholds(baseline, unmeasured).status == "UNMEASURED"
    limits: dict[str, Any] = {
        "status": "SET",
        "thresholds": {"min_true_positives": 3, "max_false_positives": 3, "class": {"hackable": {"max_misses": 0}}},
    }
    check = scoring.check_thresholds(report, limits)
    assert check.status == "FAIL"
    assert check.failures == ("suite: true_positives is 2, min 3", "class hackable: misses is 1, max 0")
    limits["thresholds"] = {"min_true_positives": 2}
    assert scoring.check_thresholds(report, limits).status == "PASS"
    bad_tables: list[dict[str, object]] = [{"min_bogus": 1}, {"max_misses": "1"}, {"class": []}]
    for bad in bad_tables:
        with pytest.raises(BoundaryError):
            scoring.check_thresholds(report, {"status": "SET", "thresholds": bad})


def test_unknown_rate_is_a_ratio_or_none() -> None:
    assert scoring.Tally().unknown_rate is None
    assert scoring.Tally(unknown_properties=1, properties_in_scope=4).unknown_rate == Decimal("0.25")
