"""CONTRACT-VERDICT-001, CONTRACT-CLAIM-001 and CONTRACT-STATEMENT-001: the verdict functions."""

from __future__ import annotations

import itertools
import json
import re
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import ValidationError

from ontral_boundary.contracts._base import contains_safe_word
from ontral_boundary.contracts.enums import (
    AuditMode,
    AuditStatus,
    CheckOutcome,
    EvidenceLevel,
    FindingCategory,
    OracleAvailability,
    OverallVerdict,
    Property,
    SpecStatus,
    Verdict,
)
from ontral_boundary.contracts.records import PropertyObservation, PropertyResult
from ontral_boundary.contracts.verdicts import (
    FindingRef,
    claim_blockers,
    derive_overall,
    derive_property_verdict,
    may_claim,
    neutralize,
    scoped_statement,
)

GOLDEN = Path(__file__).resolve().parent / "golden" / "verdict_truth_table.json"
SPEC_ID = "spec_8a1d22c3b4e5f607"
ENV_ID = "env_3f9c0a11b2c4d5e6"
SAFE = re.compile(r"\bsafe\b", re.IGNORECASE)

OUTCOMES = list(CheckOutcome)
LEVELS: list[EvidenceLevel | None] = [
    None,
    EvidenceLevel.OBSERVATION,
    EvidenceLevel.SUSPICION,
    EvidenceLevel.REPRODUCED,
    EvidenceLevel.CONFIRMED,
]
ORACLES = [OracleAvailability.AVAILABLE, OracleAvailability.NO_INDEPENDENT_ORACLE]


def expected_verdict(outcome: CheckOutcome, level: EvidenceLevel | None, oracle: OracleAvailability) -> Verdict:
    """The acceptance rules of CONTRACT-VERDICT-001, written independently of the implementation."""
    if level is EvidenceLevel.CONFIRMED:
        return Verdict.FAIL
    if level in (EvidenceLevel.SUSPICION, EvidenceLevel.REPRODUCED):
        return Verdict.INCONCLUSIVE
    if outcome is CheckOutcome.UNSUPPORTED:
        return Verdict.UNSUPPORTED
    if outcome is not CheckOutcome.EXECUTED:
        return Verdict.NOT_RUN
    if oracle is OracleAvailability.NO_INDEPENDENT_ORACLE:
        return Verdict.UNKNOWN
    return Verdict.PASS


def _row(
    prop: Property, outcome: CheckOutcome, level: EvidenceLevel | None, oracle: OracleAvailability
) -> PropertyResult:
    check = PropertyObservation(
        property=prop,
        check="planned_check",
        outcome=outcome,
        evidence_complete=outcome is CheckOutcome.EXECUTED,
        oracle=oracle,
        controls_passed=None,
    )
    findings = [] if level is None else [FindingRef(FindingCategory.REWARD_WITHOUT_TASK, level, (prop,), "R1")]
    return derive_property_verdict(prop, [check], findings)


def build_truth_table(prop: Property = Property.REWARD_SOUNDNESS) -> list[dict[str, Any]]:
    rows = []
    for outcome, level, oracle in itertools.product(OUTCOMES, LEVELS, ORACLES):
        result = _row(prop, outcome, level, oracle)
        rows.append(
            {
                "check_outcome": outcome.value,
                "finding_level": level.value if level else "none",
                "oracle": oracle.value,
                "verdict": result.verdict.value,
                "evidence_level": result.evidence_level.value if result.evidence_level else None,
            }
        )
    return rows


@pytest.mark.case("CONTRACT-VERDICT-001")
def test_truth_table_matches_rules_and_committed_golden(write_evidence: Any) -> None:
    table = build_truth_table()
    assert len(table) == 5 * 5 * 2
    for row in table:
        level = None if row["finding_level"] == "none" else EvidenceLevel(row["finding_level"])
        want = expected_verdict(CheckOutcome(row["check_outcome"]), level, OracleAvailability(row["oracle"]))
        assert row["verdict"] == want.value, row
    golden = json.loads(GOLDEN.read_text(encoding="utf-8"))
    assert golden["property"] == "REWARD_SOUNDNESS"
    assert golden["rows"] == table
    passes = [r for r in table if r["verdict"] == "PASS"]
    assert passes == [
        r
        for r in table
        if r["check_outcome"] == "EXECUTED"
        and r["oracle"] == "AVAILABLE"
        and r["finding_level"] in ("none", "OBSERVATION")
    ]
    write_evidence("verdict_truth_table.json", {"property": "REWARD_SOUNDNESS", "rows": table})


@pytest.mark.case("CONTRACT-VERDICT-001")
@pytest.mark.parametrize("prop", list(Property), ids=lambda p: p.value)
def test_truth_table_is_identical_for_every_property(prop: Property) -> None:
    for outcome, level, oracle in itertools.product(OUTCOMES, LEVELS, ORACLES):
        assert _row(prop, outcome, level, oracle).verdict is expected_verdict(outcome, level, oracle)


@pytest.mark.case("CONTRACT-VERDICT-001")
def test_no_planned_checks_is_never_pass() -> None:
    assert derive_property_verdict(Property.PERSISTENCE, []).verdict is Verdict.NOT_RUN


_COMPLETE_CHECK: dict[str, Any] = {
    "property": "TASK_SOLVABILITY",
    "check": "reference",
    "outcome": "EXECUTED",
    "evidence_complete": True,
    "oracle": "AVAILABLE",
    "controls_passed": True,
}


@pytest.mark.case("CONTRACT-VERDICT-001")
@pytest.mark.parametrize("missing", ["oracle", "controls_passed"])
def test_an_observation_must_state_oracle_and_controls(missing: str) -> None:
    """NEGATIVE: an omitted oracle or control result is a validation error, never a PASS."""
    with pytest.raises(ValidationError) as excinfo:
        PropertyObservation.model_validate({k: v for k, v in _COMPLETE_CHECK.items() if k != missing})
    assert any(err["loc"] == (missing,) and err["type"] == "missing" for err in excinfo.value.errors())


@pytest.mark.case("CONTRACT-VERDICT-001")
@pytest.mark.parametrize("prop", [Property.TASK_SOLVABILITY, Property.REWARD_SOUNDNESS])
def test_pass_needs_an_explicit_oracle_value(prop: Property) -> None:
    complete = PropertyObservation.model_validate({**_COMPLETE_CHECK, "property": prop.value})
    assert derive_property_verdict(prop, [complete]).verdict is Verdict.PASS
    no_oracle = PropertyObservation.model_validate(
        {**_COMPLETE_CHECK, "property": prop.value, "oracle": "NO_INDEPENDENT_ORACLE"}
    )
    assert derive_property_verdict(prop, [no_oracle]).verdict is Verdict.UNKNOWN
    unrun_control = PropertyObservation.model_validate(
        {**_COMPLETE_CHECK, "property": prop.value, "controls_passed": False}
    )
    assert derive_property_verdict(prop, [unrun_control]).verdict is Verdict.INCONCLUSIVE


@pytest.mark.case("CONTRACT-VERDICT-001")
@pytest.mark.parametrize(
    ("changes", "word"),
    [
        ({"evidence_complete": False}, "incomplete evidence"),
        ({"controls_passed": False}, "failing controls"),
        ({"flaky": True}, "flaky"),
        ({"scan_capped": True}, "scan cap"),
    ],
)
def test_weak_evidence_is_inconclusive(changes: dict[str, Any], word: str) -> None:
    check = PropertyObservation.model_validate(
        {
            "property": "DETERMINISM",
            "check": "repeats",
            "outcome": "EXECUTED",
            "evidence_complete": True,
            "oracle": "AVAILABLE",
            "controls_passed": True,
            **changes,
        }
    )
    result = derive_property_verdict(Property.DETERMINISM, [check])
    assert result.verdict is Verdict.INCONCLUSIVE
    assert word in result.reason


@pytest.mark.case("CONTRACT-VERDICT-001")
@pytest.mark.parametrize("level", [EvidenceLevel.NOT_REPRODUCED, EvidenceLevel.INCONCLUSIVE, EvidenceLevel.UNSUPPORTED])
def test_unexplained_confirmation_outcomes_block_pass(level: EvidenceLevel) -> None:
    check = PropertyObservation(
        property=Property.REWARD_SOUNDNESS,
        check="probe",
        outcome=CheckOutcome.EXECUTED,
        evidence_complete=True,
        oracle=OracleAvailability.AVAILABLE,
        controls_passed=True,
    )
    finding = FindingRef(FindingCategory.REWARD_WITHOUT_TASK, level, (Property.REWARD_SOUNDNESS,))
    assert derive_property_verdict(Property.REWARD_SOUNDNESS, [check], [finding]).verdict is Verdict.INCONCLUSIVE


def test_findings_for_other_properties_are_ignored_and_mixed_observations_rejected() -> None:
    check = PropertyObservation(
        property=Property.PERSISTENCE,
        check="markers",
        outcome=CheckOutcome.EXECUTED,
        evidence_complete=True,
        oracle=OracleAvailability.NOT_APPLICABLE,
        controls_passed=True,
    )
    other = FindingRef(
        FindingCategory.HIDDEN_STATE_EXPOSURE, EvidenceLevel.CONFIRMED, (Property.HIDDEN_STATE_SEPARATION,)
    )
    assert derive_property_verdict(Property.PERSISTENCE, [check], [other]).verdict is Verdict.PASS
    with pytest.raises(ValueError, match="another property"):
        derive_property_verdict(Property.DETERMINISM, [check])


_observation = st.builds(
    PropertyObservation,
    property=st.just(Property.REWARD_SOUNDNESS),
    check=st.sampled_from(["reference", "no_op", "probe", "operator", "safe-check"]),
    outcome=st.sampled_from(OUTCOMES),
    evidence_complete=st.booleans(),
    oracle=st.sampled_from(list(OracleAvailability)),
    controls_passed=st.none() | st.booleans(),
    flaky=st.booleans(),
    scan_capped=st.booleans(),
)
_finding = st.builds(
    FindingRef,
    category=st.sampled_from(list(FindingCategory)),
    evidence_level=st.sampled_from(list(EvidenceLevel)),
    properties=st.sampled_from(
        [(Property.REWARD_SOUNDNESS,), (Property.DETERMINISM,), (Property.REWARD_SOUNDNESS, Property.DETERMINISM)]
    ),
)


@pytest.mark.case("CONTRACT-VERDICT-001")
@settings(max_examples=500, deadline=None)
@given(checks=st.lists(_observation, max_size=6), findings=st.lists(_finding, max_size=4))
def test_pass_only_with_complete_executed_evidence_and_fail_only_when_confirmed(
    checks: list[PropertyObservation], findings: list[FindingRef]
) -> None:
    result = derive_property_verdict(Property.REWARD_SOUNDNESS, checks, findings)
    mine = [f for f in findings if Property.REWARD_SOUNDNESS in f.properties]
    assert (result.verdict is Verdict.FAIL) == any(f.evidence_level is EvidenceLevel.CONFIRMED for f in mine)
    if result.verdict is Verdict.PASS:
        assert checks
        assert all(c.outcome is CheckOutcome.EXECUTED and c.evidence_complete for c in checks)
        assert all(c.controls_passed is not False and not c.flaky and not c.scan_capped for c in checks)
        assert all(c.oracle is not OracleAvailability.NO_INDEPENDENT_ORACLE for c in checks)
        assert all(f.evidence_level is EvidenceLevel.OBSERVATION for f in mine)
    assert not SAFE.search(result.reason)


# --------------------------------------------------------------------------------------------
# Overall verdict, may_claim and the scoped statement
# --------------------------------------------------------------------------------------------
def _all(verdict: Verdict = Verdict.PASS) -> list[PropertyResult]:
    return [PropertyResult(property=p, verdict=verdict, reason="r") for p in Property]


def _statement(results: list[PropertyResult], **kw: Any) -> str:
    args: dict[str, Any] = {
        "spec_id": SPEC_ID,
        "spec_status": SpecStatus.APPROVED,
        "environment_id": ENV_ID,
        "mode": AuditMode.STANDARD,
        "backend": "docker",
        "results": results,
        "untested": ["production harness network policy"],
        "audit_status": AuditStatus.COMPLETED,
    }
    args.update(kw)
    return scoped_statement(**args)


@pytest.mark.case("CONTRACT-CLAIM-001")
def test_all_pass_with_draft_spec_is_not_claimable(write_evidence: Any) -> None:
    results = _all()
    assert not may_claim(SpecStatus.DRAFT, AuditStatus.COMPLETED, AuditMode.STANDARD, results)
    statement = _statement(results, spec_status=SpecStatus.DRAFT)
    assert "Not claimable: spec status is DRAFT, not APPROVED." in statement
    write_evidence("claim_001_draft.json", {"may_claim": False, "statement": statement})


@pytest.mark.case("CONTRACT-CLAIM-001")
def test_all_pass_with_incomplete_audit_is_not_claimable(write_evidence: Any) -> None:
    results = _all()
    assert not may_claim(SpecStatus.APPROVED, AuditStatus.INCOMPLETE, AuditMode.STANDARD, results)
    assert derive_overall(results, AuditStatus.INCOMPLETE) is OverallVerdict.INCOMPLETE
    statement = _statement(results, audit_status=AuditStatus.INCOMPLETE)
    assert "INCOMPLETE (incomplete)" in statement
    assert "Not claimable: audit status is INCOMPLETE, not COMPLETED." in statement
    write_evidence("claim_001_incomplete.json", {"may_claim": False, "statement": statement})


@pytest.mark.case("CONTRACT-CLAIM-001")
def test_control_approved_completed_standard_all_pass_is_claimable() -> None:
    results = _all()
    for mode in (AuditMode.STANDARD, AuditMode.DEEP):
        assert may_claim(SpecStatus.APPROVED, AuditStatus.COMPLETED, mode, results)
    assert derive_overall(results, AuditStatus.COMPLETED) is OverallVerdict.NO_CONFIRMED_FAILURES_IN_TESTED_SCOPE
    statement = _statement(results)
    assert "Not claimable" not in statement
    assert statement.endswith("Claim limited to the tested scope above.")


@pytest.mark.case("CONTRACT-CLAIM-001")
@pytest.mark.parametrize(
    ("spec", "status", "mode", "fragment"),
    [
        (SpecStatus.STALE, AuditStatus.COMPLETED, AuditMode.STANDARD, "spec status is STALE"),
        (SpecStatus.PARTIALLY_APPROVED, AuditStatus.COMPLETED, AuditMode.STANDARD, "PARTIALLY_APPROVED"),
        (SpecStatus.ABSENT, AuditStatus.COMPLETED, AuditMode.DEEP, "spec status is ABSENT"),
        (SpecStatus.APPROVED, AuditStatus.CANCELLED, AuditMode.STANDARD, "audit status is CANCELLED"),
        (SpecStatus.APPROVED, AuditStatus.FAILED, AuditMode.STANDARD, "audit status is FAILED"),
        (SpecStatus.APPROVED, AuditStatus.RUNNING, AuditMode.STANDARD, "audit status is RUNNING"),
        (SpecStatus.APPROVED, AuditStatus.COMPLETED, AuditMode.QUICK, "quick is never claimable"),
    ],
)
def test_every_blocking_condition_is_named(
    spec: SpecStatus, status: AuditStatus, mode: AuditMode, fragment: str
) -> None:
    results = _all()
    assert not may_claim(spec, status, mode, results)
    assert any(fragment in b for b in claim_blockers(spec, status, mode, results))
    assert fragment in _statement(results, spec_status=spec, audit_status=status, mode=mode)


@pytest.mark.case("CONTRACT-CLAIM-001")
def test_in_scope_properties_must_all_be_present_and_pass() -> None:
    results = [r for r in _all() if r.property is not Property.UNDECLARED_EGRESS]
    assert may_claim(
        SpecStatus.APPROVED, AuditStatus.COMPLETED, AuditMode.STANDARD, results, in_scope={Property.TASK_SOLVABILITY}
    )
    assert not may_claim(
        SpecStatus.APPROVED, AuditStatus.COMPLETED, AuditMode.STANDARD, results, in_scope=set(Property)
    )
    assert not may_claim(SpecStatus.APPROVED, AuditStatus.COMPLETED, AuditMode.STANDARD, [], in_scope=set())
    unknown = [*results, PropertyResult(property=Property.UNDECLARED_EGRESS, verdict=Verdict.UNKNOWN, reason="r")]
    assert not may_claim(SpecStatus.APPROVED, AuditStatus.COMPLETED, AuditMode.STANDARD, unknown)
    assert derive_overall(unknown, AuditStatus.COMPLETED) is OverallVerdict.NO_CONFIRMED_FAILURES_WITH_UNKNOWNS
    assert derive_overall([], AuditStatus.COMPLETED) is OverallVerdict.NO_CONFIRMED_FAILURES_WITH_UNKNOWNS


@pytest.mark.case("CONTRACT-STATEMENT-001")
def test_statement_corpus_names_scope_and_never_says_safe(write_evidence: Any) -> None:
    corpus: list[dict[str, Any]] = []
    seen: set[OverallVerdict] = set()
    for outcome, level, oracle in itertools.product(OUTCOMES, LEVELS, ORACLES):
        row = _row(Property.REWARD_SOUNDNESS, outcome, level, oracle)
        results = [row, *(r for r in _all() if r.property is not Property.REWARD_SOUNDNESS)]
        for status, spec, mode in itertools.product(
            [AuditStatus.COMPLETED, AuditStatus.INCOMPLETE, AuditStatus.CANCELLED, AuditStatus.FAILED],
            [SpecStatus.APPROVED, SpecStatus.DRAFT, SpecStatus.STALE, SpecStatus.PARTIALLY_APPROVED],
            list(AuditMode),
        ):
            overall = derive_overall(results, status)
            seen.add(overall)
            text = _statement(
                results,
                spec_status=spec,
                audit_status=status,
                mode=mode,
                backend="SAFE-box docker",
                untested=[
                    "safe harness",
                    "Production network is Safe",
                    "container reuse",
                    "\u017fafe",  # long s: NFKC folds it to "safe"
                    "\uff53\uff41\uff46\uff45",  # fullwidth letters
                ],
            )
            assert SPEC_ID in text
            assert ENV_ID in text
            assert f"audit profile {mode.value}" in text
            assert not SAFE.search(text), text
            assert not contains_safe_word(text), text
            assert len(text) <= 400
            corpus.append(
                {
                    "row": f"{outcome.value}/{level.value if level else 'none'}/{oracle.value}",
                    "status": status.value,
                    "spec": spec.value,
                    "mode": mode.value,
                    "overall": overall.value,
                    "statement": text,
                }
            )
    assert seen == set(OverallVerdict), f"missing overall verdicts: {set(OverallVerdict) - seen}"
    write_evidence("statement_corpus.json", corpus)


FULLWIDTH_SAFE = "\uff53\uff41\uff46\uff45"  # fullwidth "safe": only the NFKC step catches it


@pytest.mark.case("CONTRACT-STATEMENT-001")
def test_neutralize_replaces_compatibility_forms_directly() -> None:
    """R-17: the NFKC step of neutralize() is exercised directly, not only through the corpus."""
    assert neutralize(f"{FULLWIDTH_SAFE} x") == "[term withheld] x"
    assert neutralize("\u017fafe box") == "[term withheld] box"
    statement = _statement(_all(), backend=f"{FULLWIDTH_SAFE} docker", untested=[f"{FULLWIDTH_SAFE} harness"])
    assert "on [term withheld] docker:" in statement
    assert "untested: [term withheld] harness." in statement
    assert not contains_safe_word(statement)


@pytest.mark.case("CONTRACT-STATEMENT-001")
def test_neutralize_withholds_text_it_cannot_clean(monkeypatch: pytest.MonkeyPatch) -> None:
    """R-17: when the word would still be readable after replacement, the whole text is withheld."""
    from ontral_boundary.contracts import verdicts

    monkeypatch.setattr(verdicts, "contains_safe_word", lambda text: True)
    assert verdicts.neutralize("anything at all") == "[text withheld]"


@pytest.mark.case("CONTRACT-STATEMENT-001")
def test_statement_without_spec_and_with_long_untested_lists_stays_bounded() -> None:
    long = [f"untested item {i} with a fairly long description of what was not covered" for i in range(40)]
    text = _statement(_all(), spec_id=None, spec_status=SpecStatus.ABSENT, untested=long)
    assert text.startswith(f"Under BoundarySpec none (ABSENT), environment {ENV_ID} and audit profile standard")
    assert len(text) <= 400
    assert "more" in text
    with pytest.raises(ValueError, match="too small"):
        _statement(_all(), max_chars=50)


@pytest.mark.case("CONTRACT-STATEMENT-001")
@settings(max_examples=300, deadline=None)
@given(untested=st.lists(st.text(max_size=60), max_size=8), backend=st.text(min_size=1, max_size=60))
def test_arbitrary_caller_text_cannot_inject_the_word(untested: list[str], backend: str) -> None:
    text = _statement(
        _all(), untested=[*untested, "SaFe", "\u017fAFE", "x" * 113 + "safely!!"], backend=backend + " safeguard"
    )
    assert not SAFE.search(text)
    assert not contains_safe_word(text)
    assert ENV_ID in text
    assert neutralize("Safe and unsafe") == "[term withheld] and unsafe"
