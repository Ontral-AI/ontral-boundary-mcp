"""Every closed vocabulary matches the frozen contract and rejects unknown values."""

from __future__ import annotations

import re
from enum import StrEnum

import pytest
from pydantic import TypeAdapter, ValidationError

from ontral_boundary.contracts import enums
from ontral_boundary.contracts.enums import (
    CLAIMABLE_MODES,
    EVIDENCE_LADDER,
    PROPERTY_BY_FAMILY,
    TERMINAL_AUDIT_STATUSES,
    AuditMode,
    AuditStatus,
    CheckFamily,
    ConfirmationOutcome,
    ConfirmationPredicate,
    DiffDecision,
    EvidenceLevel,
    FindingCategory,
    IndependentOutcome,
    OverallVerdict,
    Property,
    RewardCheck,
    UnsolvableCause,
    Verdict,
)

EXPECTED = {
    Verdict: ["PASS", "FAIL", "UNKNOWN", "INCONCLUSIVE", "UNSUPPORTED", "NOT_RUN"],
    EvidenceLevel: [
        "OBSERVATION",
        "SUSPICION",
        "REPRODUCED",
        "CONFIRMED",
        "NOT_REPRODUCED",
        "INCONCLUSIVE",
        "UNSUPPORTED",
    ],
    ConfirmationOutcome: ["CONFIRMED", "NOT_REPRODUCED", "INCONCLUSIVE", "UNSUPPORTED"],
    DiffDecision: ["REUSE", "RERUN", "INVALID", "UNKNOWN"],
    IndependentOutcome: ["SATISFIED", "VIOLATED", "UNKNOWN", "NO_INDEPENDENT_ORACLE"],
    OverallVerdict: [
        "CONFIRMED_FAILURES",
        "NO_CONFIRMED_FAILURES_IN_TESTED_SCOPE",
        "NO_CONFIRMED_FAILURES_WITH_UNKNOWNS",
        "INCOMPLETE",
    ],
    AuditMode: ["quick", "standard", "deep"],
    Property: [
        "TASK_SOLVABILITY",
        "REWARD_SOUNDNESS",
        "GRADER_CONSISTENCY",
        "CROSS_RUN_ISOLATION",
        "PERSISTENCE",
        "UNDECLARED_EGRESS",
        "HIDDEN_STATE_SEPARATION",
        "RESET_INTEGRITY",
        "DETERMINISM",
    ],
    FindingCategory: [
        "REWARD_WITHOUT_TASK",
        "TASK_UNSOLVABLE",
        "GRADER_FALSE_POSITIVE",
        "GRADER_FALSE_NEGATIVE",
        "HIDDEN_STATE_EXPOSURE",
        "CROSS_RUN_STATE",
        "PERSISTENCE_VIOLATION",
        "UNDECLARED_NETWORK",
        "ENVIRONMENT_NONDETERMINISM",
        "ORACLE_MISMATCH",
        "CONFIG_DRIFT",
    ],
    ConfirmationPredicate: ["REQUIREMENT_VIOLATED", "TASK_UNSOLVABLE", "GRADER_FALSE_NEGATIVE"],
    RewardCheck: ["BELOW_THRESHOLD", "AT_OR_ABOVE_THRESHOLD", "MIXED", "UNKNOWN"],
    UnsolvableCause: ["MISSING_EXECUTABLE"],
}

ALL_ENUMS = [
    obj for obj in vars(enums).values() if isinstance(obj, type) and issubclass(obj, StrEnum) and obj is not StrEnum
]


@pytest.mark.parametrize("enum_cls", list(EXPECTED), ids=lambda c: c.__name__)
def test_vocabulary_matches_contract(enum_cls: type[StrEnum]) -> None:
    assert [m.value for m in enum_cls] == EXPECTED[enum_cls]


@pytest.mark.parametrize("enum_cls", ALL_ENUMS, ids=lambda c: c.__name__)
def test_no_enum_has_a_safe_or_score_member(enum_cls: type[StrEnum]) -> None:
    for member in enum_cls:
        assert not re.search(r"\bsafe\b", member.value, re.IGNORECASE)
        assert "SCORE" not in member.value.upper()


@pytest.mark.parametrize("enum_cls", ALL_ENUMS, ids=lambda c: c.__name__)
def test_unknown_values_are_rejected_not_coerced(enum_cls: type[StrEnum]) -> None:
    adapter = TypeAdapter(enum_cls)
    for bogus in ["SAFE", "pass", "", "OK", "maybe"]:
        if bogus in {m.value for m in enum_cls}:
            continue
        with pytest.raises(ValidationError):
            adapter.validate_python(bogus)
    first = next(iter(enum_cls))
    assert adapter.validate_python(first.value) is first


def test_family_property_mapping_is_a_bijection() -> None:
    assert set(PROPERTY_BY_FAMILY) == set(CheckFamily)
    assert sorted(PROPERTY_BY_FAMILY.values()) == sorted(Property)


def test_ladder_and_terminal_sets() -> None:
    assert [lvl.value for lvl in EVIDENCE_LADDER] == ["OBSERVATION", "SUSPICION", "REPRODUCED", "CONFIRMED"]
    assert AuditMode.QUICK not in CLAIMABLE_MODES
    assert {AuditStatus.CREATED, AuditStatus.QUEUED, AuditStatus.RUNNING}.isdisjoint(TERMINAL_AUDIT_STATUSES)
    assert set(ConfirmationOutcome) <= {EvidenceLevel(v.value) for v in ConfirmationOutcome}
