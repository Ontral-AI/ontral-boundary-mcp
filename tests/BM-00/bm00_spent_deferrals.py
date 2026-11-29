"""A synthetic ``DEFERRED`` table for the tests that exercise the deferral mechanism.

Release 1.0.0 emptied ``tools/check_docker_evidence.py``'s real ``DEFERRED`` table: its last 14 entries
were promoted with their passing DOCKER tests (protected hosted runs 46134206657 and 46137585195).
The mechanism (field schema, staleness, ``until_included`` lapsing, ``release_blockers``) is kept, so
its tests run against this table, which reproduces the spent entries field for field. It is test data
only: the judge never reads it.
"""

from __future__ import annotations

from typing import Any

BM17_CASES = frozenset(
    {"LAB-V18-001", "LAB-V19-001", "LAB-ALT-001", "BENCH-TRAP-001", "BENCH-AMBIG-001", "BENCH-REGRESS-001"}
)
RULING3_BM11 = frozenset(
    {"CONFIRM-UNSOLV-001", "CONFIRM-UNSOLV-004", "CONFIRM-GFN-001", "CONFIRM-GFN-004", "CONFIRM-GFN-005"}
)
RULING3_BM05 = frozenset({"EXEC-FIDELITY-002", "EXEC-FIDELITY-003", "EXEC-FIDELITY-004"})
RULING3 = RULING3_BM11 | RULING3_BM05

BM17_REASON = (
    "needs BM-15's composition root for plans and audits; NOT_RUN in docs/modules/BM-17.md (gate REFERENCE_DEMO_READY)"
)
BM17_ACTIVATION = "required automatically once BM-15 is included in the candidate (until_included lapses)"
BM17_CLOSURE = (
    "lapses without an edit when BM-15 is included; the protected docker run must then execute"
    " and pass the case; a later BM-00 commit removes the spent entry"
)
RULING3_ACTIVATION = "required once that correction is in the candidate"
RULING3_CLOSURE = "remove when its DOCKER test passes in the protected run"


def spent_deferrals() -> dict[str, dict[str, Any]]:
    """A fresh copy of the 14 spent entries: BM-17's six lapse with BM-15, ruling 3's eight never lapse."""
    table: dict[str, dict[str, Any]] = {
        case: {
            "module": "BM-17",
            "owner": "BM-17",
            "until_included": ["BM-15"],
            "reason": BM17_REASON,
            "activation": BM17_ACTIVATION,
            "closure": BM17_CLOSURE,
        }
        for case in sorted(BM17_CASES)
    }
    for case in sorted(RULING3):
        module = "BM-11" if case in RULING3_BM11 else "BM-05"
        what = "BM-11 category rules" if module == "BM-11" else "BM-05 harness fidelity"
        table[case] = {
            "module": module,
            "owner": module,
            "until_included": [],
            "reason": f"needs ruling 3's {what}",
            "activation": RULING3_ACTIVATION,
            "closure": RULING3_CLOSURE,
        }
    return table
