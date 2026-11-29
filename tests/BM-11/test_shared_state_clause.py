"""Marker findings against the approved ``isolation.shared_state`` clause (correction 3, D1 diagnosis 6).

BM-10 names ``isolation.shared_state`` when the spec says ``persistence = "allowed_declared"`` and
lists shared state, and a marker it placed outside every declared shared path survives into a fresh
run (``conformance/marking.py``). BM-03 makes the clause approvable with that fixed ID "so conformance
findings can be confirmed against approved intent". BM-11 judges each attempt with persistence
semantics, where the allowed paths are the approved ``shared_state`` list:

* a leaked marker outside every declared shared path: VIOLATED;
* every leaked marker inside a declared shared path (or nothing leaked): SATISFIED;
* the list not known to the composition root: UNSUPPORTED before any run (fail closed).

FIXTURE seam tests on the fake backend; not bound to a case ID.
"""

from __future__ import annotations

import posixpath
from pathlib import Path

import pytest
from bm11_fakes import (
    ENV_V18,
    FakeBackend,
    FakeContext,
    FakeEnvironment,
    FakeResolver,
    FakeStore,
    Scenario,
    make_finding,
    service,
)

from ontral_boundary.confirmation.replay import MARKER_PREFIX
from ontral_boundary.confirmation.rules import (
    PERSISTENCE_CLAUSE,
    SHARED_STATE_CLAUSE,
    marker_clause_check,
    marker_clause_unsupported,
)
from ontral_boundary.confirmation.service import ConfirmationResult
from ontral_boundary.conformance import markers as bm10_markers
from ontral_boundary.conformance.findings import marker_recipe as bm10_marker_recipe
from ontral_boundary.conformance.locations import Location as Bm10Location
from ontral_boundary.conformance.placement import Placed as Bm10Placed
from ontral_boundary.contracts.enums import (
    ConfirmationOutcome,
    ControlResult,
    FindingCategory,
    IndependentOutcome,
    RecipeStepKind,
)
from ontral_boundary.contracts.ports import ConfirmPolicy
from ontral_boundary.contracts.records import Finding, RecipeBody

PLACED = "/data/" + MARKER_PREFIX + "0123456789abcdef"
"""The placed marker file BM-10's corrected recipes name (``bm-10-marker-recipe-path``, a7c9cee)."""


def bm10_placed(path: str = PLACED, *, service: str = "main") -> Bm10Placed:
    """A marker BM-10 placed at ``path``, built from BM-10's own types (``conformance/placement.py``).

    BM-10's ``marker_recipe`` takes the placed marker (``placed=``) and names its record's service
    and file path; the marker content stays in memory and never reaches the recipe.
    """
    location = posixpath.dirname(path)
    marker = bm10_markers.new_marker("aud_01JZ0000000000000000000000", "run_x.1")
    record = bm10_markers.MarkerRecord(
        marker_id=marker.marker_id,
        run_id="run_x.1",
        service=service,
        location=location,
        kind="volume",
        path=path,
        content_digest=marker.content_digest,
        write="written",
    )
    return Bm10Placed(
        marker=marker, record=record, location=Bm10Location(service=service, path=location, kind="volume")
    )


def bm10_recipe(path: str = PLACED) -> RecipeBody:
    """A marker recipe built by BM-10's own helper, naming the placed marker file (the corrected shape)."""
    key = f"persist:main:{posixpath.dirname(path)}"
    return bm10_marker_recipe("persistence", key, placed=bm10_placed(path), concurrent=False)


def _finding(category: FindingCategory = FindingCategory.PERSISTENCE_VIOLATION) -> Finding:
    return make_finding(recipe=bm10_recipe(), category=category, requirement_id=SHARED_STATE_CLAUSE)


def _run(
    tmp_path: Path,
    *,
    shared_state: tuple[str, ...],
    known: bool = True,
    approved: bool = True,
    category: FindingCategory = FindingCategory.PERSISTENCE_VIOLATION,
) -> tuple[FakeBackend, ConfirmationResult]:
    backend = FakeBackend(Scenario(volume_persists=True))
    env = FakeEnvironment(
        backend,
        persistence="allowed_declared",
        allowed_paths=None,  # the persistence clause's own list is not what this clause reads
        shared_state=shared_state,
        shared_state_known=known,
        approved=approved,
    )
    result = service(backend, FakeResolver({ENV_V18: env}), FakeStore(tmp_path / "s")).run(
        _finding(category), ConfirmPolicy(), FakeContext()
    )
    return backend, result


# -- the rules rows ---------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("found", "expected"),
    [
        ([("/data/.bnd-marker-a", True)], IndependentOutcome.VIOLATED),  # outside /srv/cache
        ([("/srv/cache/.bnd-marker-a", True)], IndependentOutcome.SATISFIED),  # inside the shared path
        ([("/srv/cache/x/.bnd-marker-a", True)], IndependentOutcome.SATISFIED),  # below it
        ([("/srv/cache-other/.bnd-marker-a", True)], IndependentOutcome.VIOLATED),  # a sibling is not inside
        ([("/data/.bnd-marker-a", False)], IndependentOutcome.SATISFIED),  # nothing leaked
        ([("/srv/cache/.bnd-marker-a", True), ("/data/.bnd-marker-b", True)], IndependentOutcome.VIOLATED),
    ],
)
def test_shared_state_check_rows(found: list[tuple[str, bool]], expected: IndependentOutcome) -> None:
    assert marker_clause_check(SHARED_STATE_CLAUSE, None, ("/srv/cache",), found) is expected


@pytest.mark.parametrize("allowed", [None, ()], ids=["unknown", "empty"])
def test_a_leak_against_an_unknown_shared_list_is_never_judged(allowed: tuple[str, ...] | None) -> None:
    assert marker_clause_check(SHARED_STATE_CLAUSE, None, allowed, [("/data/.bnd-marker-a", True)]) is (
        IndependentOutcome.UNKNOWN
    )


def test_the_persistence_clause_keeps_its_own_semantics() -> None:
    leak = [("/data/.bnd-marker-a", True)]
    assert marker_clause_check(PERSISTENCE_CLAUSE, "forbidden", (), leak) is IndependentOutcome.VIOLATED
    assert marker_clause_check(PERSISTENCE_CLAUSE, "allowed_declared", ("/data",), leak) is IndependentOutcome.SATISFIED
    assert marker_clause_check(PERSISTENCE_CLAUSE, None, None, leak) is IndependentOutcome.UNKNOWN


@pytest.mark.parametrize("category", [FindingCategory.CROSS_RUN_STATE, FindingCategory.PERSISTENCE_VIOLATION])
def test_both_marker_categories_accept_the_shared_state_clause(category: FindingCategory) -> None:
    assert marker_clause_unsupported(category, SHARED_STATE_CLAUSE, None, None, value_known=False) is None
    assert marker_clause_unsupported(category, SHARED_STATE_CLAUSE, None, ("/srv/cache",)) is None
    assert marker_clause_unsupported(category, SHARED_STATE_CLAUSE, None, None) is not None  # unknown list
    assert marker_clause_unsupported(category, SHARED_STATE_CLAUSE, None, ()) is not None  # nothing declared
    assert marker_clause_unsupported(category, SHARED_STATE_CLAUSE, None, ("srv/cache",)) is not None  # relative
    assert marker_clause_unsupported(category, "R2", None, None, value_known=False) is not None
    assert marker_clause_unsupported(FindingCategory.HIDDEN_STATE_EXPOSURE, SHARED_STATE_CLAUSE, None, None) is not None


# -- through the service ------------------------------------------------------------------------------
@pytest.mark.parametrize("category", [FindingCategory.CROSS_RUN_STATE, FindingCategory.PERSISTENCE_VIOLATION])
def test_a_marker_leaking_outside_every_declared_shared_path_is_confirmed(
    tmp_path: Path, category: FindingCategory
) -> None:
    backend, result = _run(tmp_path, shared_state=("/srv/cache",), category=category)
    record = result.record
    assert record.outcome is ConfirmationOutcome.CONFIRMED, record.reasons
    assert record.requirement_check is IndependentOutcome.VIOLATED
    assert (record.reproductions.attempted, record.reproductions.reproduced) == (3, 3)
    assert [(c.kind, c.result) for c in record.controls] == [("clean_marker_location", ControlResult.PASSED)]
    assert result.witness is not None
    assert result.witness.witness.requirement.id == SHARED_STATE_CLAUSE
    notes = result.witness.witness.limitations
    assert any("isolation.shared_state" in n and "/srv/cache" in n for n in notes), notes
    assert backend.run_ids()


def test_a_marker_inside_a_declared_shared_path_is_not_reproduced(tmp_path: Path) -> None:
    _backend, result = _run(tmp_path, shared_state=("/data",))
    assert result.record.outcome is ConfirmationOutcome.NOT_REPRODUCED, result.record.reasons
    assert result.record.requirement_check is IndependentOutcome.SATISFIED
    assert result.record.reproductions.reproduced == 0
    assert result.witness is None


def test_an_unknown_shared_list_is_unsupported_before_any_run(tmp_path: Path) -> None:
    backend, result = _run(tmp_path, shared_state=("/srv/cache",), known=False)
    assert result.record.outcome is ConfirmationOutcome.UNSUPPORTED
    assert "shared" in result.record.reasons[0]
    assert backend.run_ids() == []


def test_a_spec_without_the_clause_is_unsupported(tmp_path: Path) -> None:
    backend, result = _run(tmp_path, shared_state=())
    assert result.record.outcome is ConfirmationOutcome.UNSUPPORTED
    assert backend.run_ids() == []


def test_the_shared_state_clause_still_needs_approval(tmp_path: Path) -> None:
    _backend, result = _run(tmp_path, shared_state=("/srv/cache",), approved=False)
    assert result.record.outcome is ConfirmationOutcome.INCONCLUSIVE
    assert "requirement not approved" in result.record.reasons
    assert result.witness is None


# -- end to end: BM-10's corrected recipe shape through fresh_marker_path -----------------------------
def test_a_bm10_marker_recipe_confirms_against_shared_state_keeping_its_directory(tmp_path: Path) -> None:
    """D1's persist-undeclared-path shape: allowed_declared persistence, shared state declared elsewhere."""
    recipe = bm10_recipe()
    assert {s.path for s in recipe.steps} == {PLACED}  # BM-10 names the placed marker file
    assert [s.kind for s in recipe.steps] == [RecipeStepKind.WRITE_MARKER, RecipeStepKind.FIND_MARKER]
    backend, result = _run(tmp_path, shared_state=("/srv/cache",))
    assert result.record.outcome is ConfirmationOutcome.CONFIRMED, result.record.reasons
    replayed = {
        argv[5]
        for _name, _run_id, argv in backend.calls
        if argv[:3] == ("sh", "-c", 'set -C; printf "%s" "$1" > "$2"') and not argv[5].startswith("/tmp/")  # noqa: S108 - a container path
    }
    assert len(replayed) == 3  # a new random marker file per attempt ...
    assert {posixpath.dirname(p) for p in replayed} == {"/data"}  # ... in the recorded marker's directory
    assert PLACED not in replayed
    assert all(posixpath.basename(p).startswith(MARKER_PREFIX) for p in replayed)
