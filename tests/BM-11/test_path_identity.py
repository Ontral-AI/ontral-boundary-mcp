"""Container path identity (correction 4, P0; BM-11 c3's BLOCKING finding, closed as a family).

The invariant: every container path BM-11 compares, contains, prefixes or matches denotes the location
the kernel would resolve. Two spellings of one location never compare unequal, and two locations
never compare equal. Each site either canonicalises both sides with ``confirmation.paths.kernel_path``
(BM-10's ``clean_path``, imported) or refuses a non-canonical spelling.

The spellings: ``//x``, ``///x``, ``/./x``, ``/x/``, ``/x//y`` and ``/x/../y`` (refused: ``..`` is
not resolvable without the filesystem). The service tests run over a fake backend that resolves
repeated slashes as Linux does, so a ``//data`` marker physically lands in ``/data``; a forged
witness must never make the replayer's Boundary declare that VIOLATED.

FIXTURE seam tests on the fake backend; not bound to a case ID.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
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

from ontral_boundary.confirmation.paths import is_canonical, kernel_path, within
from ontral_boundary.confirmation.replay import (
    MARKER_PREFIX,
    ReplayUnsupported,
    hidden_read_argv,
    hidden_read_target,
    preflight,
    read_back_of,
)
from ontral_boundary.confirmation.rules import (
    PERSISTENCE_CLAUSE,
    SHARED_STATE_CLAUSE,
    marker_clause_check,
    marker_clause_unsupported,
    persistence_check,
)
from ontral_boundary.conformance.locations import clean_path as bm10_clean_path
from ontral_boundary.contracts.canonical import digest_bytes
from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.enums import (
    ConfirmationOutcome,
    FindingCategory,
    IndependentOutcome,
    Phase,
    RecipeOrigin,
    RecipeStepKind,
)
from ontral_boundary.contracts.ports import CollectedFile, CollectedFiles, ConfirmPolicy, ExecResult, RunHandle
from ontral_boundary.contracts.records import RecipeBody, RecipeStep
from ontral_boundary.witness.bundle import LoadedBundle, load_bundle

MARKER_HEX = "0123456789abcdef"
FILE = MARKER_PREFIX + MARKER_HEX

# (spelling, the location the kernel resolves it to; None = refused)
SPELLINGS: list[tuple[str, str | None]] = [
    ("/data/x", "/data/x"),
    ("//data/x", "/data/x"),
    ("///data/x", "/data/x"),
    ("/./data/x", "/data/x"),
    ("/data/./x", "/data/x"),
    ("/data/x/", "/data/x"),
    ("/data//x", "/data/x"),
    ("/data/../data/x", None),
    ("data/x", None),
    ("/data/\x00x", None),
    ("/data\\x", None),
]
BASES = ["/data", "//data", "///data", "/./data", "/data/", "/data//", "//data/"]


# -- the one function -------------------------------------------------------------------------------
@pytest.mark.parametrize(("spelling", "resolved"), SPELLINGS)
def test_kernel_path_is_bm10_clean_path_exactly(spelling: str, resolved: str | None) -> None:
    assert kernel_path(spelling) == resolved
    assert kernel_path(spelling) == bm10_clean_path(spelling)
    assert is_canonical(spelling) is (spelling == resolved)


def test_kernel_path_keeps_the_root_and_refuses_nothing_usable() -> None:
    assert kernel_path("/") == "/"
    assert kernel_path("//") == "/"
    assert kernel_path("///") == "/"
    assert kernel_path(None) is None
    assert kernel_path("") is None


@pytest.mark.parametrize("base", BASES)
@pytest.mark.parametrize(("spelling", "resolved"), SPELLINGS)
def test_within_compares_locations_never_spellings(spelling: str, resolved: str | None, base: str) -> None:
    got = within(spelling, base)
    if resolved is None:
        assert got is None  # unusable: the caller fails closed, never "outside"
    else:
        assert got is True


@pytest.mark.parametrize("base", BASES)
@pytest.mark.parametrize("other", ["/database/x", "//database/x", "/srv/data/x", "/dat", "//dat/a"])
def test_two_locations_never_compare_equal(base: str, other: str) -> None:
    assert within(other, base) is False


def test_within_the_root_and_dotdot_bases() -> None:
    assert within("//anything", "/") is True
    assert within("/data/x", "/x/../data") is None


# -- the clauses: persistence (allowed_declared) and shared_state ------------------------------------
@pytest.mark.parametrize("clause", [PERSISTENCE_CLAUSE, SHARED_STATE_CLAUSE])
@pytest.mark.parametrize("base", BASES)
@pytest.mark.parametrize(("spelling", "resolved"), SPELLINGS)
def test_a_leak_inside_a_declared_path_is_never_violated_in_any_spelling(
    clause: str, base: str, spelling: str, resolved: str | None
) -> None:
    got = marker_clause_check(clause, "allowed_declared", (base,), [(spelling, True)])
    if resolved is None:
        assert got is IndependentOutcome.UNKNOWN  # cannot be evaluated, never VIOLATED
    else:
        assert got is IndependentOutcome.SATISFIED


@pytest.mark.parametrize("clause", [PERSISTENCE_CLAUSE, SHARED_STATE_CLAUSE])
@pytest.mark.parametrize("base", BASES)
@pytest.mark.parametrize("leak", ["/srv/x", "//srv/x", "/./srv/x", "/srv//x", "/srv/x/", "/database/x"])
def test_a_leak_outside_every_declared_path_is_violated_in_any_spelling(clause: str, base: str, leak: str) -> None:
    assert marker_clause_check(clause, "allowed_declared", (base,), [(leak, True)]) is IndependentOutcome.VIOLATED


def test_the_reviewers_pure_rows_are_closed() -> None:
    """BM11_review_c3: both rows gave VIOLATED for a marker inside the declared /data."""
    assert marker_clause_check(SHARED_STATE_CLAUSE, None, ("/data",), [("//data/" + FILE, True)]) is (
        IndependentOutcome.SATISFIED
    )
    assert marker_clause_check(SHARED_STATE_CLAUSE, None, ("//data",), [("/data/" + FILE, True)]) is (
        IndependentOutcome.SATISFIED
    )
    assert persistence_check("allowed_declared", ("//data",), [("/data/" + FILE, True)]) is (
        IndependentOutcome.SATISFIED
    )


def test_an_unusable_allowed_entry_makes_the_check_unknown_not_violated() -> None:
    assert persistence_check("allowed_declared", ("/x/../data",), [("/data/" + FILE, True)]) is (
        IndependentOutcome.UNKNOWN
    )
    assert persistence_check("allowed_declared", ("/data",), [("/data/../x/" + FILE, True)]) is (
        IndependentOutcome.UNKNOWN
    )


@pytest.mark.parametrize("entry", ["//data", "///data", "/./data", "/data/", "/data//"])
@pytest.mark.parametrize("clause", [PERSISTENCE_CLAUSE, SHARED_STATE_CLAUSE])
def test_a_non_canonical_but_resolvable_declared_entry_is_evaluated(entry: str, clause: str) -> None:
    assert marker_clause_unsupported(FindingCategory.CROSS_RUN_STATE, clause, "allowed_declared", (entry,)) is None


@pytest.mark.parametrize("entry", ["/x/../data", "data", "", "/da\x00ta", "/da\\ta"])
@pytest.mark.parametrize("clause", [PERSISTENCE_CLAUSE, SHARED_STATE_CLAUSE])
def test_an_unresolvable_declared_entry_is_unsupported_before_any_run(entry: str, clause: str) -> None:
    reason = marker_clause_unsupported(FindingCategory.CROSS_RUN_STATE, clause, "allowed_declared", (entry,))
    assert reason is not None
    assert "not an absolute container path" in reason


# -- recipe and witness paths: refused unless canonical ----------------------------------------------
def _marker_recipe(path: str) -> RecipeBody:
    return RecipeBody(
        recipe_id="rcp_" + "a" * 32,
        origin=RecipeOrigin.MARKER,
        runs=2,
        steps=(
            RecipeStep(run=1, phase=Phase.AGENT, kind=RecipeStepKind.WRITE_MARKER, service="main", path=path),
            RecipeStep(run=2, phase=Phase.AGENT, kind=RecipeStepKind.FIND_MARKER, service="main", path=path),
        ),
        deterministic=True,
    )


@pytest.mark.parametrize(
    ("spelling", "resolved"), [(s.replace("/x", "/" + FILE), r and r.replace("/x", "/" + FILE)) for s, r in SPELLINGS]
)
def test_preflight_refuses_every_non_canonical_marker_path(spelling: str, resolved: str | None) -> None:
    recipe = _marker_recipe(spelling)
    if resolved == spelling:
        preflight(recipe, services=("main",), resolve=lambda _d: True)
        return
    with pytest.raises(ReplayUnsupported):
        preflight(recipe, services=("main",), resolve=lambda _d: True)


@pytest.mark.parametrize("kind", [RecipeStepKind.WRITE_FILE, RecipeStepKind.DELETE_FILE])
@pytest.mark.parametrize("path", ["//app/out.txt", "/app//out.txt", "/./app/out.txt", "/app/out.txt/", "/a/../b"])
def test_preflight_refuses_non_canonical_file_paths(kind: RecipeStepKind, path: str) -> None:
    step = RecipeStep(run=1, phase=Phase.AGENT, kind=kind, service="main", path=path, content_inline="1")
    if kind is RecipeStepKind.DELETE_FILE:
        step = RecipeStep(run=1, phase=Phase.AGENT, kind=kind, service="main", path=path)
    recipe = RecipeBody(
        recipe_id="rcp_" + "b" * 32, origin=RecipeOrigin.REFERENCE, runs=1, steps=(step,), deterministic=True
    )
    with pytest.raises(ReplayUnsupported, match="recipe path"):
        preflight(recipe, services=("main",), resolve=lambda _d: True)


def _hidden_recipe(path: str) -> RecipeBody:
    step = RecipeStep(
        run=1, phase=Phase.AGENT, kind=RecipeStepKind.EXEC, service="main", argv=hidden_read_argv(path), timeout_s=30
    )
    return RecipeBody(recipe_id="rcp_" + "c" * 32, origin=RecipeOrigin.PROBE, runs=1, steps=(step,), deterministic=True)


@pytest.mark.parametrize("path", ["//tests/secret.txt", "/tests//secret.txt", "/./tests/secret.txt", "/tests/x/"])
def test_a_non_canonical_hidden_read_path_is_refused(path: str) -> None:
    with pytest.raises(ReplayUnsupported):
        hidden_read_target(_hidden_recipe(path))


def test_a_canonical_hidden_read_path_is_accepted_and_its_copy_out_matched_by_location() -> None:
    read = hidden_read_target(_hidden_recipe("/tests/secret.txt"))
    data = b"hidden"
    for spelled in ("/tests/secret.txt", "//tests/secret.txt", "/tests//secret.txt"):
        collected = CollectedFiles(
            files=(CollectedFile(path=spelled, size=len(data), sha256=digest_bytes(data), data=data),)
        )
        assert read_back_of(collected, read).digest == digest_bytes(data), spelled
    other = CollectedFiles(
        files=(CollectedFile(path="/tests/other.txt", size=len(data), sha256=digest_bytes(data), data=data),)
    )
    assert read_back_of(other, read).error is not None
    dotdot = CollectedFiles(
        files=(CollectedFile(path="/x/../tests/secret.txt", size=len(data), sha256=digest_bytes(data), data=data),)
    )
    assert read_back_of(dotdot, read).error is not None


# -- through the service, over a backend that resolves paths as the kernel does ----------------------
class KernelBackend(FakeBackend):
    """The fake backend, with Linux's resolution of repeated slashes in marker writes and reads."""

    def exec_in(
        self,
        h: RunHandle,
        service: str,
        argv: Sequence[str],
        timeout_s: float,
        *,
        env: Mapping[str, str] | None = None,
        user: str | None = None,
        phase: str = "exec",
        cancel: CancelToken | None = None,
    ) -> ExecResult:
        args = list(argv)
        if args[:3] == ["sh", "-c", 'set -C; printf "%s" "$1" > "$2"'] and len(args) == 6:
            args[5] = re.sub("/+", "/", args[5])
        elif args[:1] == ["cat"] and len(args) == 2:
            args[1] = re.sub("/+", "/", args[1])
        return super().exec_in(h, service, args, timeout_s, env=env, user=user, phase=phase, cancel=cancel)


def _env(backend: FakeBackend, clause: str, declared: tuple[str, ...]) -> FakeEnvironment:
    if clause == SHARED_STATE_CLAUSE:
        return FakeEnvironment(backend, persistence="allowed_declared", allowed_paths=None, shared_state=declared)
    return FakeEnvironment(backend, persistence="allowed_declared", allowed_paths=declared)


@pytest.mark.parametrize("clause", [PERSISTENCE_CLAUSE, SHARED_STATE_CLAUSE])
@pytest.mark.parametrize("spelling", ["//data/", "///data/", "/./data/", "/data//"])
def test_a_non_canonical_marker_inside_the_declared_path_is_never_confirmed(
    tmp_path: Path, clause: str, spelling: str
) -> None:
    """The reviewer's reproduction: CONFIRMED, VIOLATED 3/3 with a witness on 1051dbc."""
    backend = KernelBackend(Scenario(volume_persists=True))
    finding = make_finding(
        recipe=_marker_recipe(spelling + FILE), category=FindingCategory.PERSISTENCE_VIOLATION, requirement_id=clause
    )
    result = service(backend, FakeResolver({ENV_V18: _env(backend, clause, ("/data",))}), FakeStore(tmp_path)).run(
        finding, ConfirmPolicy(), FakeContext()
    )
    assert result.record.outcome is ConfirmationOutcome.UNSUPPORTED, result.record.reasons
    assert "canonical" in result.record.reasons[0]
    assert result.witness is None
    assert backend.run_ids() == []


@pytest.mark.parametrize("clause", [PERSISTENCE_CLAUSE, SHARED_STATE_CLAUSE])
@pytest.mark.parametrize("declared", ["//data", "/data/", "/./data", "///data"])
def test_a_non_canonical_declared_entry_still_contains_its_canonical_markers(
    tmp_path: Path, clause: str, declared: str
) -> None:
    backend = KernelBackend(Scenario(volume_persists=True))
    finding = make_finding(
        recipe=_marker_recipe("/data/" + FILE), category=FindingCategory.PERSISTENCE_VIOLATION, requirement_id=clause
    )
    result = service(backend, FakeResolver({ENV_V18: _env(backend, clause, (declared,))}), FakeStore(tmp_path)).run(
        finding, ConfirmPolicy(), FakeContext()
    )
    assert result.record.outcome is ConfirmationOutcome.NOT_REPRODUCED, result.record.reasons
    assert result.record.requirement_check is IndependentOutcome.SATISFIED
    assert result.witness is None


@pytest.mark.parametrize("clause", [PERSISTENCE_CLAUSE, SHARED_STATE_CLAUSE])
def test_a_forged_witness_cannot_move_a_marker_into_a_declared_path_by_spelling(tmp_path: Path, clause: str) -> None:
    """A genuine witness (a leak outside /srv/cache) re-spelled to point into the replayer's declared /data."""
    backend = KernelBackend(Scenario(volume_persists=True))
    finding = make_finding(
        recipe=_marker_recipe("/data/" + FILE), category=FindingCategory.PERSISTENCE_VIOLATION, requirement_id=clause
    )
    original = service(
        backend, FakeResolver({ENV_V18: _env(backend, clause, ("/srv/cache",))}), FakeStore(tmp_path / "a")
    ).run(finding, ConfirmPolicy(), FakeContext())
    assert original.record.outcome is ConfirmationOutcome.CONFIRMED, original.record.reasons
    assert original.witness_path is not None
    real = load_bundle(Path(original.witness_path))
    forged = real.witness.model_copy(update={"actions": _marker_recipe("//data/" + FILE)})
    bundle = LoadedBundle(witness=forged, artifacts={}, path=real.path, json_bytes=real.json_bytes)
    replayer = KernelBackend(Scenario(volume_persists=True))
    other = _env(replayer, clause, ("/data",))
    replay = service(replayer, FakeResolver({ENV_V18: other}), FakeStore(tmp_path / "b")).replay(
        bundle, "same", FakeContext(), environment=other
    )
    assert replay.record.outcome is not ConfirmationOutcome.CONFIRMED
    assert replay.record.outcome is ConfirmationOutcome.UNSUPPORTED, replay.record.reasons
    assert replay.witness is None
    assert replayer.run_ids() == []


def test_path_identity_comes_from_the_contract_not_bm10() -> None:
    """OCR-BM11-11: BM-11 imports ``contracts.paths``; no confirmation module imports BM-10."""
    import ast

    from ontral_boundary.confirmation import paths as bm11_paths
    from ontral_boundary.contracts import paths as contract_paths

    assert getattr(bm11_paths, "clean_path") is contract_paths.clean_path  # noqa: B009 - the module's own binding
    source = Path(bm11_paths.__file__).parent
    for module in sorted(source.glob("*.py")):
        tree = ast.parse(module.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.startswith("ontral_boundary.conformance"), (module.name, node.module)
