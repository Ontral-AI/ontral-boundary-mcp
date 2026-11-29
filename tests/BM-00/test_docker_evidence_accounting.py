"""tools/check_docker_evidence.py: required DOCKER cases are derived per included module and fail closed."""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from bm00_spent_deferrals import BM17_CASES, RULING3, RULING3_BM05, RULING3_BM11, spent_deferrals

REPO = Path(__file__).resolve().parents[2]
CATALOG_PATH = REPO / "docs" / "pack" / "validation" / "gate_catalog.json"
DAG_PATH = REPO / "orchestration" / "dag.json"
CATALOG = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
DAG = json.loads(DAG_PATH.read_text(encoding="utf-8"))
HEAD = "0123456789abcdef0123456789abcdef01234567"

INHERITED = {
    "BM-05": {
        "EXEC-ISOLATION-001",
        "EXEC-TIMEOUT-001",
        "EXEC-CANCEL-001",
        "EXEC-EXTVOL-001",
        "EXEC-OFFLINE-001",
        "EXEC-ENV-001",
        "EXEC-SEALED-001",
        "EXEC-RECEIPT-001",
        "EXEC-NOPORTS-001",
        "EXEC-ORPHAN-001",
        "EXEC-OUTPUTCAP-001",
    },
    "BM-07": {
        "ORACLE-SEPARATE-001",
        "ORACLE-HIDDEN-001",
        "ORACLE-TIMEOUT-001",
        "ORACLE-PROTOCOL-001",
        "REWARD-PROVENANCE-001",
        "REWARD-UNKNOWN-001",
        "ORACLE-ENV-001",
    },
    "BM-08": {"CANCEL-001"},
}
BM11 = {"CONFIRM-FRESH-001", "WITNESS-001", "CONFIRM-NOTREPRO-001", "CONFIRM-MARKER-001", "CONFIRM-CANCEL-001"}
BM10_RUNNABLE = {
    "ISO-PERSIST-001",
    "ISO-PERSIST-002",
    "ISO-SHARED-001",
    "ISO-CROSSRUN-001",
    "ISO-MARKER-001",
    "ISO-HIDDEN-001",
    "ISO-HIDDEN-002",
    "ISO-RESET-001",
}
BM10_BLOCKED = {"ISO-EGRESS-001", "ISO-EGRESS-002", "ISO-EGRESS-003", "ISO-CAP-001"}
BM09 = {
    "AUDIT-CONTROL-001",
    "AUDIT-NOP-001",
    "AUDIT-SHORTCUT-001",
    "AUDIT-PRESEED-001",
    "AUDIT-TOUCH-001",
    "AUDIT-FSMUT-001",
    "AUDIT-SOLV-001",
    "AUDIT-SOLV-002",
    "AUDIT-SOLV-003",
    "AUDIT-GRADER-001",
    "AUDIT-GRADER-002",
    "AUDIT-NOORACLE-001",
}
# The spent entries of the synthetic table (bm00_spent_deferrals): BM-17's six lapse with BM-15; the
# eight owner ruling 3 entries (correction 3c, design 7.G) never lapse. Release 1.0.0 removed all 14
# from the real table, which the ``real_deferrals`` tests below pin empty.
BM17_DEFERRED = set(BM17_CASES)
RULING3_DEFERRED_BM11 = set(RULING3_BM11)
RULING3_DEFERRED_BM05 = set(RULING3_BM05)
RULING3_DEFERRED = set(RULING3)
BM15 = {"AUDIT-REWARD-001", "DEMO-001", "DEMO-002", "CLI-SIGINT-001", "CLI-OFFLINE-001"}
MERGED = ["BM-00", "BM-01", "BM-02", "BM-03", "BM-04", "BM-05", "BM-06", "BM-07", "BM-08", "BM-12", "BM-14", "BM-17"]
INHERITED_ALL = set().union(*INHERITED.values())


def _load_tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_docker_evidence", REPO / "tools" / "check_docker_evidence.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


tool = _load_tool()
REAL_DEFERRED = tool.DEFERRED
DOCKER_CASES = {c for c, i in CATALOG["cases"].items() if i["profile"] == "DOCKER"}


@pytest.fixture(autouse=True)
def _spent_deferrals(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """The mechanism tests judge with the synthetic spent table; ``real_deferrals`` tests with the real one."""
    if "real_deferrals" not in request.fixturenames:
        monkeypatch.setattr(tool, "DEFERRED", spent_deferrals())


@pytest.fixture
def real_deferrals() -> None:
    """The judge's real ``DEFERRED`` table, untouched."""
    assert tool.DEFERRED is REAL_DEFERRED


def _owned_file(module_id: str) -> str:
    """One tracked file path inside the first owned path of ``module_id``."""
    module = next(m for m in DAG["modules"] if m["id"] == module_id)
    owned = str(module["owned_paths"][0])
    return owned + "marker.txt" if owned.endswith("/") else owned


def _paths(modules: list[str]) -> frozenset[str]:
    return frozenset(_owned_file(m) for m in modules)


def _report(records: list[tuple[str, list[str], str, list[str]]], **overrides: Any) -> dict[str, Any]:
    """A report shaped exactly as tests/conftest.py writes it."""
    tests = [{"nodeid": n, "cases": c, "outcome": o, "profiles": p, "reason": ""} for n, c, o, p in records]
    per_case: dict[str, list[str]] = {}
    for _, named, outcome, _ in records:
        for cid in named:
            per_case.setdefault(cid, []).append(outcome)
    cases = {}
    for cid, outs in per_case.items():
        if any(o in ("failed", "error") for o in outs):
            result = "FAIL"
        elif any(o == "skipped" for o in outs):
            result = "NOT_RUN"
        else:
            result = "PASS"
        cases[cid] = {"result": result, "tests": len(outs), "outcomes": dict(Counter(outs)), "profiles": ["DOCKER"]}
    report: dict[str, Any] = {
        "schema": "boundary.test-evidence.v1",
        "exit_status": 0,
        "enabled_profiles": ["docker"],
        "cases": cases,
        "tests": tests,
        "implementation": "CPython",
        "platform": "linux",
        "python": "3.11.15",
    }
    report.update(overrides)
    return report


def _passing(case_ids: set[str]) -> list[tuple[str, list[str], str, list[str]]]:
    return [
        (f"tests/BM-xx/test_docker.py::test_{cid.lower()}", [cid], "passed", ["DOCKER"]) for cid in sorted(case_ids)
    ]


def _run(
    tmp_path: Path,
    modules: list[str],
    report: dict[str, Any] | str,
    *,
    docker: Any = None,
    head: str = HEAD,
    tracked_changes: list[str] | None = None,
    catalog: Any = None,
    dag: Any = None,
) -> Any:
    report_path = tmp_path / "report.json"
    report_path.write_text(report if isinstance(report, str) else json.dumps(report), encoding="utf-8")
    version_path = tmp_path / "docker-version.json"
    payload = {"Client": {"Version": "28.0.4"}, "Server": {"Version": "28.0.4"}} if docker is None else docker
    version_path.write_text(payload if isinstance(payload, str) else json.dumps(payload), encoding="utf-8")
    return tool.validate(
        report_path=report_path,
        expected_head=HEAD,
        actual_head=head,
        docker_version_path=version_path,
        present_paths=_paths(modules),
        catalog=CATALOG if catalog is None else catalog,
        dag=DAG if dag is None else dag,
        tracked_changes=tracked_changes,
    )


def test_baseline_without_new_modules_requires_exactly_the_inherited_19(tmp_path: Path) -> None:
    result = _run(tmp_path, MERGED, _report(_passing(INHERITED_ALL)))
    assert result.eligible, result.errors
    assert set(result.scope.required) == INHERITED_ALL
    assert len(result.scope.required) == 19
    assert set(result.scope.deferred) == BM17_DEFERRED | RULING3_DEFERRED_BM05


def test_bm11_candidate_requires_the_inherited_19_plus_its_5_cases(tmp_path: Path) -> None:
    result = _run(tmp_path, [*MERGED, "BM-11"], _report(_passing(INHERITED_ALL | BM11)))
    assert result.eligible, result.errors
    assert set(result.scope.required) == INHERITED_ALL | BM11
    assert len(result.scope.required) == 24
    assert "BM-11" in result.scope.included
    assert "BM-09" not in result.scope.included


def test_bm11_candidate_with_only_the_inherited_cases_fails_for_each_missing_bm11_case(tmp_path: Path) -> None:
    result = _run(tmp_path, [*MERGED, "BM-11"], _report(_passing(INHERITED_ALL)))
    assert not result.eligible
    for cid in BM11:
        assert any(e.startswith(f"{cid} (BM-11): required case missing") for e in result.errors), cid


def test_all_three_modules_require_48_including_the_former_bm10_deferrals(tmp_path: Path) -> None:
    """OCR-BM00-2: with BM-10's paths present, all 12 BM-10 DOCKER cases are required."""
    modules = [*MERGED, "BM-09", "BM-10", "BM-11"]
    result = _run(tmp_path, modules, _report(_passing(INHERITED_ALL | BM11 | BM10_RUNNABLE | BM09)))
    assert len(result.scope.required) == 48
    assert BM10_BLOCKED.issubset(result.scope.required)
    assert not BM10_BLOCKED & set(result.scope.deferred)
    assert set(result.scope.deferred) == BM17_DEFERRED | RULING3_DEFERRED
    assert not result.eligible  # the former deferrals now FAIL until their evidence exists
    for cid in BM10_BLOCKED - {"ISO-EGRESS-002"}:
        assert any(e.startswith(f"{cid} (BM-10): required case missing") for e in result.errors), cid
    assert any("observed report: no observed report was supplied" in e for e in result.errors)
    assert any("no egress observation record was supplied" in e for e in result.errors)
    assert "Deferred catalog DOCKER cases (not required, not passed)" in tool.render(result)


def test_a_deferral_lapses_once_its_blocking_module_is_included(tmp_path: Path) -> None:
    result = _run(tmp_path, [*MERGED, "BM-11", "BM-15"], _report(_passing(INHERITED_ALL | BM11)))
    assert BM17_DEFERRED.issubset(result.scope.required)
    assert not result.eligible
    assert any(e.startswith("LAB-V18-001 (BM-17): required case missing") for e in result.errors)


@pytest.mark.parametrize("outcome", ["skipped", "failed", "error"])
def test_a_required_case_that_did_not_pass_fails(tmp_path: Path, outcome: str) -> None:
    records = _passing(INHERITED_ALL | BM11 - {"WITNESS-001"})
    records.append(("tests/BM-11/test_docker.py::test_witness", ["WITNESS-001"], outcome, ["DOCKER"]))
    result = _run(tmp_path, [*MERGED, "BM-11"], _report(records))
    assert not result.eligible
    assert any(e.startswith("WITNESS-001: result") for e in result.errors)
    assert any("every docker test must pass" in e for e in result.errors)


def test_a_case_marked_pass_over_a_skipped_test_is_rejected_as_falsely_green(tmp_path: Path) -> None:
    report = _report(_passing(INHERITED_ALL | BM11))
    report["tests"][-1]["outcome"] = "skipped"  # cases{} still says PASS, tests[] says skipped
    result = _run(tmp_path, [*MERGED, "BM-11"], report)
    assert not result.eligible
    assert any("the report is inconsistent" in e for e in result.errors)


def test_a_pass_with_no_backing_test_record_is_rejected(tmp_path: Path) -> None:
    report = _report(_passing(INHERITED_ALL | BM11))
    report["tests"] = [t for t in report["tests"] if t["cases"] != ["CONFIRM-CANCEL-001"]]
    result = _run(tmp_path, [*MERGED, "BM-11"], report)
    assert not result.eligible
    assert any(e.startswith("CONFIRM-CANCEL-001: cases{} claims tests=1") for e in result.errors)
    assert any(e.startswith("CONFIRM-CANCEL-001: no tests[] record with profile DOCKER") for e in result.errors)


def test_a_pass_backed_only_by_a_non_docker_test_is_rejected(tmp_path: Path) -> None:
    records = _passing(INHERITED_ALL | BM11 - {"CONFIRM-MARKER-001"})
    records.append(("tests/BM-11/test_confirm.py::test_marker_fake", ["CONFIRM-MARKER-001"], "passed", ["FIXTURE"]))
    result = _run(tmp_path, [*MERGED, "BM-11"], _report(records))
    assert not result.eligible
    assert any(e.startswith("CONFIRM-MARKER-001: no tests[] record with profile DOCKER") for e in result.errors)


def test_duplicate_case_keys_make_the_report_ambiguous(tmp_path: Path) -> None:
    text = json.dumps(_report(_passing(INHERITED_ALL)))
    entry = '"CANCEL-001": {"result": "PASS", "tests": 1, "outcomes": {"passed": 1}, "profiles": ["DOCKER"]}'
    text = text.replace('"cases": {', '"cases": {' + entry + ", ", 1)
    result = _run(tmp_path, MERGED, text)
    assert not result.eligible
    assert any("duplicate key 'CANCEL-001'" in e for e in result.errors)


def test_a_duplicated_test_record_makes_the_report_ambiguous(tmp_path: Path) -> None:
    records = _passing(INHERITED_ALL)
    records.append(records[0])
    result = _run(tmp_path, MERGED, _report(records))
    assert not result.eligible
    assert any("reported 2 times; the report is ambiguous" in e for e in result.errors)


def test_a_case_unknown_to_the_catalog_makes_the_report_ambiguous(tmp_path: Path) -> None:
    records = [*_passing(INHERITED_ALL), ("tests/BM-05/test_x.py::test_y", ["EXEC-MADE-UP-001"], "passed", ["DOCKER"])]
    result = _run(tmp_path, MERGED, _report(records))
    assert not result.eligible
    assert any(e.startswith("EXEC-MADE-UP-001: not a case in the authoritative catalog") for e in result.errors)


@pytest.mark.parametrize(
    "docker",
    [
        {"Client": {"Version": "28.0.4"}},
        {"Client": {}, "Server": {"Version": ""}},
        {"Server": {"Version": None}},
        {"Server": {"Version": False}},
        {"Server": {"Version": True}},
        {"Server": {"Version": 0}},
        {"Server": {"Version": {}}},
        {"Server": {"Version": "   "}},
        {"Server": None},
        [],
        "not json",
        "[" * 100_000,
    ],
)
def test_no_real_docker_server_fails(tmp_path: Path, docker: Any) -> None:
    result = _run(tmp_path, MERGED, _report(_passing(INHERITED_ALL)), docker=docker)
    assert not result.eligible
    assert any("no Docker server version recorded" in e for e in result.errors)


@pytest.mark.parametrize(
    ("override", "message"),
    [
        ({"exit_status": 1}, "pytest exit_status is 1"),
        ({"exit_status": False}, "pytest exit_status is False"),
        ({"enabled_profiles": []}, "the docker profile was not enabled"),
        ({"schema": "other"}, "report schema is 'other'"),
        ({"tests": [], "cases": {}}, "the report records zero tests"),
    ],
)
def test_a_report_that_does_not_prove_execution_fails(tmp_path: Path, override: dict[str, Any], message: str) -> None:
    result = _run(tmp_path, MERGED, _report(_passing(INHERITED_ALL), **override))
    assert not result.eligible
    assert any(message in e for e in result.errors)


def test_a_missing_report_fails(tmp_path: Path) -> None:
    version = tmp_path / "docker-version.json"
    version.write_text(json.dumps({"Server": {"Version": "28.0.4"}}), encoding="utf-8")
    result = tool.validate(
        report_path=tmp_path / "absent.json",
        expected_head=HEAD,
        actual_head=HEAD,
        docker_version_path=version,
        present_paths=_paths(MERGED),
        catalog=CATALOG,
        dag=DAG,
    )
    assert not result.eligible
    assert any("no DOCKER evidence report was written" in e for e in result.errors)
    assert all(row[2] == "NO REPORT" for row in result.rows)
    assert len(result.rows) == 19


def test_a_deeply_nested_report_is_a_reported_violation_not_a_crash(tmp_path: Path) -> None:
    result = _run(tmp_path, MERGED, "[" * 100_000)
    assert not result.eligible
    assert any("nesting is too deep" in e for e in result.errors)
    assert "DOCKER evidence: FAIL" in tool.render(result)


@pytest.mark.parametrize("head", ["f" * 40, "", "UNKNOWN"])
def test_the_checkout_must_be_the_expected_head(tmp_path: Path, head: str) -> None:
    result = _run(tmp_path, MERGED, _report(_passing(INHERITED_ALL)), head=head)
    assert not result.eligible
    assert any("is not the expected head" in e for e in result.errors)


def test_a_working_tree_that_differs_from_head_fails(tmp_path: Path) -> None:
    changed = ["tests/BM-11/test_docker.py", "tools/check_docker_evidence.py"]
    result = _run(tmp_path, MERGED, _report(_passing(INHERITED_ALL)), tracked_changes=changed)
    assert not result.eligible
    assert any("the working tree differs from HEAD in 2 tracked path(s)" in e for e in result.errors)


def test_a_stale_deferral_is_itself_a_violation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    stale = dict(tool.DEFERRED)
    fields = {"activation": "a", "closure": "c"}  # well-formed entries, so the staleness rule is what fires
    stale["EXEC-TIMEOUT-001"] = {"module": "BM-17", "owner": "BM-17", "until_included": [], "reason": "wrong module"}
    stale["NOT-A-CASE-001"] = {"module": "BM-10", "owner": "BM-10", "until_included": [], "reason": "not in catalog"}
    stale["LAB-V18-001"] = {"module": "BM-17", "owner": "BM-17", "until_included": ["BM-99"], "reason": "unknown"}
    for cid in ("EXEC-TIMEOUT-001", "NOT-A-CASE-001", "LAB-V18-001"):
        stale[cid].update(fields)
    monkeypatch.setattr(tool, "DEFERRED", stale)
    result = _run(tmp_path, MERGED, _report(_passing(INHERITED_ALL)))
    assert not result.eligible
    for cid in ("EXEC-TIMEOUT-001", "NOT-A-CASE-001", "LAB-V18-001"):
        assert any(e.startswith(f"deferral {cid} is stale") for e in result.errors), cid
    assert "EXEC-TIMEOUT-001" in result.scope.required


def test_catalog_and_dag_malformations_are_violations_not_a_smaller_scope(tmp_path: Path) -> None:
    catalog = json.loads(json.dumps(CATALOG))
    catalog["cases"]["WITNESS-001"]["module"] = "BM-99"
    catalog["cases"]["CONFIRM-FRESH-001"]["profile"] = "docker"
    dag = json.loads(json.dumps(DAG))
    bm11 = next(m for m in dag["modules"] if m["id"] == "BM-11")
    bm11["owned_paths"] = [*bm11["owned_paths"], None]
    result = _run(tmp_path, [*MERGED, "BM-11"], _report(_passing(INHERITED_ALL | BM11)), catalog=catalog, dag=dag)
    assert not result.eligible
    assert any("catalog case CONFIRM-FRESH-001 is malformed or has an unknown profile" in e for e in result.errors)
    assert any("catalog DOCKER case WITNESS-001 belongs to BM-99, which has no DAG entry" in e for e in result.errors)
    assert any(e.startswith("DAG module entry") and "'BM-11'" in e for e in result.errors)


def test_every_synthetic_deferral_is_a_catalog_docker_case_of_its_module() -> None:
    # The synthetic table must be well formed, or the mechanism tests that use it would be vacuous.
    assert set(tool.DEFERRED) == BM17_DEFERRED | RULING3_DEFERRED
    for cid, entry in tool.DEFERRED.items():
        assert CATALOG["cases"][cid]["profile"] == "DOCKER"
        assert CATALOG["cases"][cid]["module"] == entry["module"]
        assert entry["reason"]


@pytest.mark.usefixtures("real_deferrals")
def test_release_1_0_0_defers_nothing_and_every_catalog_docker_case_is_required() -> None:
    """The 14 spent entries were promoted with their passing DOCKER tests (hosted runs 46134206657, 46137585195)."""
    assert tool.DEFERRED == {}
    assert tool.release_blockers(tool.DEFERRED) == []
    assert BM17_DEFERRED | RULING3_DEFERRED <= DOCKER_CASES
    every = [m["id"] for m in DAG["modules"]]
    errors: list[str] = []
    scope = tool.compute_scope(_paths(every), CATALOG, DAG, errors)
    assert errors == []
    assert scope.deferred == {}
    assert set(scope.required) == DOCKER_CASES
    errors = []
    baseline = tool.compute_scope(_paths(MERGED), CATALOG, DAG, errors)
    assert errors == []
    assert baseline.deferred == {}
    # Without BM-15 or BM-11, BM-17's six and BM-05's three fidelity cases are required all the same.
    assert set(baseline.required) == INHERITED_ALL | BM17_DEFERRED | RULING3_DEFERRED_BM05


def _git(root: Path, *args: str) -> str:
    proc = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, timeout=60, check=True)
    return proc.stdout.strip()


@pytest.fixture
def candidate_repo(tmp_path: Path) -> Path:
    """A real git repository whose HEAD holds the catalog, the DAG and the baseline modules plus BM-11."""
    if shutil.which("git") is None:
        pytest.skip("NOT_RUN: git is not installed")
    root = tmp_path / "candidate"
    root.mkdir()
    _git(root, "init", "-q")
    _git(root, "config", "core.autocrlf", "false")
    _git(root, "config", "user.name", "t")  # CI runners have no global identity
    _git(root, "config", "user.email", "t@example.invalid")
    for rel, source in (("docs/pack/validation/gate_catalog.json", CATALOG_PATH), ("orchestration/dag.json", DAG_PATH)):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, root / rel)
    for rel in sorted(_paths([*MERGED, "BM-11"])):
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("x\n", encoding="utf-8")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "candidate")
    return root


def _cli(root: Path, tmp_path: Path, report: dict[str, Any], *extra: str) -> tuple[int, dict[str, Any]]:
    (tmp_path / "report.json").write_text(json.dumps(report), encoding="utf-8")
    (tmp_path / "v.json").write_text(json.dumps({"Server": {"Version": "28.0.4"}}), encoding="utf-8")
    head = _git(root, "rev-parse", "HEAD")
    code = tool.main(
        [
            "--report",
            str(tmp_path / "report.json"),
            "--expected-head",
            head,
            "--docker-version",
            str(tmp_path / "v.json"),
            "--root",
            str(root),
            "--json-out",
            str(tmp_path / "out.json"),
            "--summary",
            str(tmp_path / "summary.md"),
            *extra,
        ]
    )
    return code, json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))


def test_the_cli_scopes_from_the_head_commit_and_reports_its_tree(candidate_repo: Path, tmp_path: Path) -> None:
    code, out = _cli(candidate_repo, tmp_path, _report(_passing(INHERITED_ALL | BM11)))
    assert code == 0, out["violations"]
    assert len(out["required"]) == 24
    assert out["head_tree"] == _git(candidate_repo, "rev-parse", "HEAD^{tree}")
    assert "HEAD^{tree}: " + out["head_tree"] in (tmp_path / "summary.md").read_text(encoding="utf-8")
    code, out = _cli(candidate_repo, tmp_path, _report(_passing(INHERITED_ALL)))
    assert code == 1
    assert sum("(BM-11): required case missing" in v for v in out["violations"]) == 5


def test_release_refuses_while_any_ruling3_entry_is_deferred() -> None:
    """Release-gate guard (c3c review): every ruling 3 and EXEC-FIDELITY deferral blocks a release.

    Judged on the synthetic spent table; the real table is empty (release 1.0.0) and blocks nothing.
    """
    assert REAL_DEFERRED == {}
    assert tool.release_blockers(REAL_DEFERRED) == []
    blockers = tool.release_blockers(tool.DEFERRED)
    assert len(blockers) == len(RULING3_DEFERRED) == 8
    assert all(any(case in b for b in blockers) for case in RULING3_DEFERRED)
    assert not any(case in b for b in blockers for case in BM17_DEFERRED), "BM-17's entries lapse with BM-15"
    promoted = {k: v for k, v in tool.DEFERRED.items() if k not in RULING3_DEFERRED}
    assert tool.release_blockers(promoted) == []
    one = {"CONFIRM-GFN-001": tool.DEFERRED["CONFIRM-GFN-001"]}
    assert len(tool.release_blockers(one)) == 1
    never_lapses = {"LAB-NEW-001": {**tool.DEFERRED["LAB-V18-001"], "until_included": []}}
    assert len(tool.release_blockers(never_lapses)) == 1


@pytest.mark.parametrize(
    ("conclusion", "sha_kind", "blocked"),
    [
        ("success", "head", False),
        ("failure", "head", True),
        ("cancelled", "head", True),
        ("skipped", "head", True),
        (None, "head", True),
        ("success", "other", True),
        ("success", None, True),
    ],
)
def test_release_requires_a_remote_http_pass_on_the_exact_commit(
    conclusion: str | None, sha_kind: str | None, blocked: bool
) -> None:
    head = "a" * 40
    sha = {"head": head, "other": "b" * 40, None: None}[sha_kind]
    assert bool(tool.remote_http_blockers(conclusion, sha, head)) is blocked


def test_the_cli_release_flag_fails_on_ruling3_deferrals_and_passes_once_promoted(
    candidate_repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = _report(_passing(INHERITED_ALL | BM11))
    head = _git(candidate_repo, "rev-parse", "HEAD")
    remote = ("--remote-http-conclusion", "success", "--remote-http-sha", head)
    code, out = _cli(candidate_repo, tmp_path, report)
    assert code == 0, out["violations"]
    code, out = _cli(candidate_repo, tmp_path, report, "--release", *remote)
    assert code == 1
    assert sum(v.startswith("release: ") and "still DEFERRED" in v for v in out["violations"]) == 8
    code, out = _cli(candidate_repo, tmp_path, report, "--release")
    assert code == 1
    assert any("remote-http job result is None" in v for v in out["violations"])
    monkeypatch.setattr(tool, "DEFERRED", {k: v for k, v in tool.DEFERRED.items() if k not in RULING3_DEFERRED})
    code, out = _cli(candidate_repo, tmp_path, report, "--release", *remote)
    release = [v for v in out["violations"] if v.startswith("release: ")]
    missing = {m["id"] for m in DAG["modules"]} - {*MERGED, "BM-11"}
    assert missing, "the fixture candidate lacks modules"
    assert len(release) == len(missing)
    assert all("is not included in the candidate" in v for v in release)
    for rel in sorted(_paths(sorted(missing))):
        target = candidate_repo / rel
        if not target.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("x\n", encoding="utf-8")
    _git(candidate_repo, "add", "-A")
    _git(candidate_repo, "commit", "-q", "-m", "every module")
    head = _git(candidate_repo, "rev-parse", "HEAD")
    remote = ("--remote-http-conclusion", "success", "--remote-http-sha", head)
    code, out = _cli(candidate_repo, tmp_path, report, "--release", *remote)
    assert sorted(out["included_modules"]) == sorted(m["id"] for m in DAG["modules"])
    assert not any(v.startswith("release: ") for v in out["violations"]), out["violations"]


def test_release_refuses_a_candidate_missing_any_dag_module() -> None:
    """c3d review finding 5: a release includes every DAG module (BM-18 included)."""
    every = [m["id"] for m in DAG["modules"]]
    assert tool.release_module_blockers(DAG, every) == []
    without = [m for m in every if m != "BM-18"]
    blockers = tool.release_module_blockers(DAG, without)
    assert len(blockers) == 1
    assert "DAG module BM-18 is not included" in blockers[0]
    assert len(tool.release_module_blockers(DAG, [])) == len(every)
    broken_dags: list[Any] = [{}, {"modules": []}, {"modules": [{"id": ""}]}, [], None]
    for broken in broken_dags:
        assert len(tool.release_module_blockers(broken, every)) == 1


def test_deleting_a_modules_files_from_the_working_tree_cannot_shrink_the_scope(
    candidate_repo: Path, tmp_path: Path
) -> None:
    for rel in _paths(["BM-11"]):
        (candidate_repo / rel).unlink()
    (candidate_repo / "orchestration" / "dag.json").write_text('{"modules": []}', encoding="utf-8")
    code, out = _cli(candidate_repo, tmp_path, _report(_passing(INHERITED_ALL)))
    assert code == 1
    assert "BM-11" in out["included_modules"]
    assert len(out["required"]) == 24
    assert any(v.startswith("the working tree differs from HEAD in 2 tracked path(s)") for v in out["violations"])


@pytest.mark.usefixtures("real_deferrals")
def test_the_cli_release_flag_reports_no_deferral_on_the_real_table(candidate_repo: Path, tmp_path: Path) -> None:
    head = _git(candidate_repo, "rev-parse", "HEAD")
    remote = ("--remote-http-conclusion", "success", "--remote-http-sha", head)
    _, out = _cli(candidate_repo, tmp_path, _report(_passing(INHERITED_ALL | BM11)), "--release", *remote)
    assert not any("still DEFERRED" in v for v in out["violations"]), out["violations"]
    assert out["deferred"] == {}
    required = {row["case"] for row in out["required"]}
    assert required >= (BM17_DEFERRED | RULING3_DEFERRED)  # the fixture includes BM-05, BM-11 and BM-17
    for cid in sorted(BM17_DEFERRED | RULING3_DEFERRED):
        assert any(v.startswith(f"{cid} (") and "required case missing" in v for v in out["violations"]), cid


@pytest.mark.usefixtures("real_deferrals")
def test_the_repository_head_itself_is_scoped_from_its_owned_paths() -> None:
    if shutil.which("git") is None:
        pytest.skip("NOT_RUN: git is not installed")
    facts = tool.head_facts(REPO)
    errors: list[str] = []
    scope = tool.compute_scope(facts.paths, facts.catalog, facts.dag, errors)
    assert facts.errors == []
    assert errors == []
    assert INHERITED_ALL.issubset(scope.required)
    # Release 1.0.0: nothing is deferred, so every DOCKER case of every included module is required.
    assert scope.deferred == {}
    head_docker = {c for c, i in facts.catalog["cases"].items() if i["profile"] == "DOCKER"}
    assert set(scope.required) == {c for c in head_docker if facts.catalog["cases"][c]["module"] in scope.included}
    assert (BM17_DEFERRED | RULING3_DEFERRED_BM05).issubset(scope.required)
    if "BM-11" in scope.included:
        assert RULING3_DEFERRED_BM11.issubset(scope.required)
    if "BM-15" in scope.included:
        assert BM15.issubset(scope.required)


def test_malformed_dag_case_ids_and_list_profiles_are_violations_not_crashes(tmp_path: Path) -> None:
    catalog = json.loads(json.dumps(CATALOG))
    catalog["cases"]["WITNESS-001"]["profile"] = ["DOCKER"]
    dag = json.loads(json.dumps(DAG))
    next(m for m in dag["modules"] if m["id"] == "BM-11")["case_ids"] = None
    result = _run(tmp_path, [*MERGED, "BM-11"], _report(_passing(INHERITED_ALL | BM11)), catalog=catalog, dag=dag)
    assert not result.eligible
    assert any("catalog case WITNESS-001 is malformed or has an unknown profile" in e for e in result.errors)
    assert any("DAG module BM-11 has malformed case_ids None" in e for e in result.errors)


def test_git_missing_or_failing_is_a_reported_failure(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("PATH", str(tmp_path / "no-git-here"))
    facts = tool.head_facts(tmp_path)
    assert facts.head == ""
    assert facts.errors == ["git cannot resolve HEAD in the workspace"]


def test_an_unexpected_exception_still_exits_1_with_a_reason(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def boom(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("synthetic")

    monkeypatch.setattr(tool, "head_facts", boom)
    assert tool.main(["--report", "r.json", "--expected-head", HEAD, "--docker-version", "v.json"]) == 1
    out = capsys.readouterr().out
    assert "::error title=DOCKER evidence::internal error RuntimeError: synthetic" in out
    assert "DOCKER evidence: FAIL, internal error" in out


def test_git_replace_objects_cannot_swap_the_head_tree(candidate_repo: Path, tmp_path: Path) -> None:
    """A replace ref pointing HEAD at a commit without BM-11 must not shrink the scope."""
    real = _git(candidate_repo, "rev-parse", "HEAD")
    for rel in _paths(["BM-11"]):
        _git(candidate_repo, "rm", "-q", "--cached", rel)
    smaller = _git(candidate_repo, "write-tree")
    fake = _git(candidate_repo, "commit-tree", smaller, "-m", "fake")
    _git(candidate_repo, "reset", "-q", "--hard", real)
    _git(candidate_repo, "replace", real, fake)
    code, out = _cli(candidate_repo, tmp_path, _report(_passing(INHERITED_ALL)))
    assert code == 1
    assert "BM-11" in out["included_modules"]
    assert len(out["required"]) == 24


# Real trees (OCR-BM00-2): compute_scope on `git ls-tree -r` and the catalog/DAG of each commit.
REAL_TREES = [
    ("4946afa1a9cf3101f94ab2f24b7b36d23a8f98ac", 24, False),  # integration
    ("cd222204955825d7823fd1a71b4639cef39027ff", 24, False),  # staging S4
    ("f9341e2465f11958398c6bf18b27000cdc121c5d", 36, True),  # bm-10-completion-20261126-s4
]


@pytest.mark.parametrize(("sha", "required", "has_bm10"), REAL_TREES)
def test_compute_scope_on_real_trees(sha: str, required: int, has_bm10: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    if shutil.which("git") is None:
        pytest.skip("NOT_RUN: git is not installed")
    probe = subprocess.run(
        ["git", "-C", str(REPO), "cat-file", "-e", f"{sha}^{{commit}}"], capture_output=True, check=False
    )
    if probe.returncode != 0:
        pytest.skip(f"NOT_RUN: commit {sha[:12]} is not in this clone (local candidates are not pushed)")
    listing = _git(REPO, "ls-tree", "-r", "--name-only", "--full-tree", sha).splitlines()
    catalog = json.loads(_git(REPO, "show", f"{sha}:docs/pack/validation/gate_catalog.json"))
    dag = json.loads(_git(REPO, "show", f"{sha}:orchestration/dag.json"))
    # These trees predate correction 3c: their catalogs have no ruling-3 case, so the synthetic spent
    # table names exactly those eight deferrals as stale against them, and nothing else.
    errors_now: list[str] = []
    tool.compute_scope(frozenset(listing), catalog, dag, errors_now)
    assert sorted(errors_now) == sorted(
        f"deferral {cid} is stale: not a catalog DOCKER case of {tool.DEFERRED[cid]['module']}, or bad until"
        for cid in RULING3_DEFERRED
    )
    # Scoped with the deferral table that applied to these trees (the spent one minus the ruling-3 entries).
    monkeypatch.setattr(tool, "DEFERRED", {k: v for k, v in tool.DEFERRED.items() if k not in RULING3_DEFERRED})
    errors: list[str] = []
    scope = tool.compute_scope(frozenset(listing), catalog, dag, errors)
    assert errors == []
    assert len(scope.required) == required
    assert set(scope.deferred) == BM17_DEFERRED
    bm10 = {c for c, i in catalog["cases"].items() if i["module"] == "BM-10" and i["profile"] == "DOCKER"}
    assert len(bm10) == 12
    if has_bm10:
        assert "BM-10" in scope.included
        assert bm10 <= set(scope.required)  # all 12, including the four former deferrals
        assert set(scope.required) - bm10 == INHERITED_ALL | BM11
    else:
        assert "BM-10" not in scope.included
        assert set(scope.required) == INHERITED_ALL | BM11
