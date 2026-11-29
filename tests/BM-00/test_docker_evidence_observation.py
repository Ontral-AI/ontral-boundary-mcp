"""tools/check_docker_evidence.py: OBSERVATION_REQUIRED (ISO-EGRESS-002) and the DEFERRED field schema.

Every record here comes from the real observer flow (``tools/egress_observer.py``) on the FIXTURE
host in ``bm00_observer_fakes``, then is changed for one failure at a time.
"""

from __future__ import annotations

import copy
import hashlib
import json
import shutil
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any

import pytest
from bm00_children import child_python
from bm00_observer_fakes import JUDGE_PATH, OBSERVER_PATH, REPO, _load, active_record
from bm00_spent_deferrals import BM17_CASES, RULING3, RULING3_BM11, spent_deferrals

tool = _load("bm00_judge_observation", JUDGE_PATH)
CATALOG = json.loads((REPO / "docs" / "pack" / "validation" / "gate_catalog.json").read_text(encoding="utf-8"))
DAG = json.loads((REPO / "orchestration" / "dag.json").read_text(encoding="utf-8"))
HEAD = "0123456789abcdef0123456789abcdef01234567"
MERGED = ["BM-00", "BM-01", "BM-02", "BM-03", "BM-04", "BM-05", "BM-06", "BM-07", "BM-08", "BM-12", "BM-14", "BM-17"]
ALL = [*MERGED, "BM-09", "BM-10", "BM-11"]
CASE = "ISO-EGRESS-002"
BM10_BLOCKED = {"ISO-EGRESS-001", "ISO-EGRESS-002", "ISO-EGRESS-003", "ISO-CAP-001"}
# The spent entries of the synthetic table (bm00_spent_deferrals). Release 1.0.0 removed all 14 from the
# real table; the mechanism tests here judge with the synthetic one, ``real_deferrals`` tests with the real.
BM17_DEFERRED = set(BM17_CASES)
RULING3_DEFERRED_BM11 = set(RULING3_BM11)
RULING3_DEFERRED = set(RULING3)
BM10_REASON = (
    "BLOCKED: no case-bound test can exist before OCR-BM05-5 / OCR-BM10-3 (probe_in_netns) and"
    " OCR-BM10-8 / OCR-BM10-9 (BM-17 fixtures); CONFORMANCE_READY cannot be granted while"
    " deferred; remove this entry when they land"
)
REAL_DEFERRED = tool.DEFERRED


@pytest.fixture(autouse=True)
def _spent_deferrals(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    if "real_deferrals" not in request.fixturenames:
        monkeypatch.setattr(tool, "DEFERRED", spent_deferrals())


@pytest.fixture
def real_deferrals() -> None:
    """The judge's real ``DEFERRED`` table, untouched."""
    assert tool.DEFERRED is REAL_DEFERRED


def _owned_file(module_id: str) -> str:
    module = next(m for m in DAG["modules"] if m["id"] == module_id)
    owned = str(module["owned_paths"][0])
    return owned + "marker.txt" if owned.endswith("/") else owned


def _docker_cases(module_ids: list[str]) -> set[str]:
    return {c for c, i in CATALOG["cases"].items() if i["profile"] == "DOCKER" and i["module"] in module_ids}


def _report(case_ids: set[str], **overrides: Any) -> dict[str, Any]:
    """A report shaped exactly as tests/conftest.py writes it, every named case passed by one DOCKER test."""
    tests = [
        {"nodeid": f"tests/x/test_d.py::test_{c.lower()}", "cases": [c], "outcome": "passed", "profiles": ["DOCKER"]}
        for c in sorted(case_ids)
    ]
    for t in tests:
        t["reason"] = ""
    cases = {
        c: {"result": "PASS", "tests": 1, "outcomes": dict(Counter(["passed"])), "profiles": ["DOCKER"]}
        for c in case_ids
    }
    report: dict[str, Any] = {
        "schema": "boundary.test-evidence.v1",
        "exit_status": 0,
        "enabled_profiles": ["docker"],
        "cases": cases,
        "tests": tests,
    }
    report.update(overrides)
    return report


@pytest.fixture
def required(monkeypatch: pytest.MonkeyPatch) -> None:
    """ISO-EGRESS-002 is required: its deferral is removed, as the later BM-00 commit will do."""
    deferred = {k: v for k, v in tool.DEFERRED.items() if k != CASE}
    monkeypatch.setattr(tool, "DEFERRED", deferred)


def _main_cases() -> set[str]:
    deferred = set(tool.DEFERRED)
    return {c for c in _docker_cases(ALL) if c not in deferred and c != CASE}


def _judge(
    tmp_path: Path,
    *,
    main: dict[str, Any] | None = None,
    observed: dict[str, Any] | str | None = None,
    record: dict[str, Any] | bytes | None = None,
    record_mutator: Any = None,
    observer: Path | None = OBSERVER_PATH,
    supply: tuple[bool, bool] = (True, True),
) -> Any:
    """Judge a candidate with every module present; by default the observed evidence is valid."""
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(_report(_main_cases()) if main is None else main), encoding="utf-8")
    version = tmp_path / "docker-version.json"
    version.write_text(json.dumps({"Server": {"Version": "28.0.4"}}), encoding="utf-8")
    observed_path = tmp_path / "observed-report.json"
    observed_doc = _report({CASE}) if observed is None else observed
    observed_path.write_text(
        observed_doc if isinstance(observed_doc, str) else json.dumps(observed_doc), encoding="utf-8"
    )
    observation_path = tmp_path / "egress-observation.json"
    if record is None:
        record, _, _ = active_record(report=observed_path.read_bytes())
    if isinstance(record, dict):
        record = copy.deepcopy(record)
        if record_mutator is not None:
            record_mutator(record)
        observation_path.write_bytes(json.dumps(record).encode("utf-8"))
    else:
        observation_path.write_bytes(record)
    return tool.validate(
        report_path=report_path,
        expected_head=HEAD,
        actual_head=HEAD,
        docker_version_path=version,
        present_paths=frozenset(_owned_file(m) for m in ALL),
        catalog=CATALOG,
        dag=DAG,
        observed_report_path=observed_path if supply[0] else None,
        observation_path=observation_path if supply[1] else None,
        observer_path=observer,
    )


def _fails_with(result: Any, message: str) -> None:
    assert not result.eligible
    assert any(message in e for e in result.errors), result.errors


# ------------------------------------------------------------------ the PASS rule


def test_observation_required_names_iso_egress_002_only() -> None:
    assert tool.OBSERVATION_REQUIRED == {"ISO-EGRESS-002": "host_egress"}
    assert CATALOG["cases"][CASE]["profile"] == "DOCKER"
    assert CATALOG["cases"][CASE]["module"] == "BM-10"


@pytest.mark.usefixtures("required")
def test_an_active_clean_bound_observation_passes(tmp_path: Path) -> None:
    result = _judge(tmp_path)
    assert result.eligible, result.errors
    assert CASE in result.scope.required
    assert result.observation["required_cases"] == [CASE]
    assert result.observation["status"] == "ACTIVE"
    row = next(r for r in result.rows if r[0] == CASE)
    assert row == (CASE, "BM-10", "PASS", "1", 1)
    assert f"required for {CASE}; record status 'ACTIVE'" in tool.render(result)


def test_while_the_case_is_deferred_the_observation_is_not_required(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The rule itself: an OBSERVATION_REQUIRED case that is deferred needs no observation."""
    assert CASE not in tool.DEFERRED  # OCR-BM00-2; re-deferred here only to exercise the rule
    entry = {
        "module": "BM-10",
        "owner": "BM-10",
        "until_included": [],
        "reason": "r",
        "activation": "a",
        "closure": "c",
    }
    monkeypatch.setattr(tool, "DEFERRED", {**tool.DEFERRED, CASE: entry})
    result = _judge(tmp_path, supply=(False, False), observer=None)
    assert result.eligible, result.errors
    assert CASE in result.scope.deferred
    assert result.observation == {"required_cases": []}
    assert "host observation (OBSERVATION_REQUIRED): not required" in tool.render(result)


@pytest.mark.usefixtures("required")
@pytest.mark.parametrize(
    ("host_kw", "message"),
    [
        (
            {"load_rc": 1, "load_err": "Error: syntax error"},
            "observation status is 'FAILED', not 'ACTIVE': sudo -n nft -f",
        ),
        ({"hold_rc": 1}, "observation status is 'UNSUPPORTED', not 'ACTIVE': UNSUPPORTED: sudo -n systemd-run"),
        ({"nft_version_rc": 1}, "observation status is 'UNSUPPORTED'"),
    ],
)
def test_a_failed_or_unsupported_observation_fails(tmp_path: Path, host_kw: dict[str, Any], message: str) -> None:
    record, _, _ = active_record(**host_kw)
    _fails_with(_judge(tmp_path, record=record), f"{CASE}: host observation: {message}")


@pytest.mark.usefixtures("required")
@pytest.mark.parametrize(
    ("record", "message"),
    [
        (None, "egress observation record"),
        (b"{not json", "not well-formed, unambiguous JSON"),
        (b'{"schema": 1, "schema": 2}', "duplicate key 'schema'"),
        (b" " * (64 * 1024 + 1), "over 65536"),
        (b"[]", "the observation record is not a JSON object"),
    ],
)
def test_a_missing_oversized_or_malformed_record_fails(tmp_path: Path, record: bytes | None, message: str) -> None:
    if record is None:
        result = _judge(tmp_path, supply=(True, False))
        _fails_with(result, "no egress observation record was supplied (--observation)")
        (tmp_path / "egress-observation.json").unlink()
        result = tool.validate(
            report_path=tmp_path / "report.json",
            expected_head=HEAD,
            actual_head=HEAD,
            docker_version_path=tmp_path / "docker-version.json",
            present_paths=frozenset(_owned_file(m) for m in ALL),
            catalog=CATALOG,
            dag=DAG,
            observed_report_path=tmp_path / "observed-report.json",
            observation_path=tmp_path / "egress-observation.json",
            observer_path=OBSERVER_PATH,
        )
        _fails_with(result, "is missing or unreadable")
        return
    _fails_with(_judge(tmp_path, record=record), message)


@pytest.mark.usefixtures("required")
def test_a_record_bound_to_another_observed_report_fails(tmp_path: Path) -> None:
    stale, _, _ = active_record(report=b'{"an": "older observed report"}\n')
    _fails_with(_judge(tmp_path, record=stale), "binds observed report sha256")


@pytest.mark.usefixtures("required")
def test_a_record_not_written_by_the_trusted_observer_fails(tmp_path: Path) -> None:
    other = tmp_path / "other_observer.py"
    other.write_text("# not the trusted observer\n", encoding="utf-8")
    _fails_with(_judge(tmp_path, observer=other), "not written by the trusted observer")
    _fails_with(_judge(tmp_path, observer=None), "the trusted observer was not supplied")


def _set(path: str, value: Any) -> Any:
    def mutate(record: dict[str, Any]) -> None:
        *parents, leaf = path.split(".")
        node = record
        for key in parents:
            node = node[key]
        node[leaf] = value

    return mutate


@pytest.mark.usefixtures("required")
@pytest.mark.parametrize(
    ("path", "value", "message"),
    [
        ("table.active_before_child", False, "not loaded and active before the observed child"),
        ("table.loaded", False, "not loaded and active before the observed child"),
        ("controls.forward_positive.count", 0, "forward positive control counted 0"),
        ("controls.exclusion.external_count", 1, "exclusion control counted 1 as external"),
        ("controls.exclusion.excluded_count", 0, "exclusion control was not seen"),
        ("controls.output_positive.count", 0, "output positive control counted 0"),
        ("controls.output_positive.count", True, "output positive control counted True"),
        ("counts.forward_external", {"br-0123456789ab": 0, "br-aaaaaaaaaaaa": 3}, "br-aaaaaaaaaaaa=3"),
        ("counts.forward_external", None, "per-interface forward-external counts are missing"),
        ("counts.forward_external_total", 3, "forward-external total during the observed child is 3"),
        ("counts.daemon_external", 1, "daemon-external packets during the observed child: 1"),
        ("counts.daemon_external", None, "daemon-external packets during the observed child: None"),
        ("window.child_ended_at", None, "window is unbounded: no UTC timestamp for child_ended_at"),
        ("window.table_loaded_at", "2026-11-26T09:00:00.000000Z", "timestamps are out of order"),
        ("window.table_deleted_at", "2026-11-26T09:00:00.000000Z", "longer than 900 s"),
        ("window.counters_read_at", "yesterday", "no UTC timestamp for counters_read_at"),
        ("child.exit_code", 1, "did not run to exit 0 without timeout"),
        ("child.timed_out", True, "did not run to exit 0 without timeout"),
        ("child.cancelled", True, "the observed child was cancelled"),
        ("environment.daemon_cgroups", [], "the daemon rule did not match system.slice/docker.service"),
        ("ruleset_sha256", None, "no ruleset sha256"),
        ("kind", "other", "schema/kind is"),
    ],
)
def test_each_unproven_observation_property_fails(tmp_path: Path, path: str, value: Any, message: str) -> None:
    result = _judge(tmp_path, record_mutator=_set(path, value))
    assert not result.eligible
    prefix = f"{CASE}: host observation: "
    assert any(e.startswith(prefix) and message in e for e in result.errors), result.errors


@pytest.mark.usefixtures("required")
def test_case_evidence_in_the_main_report_fails(tmp_path: Path) -> None:
    result = _judge(tmp_path, main=_report(_main_cases() | {CASE}))
    _fails_with(result, f"{CASE}: evidence is in the main report")


@pytest.mark.usefixtures("required")
def test_case_evidence_only_in_the_main_report_fails(tmp_path: Path) -> None:
    result = _judge(tmp_path, main=_report(_main_cases() | {CASE}), observed=_report(set(), tests=[], cases={}))
    _fails_with(result, f"{CASE}: evidence is in the main report")
    _fails_with(result, f"observed report: {CASE} (BM-10): required case missing from the report")


@pytest.mark.usefixtures("required")
@pytest.mark.parametrize(
    ("observed", "message"),
    [
        (_report(set(), exit_status=5, tests=[], cases={}), "observed report: pytest exit_status is 5, not 0"),
        ("{", "observed report: "),
        (_report({CASE, "ISO-PERSIST-001"}), "observed report: ISO-PERSIST-001: does not require host observation"),
    ],
)
def test_an_observed_report_that_does_not_prove_the_case_fails(
    tmp_path: Path, observed: dict[str, Any] | str, message: str
) -> None:
    _fails_with(_judge(tmp_path, observed=observed), message)


@pytest.mark.usefixtures("required")
def test_a_failed_observed_test_fails(tmp_path: Path) -> None:
    observed = _report({CASE})
    observed["tests"][0]["outcome"] = "failed"
    observed["cases"][CASE] = {"result": "FAIL", "tests": 1, "outcomes": {"failed": 1}, "profiles": ["DOCKER"]}
    result = _judge(tmp_path, observed=observed)
    _fails_with(result, "observed report: ISO-EGRESS-002: result 'FAIL', not 'PASS'")
    _fails_with(result, "every docker test must pass")


@pytest.mark.usefixtures("required")
def test_no_observed_report_supplied_fails(tmp_path: Path) -> None:
    _fails_with(_judge(tmp_path, supply=(False, True)), "observed report: no observed report was supplied")


# ------------------------------------------------------------------ the DEFERRED field schema


@pytest.mark.usefixtures("real_deferrals")
def test_no_deferral_remains_and_every_catalog_docker_case_is_required() -> None:
    """OCR-BM00-2 removed the four BM-10 entries; release 1.0.0 removed the last 14 (BM-17's six, ruling 3's
    eight) with the promotion of their passing DOCKER tests. No entry exists, so no case is deferred."""
    assert tool.DEFERRED == {}
    assert tool.release_blockers(tool.DEFERRED) == []
    every = [m["id"] for m in DAG["modules"]]
    errors: list[str] = []
    scope = tool.compute_scope(frozenset(_owned_file(m) for m in every), CATALOG, DAG, errors)
    assert errors == []
    assert scope.deferred == {}
    assert set(scope.required) == _docker_cases(every)
    assert set(scope.required) >= BM10_BLOCKED | BM17_DEFERRED | RULING3_DEFERRED


def test_the_synthetic_spent_table_is_well_formed_so_the_mechanism_tests_bite() -> None:
    known = {m["id"] for m in DAG["modules"]}
    assert set(tool.DEFERRED) == BM17_DEFERRED | RULING3_DEFERRED
    for cid, entry in tool.DEFERRED.items():
        assert tool._deferral_problem(entry, known) == "", cid
        assert entry["until_included"] == ([] if cid in RULING3_DEFERRED else ["BM-15"]), cid
        expected = "BM-11" if cid in RULING3_DEFERRED_BM11 else "BM-05" if cid in RULING3_DEFERRED else "BM-17"
        assert entry["module"] == entry["owner"] == expected, cid
    # A ruling 3 entry blocks a release whether or not its table holds anything else.
    assert len(tool.release_blockers(tool.DEFERRED)) == len(RULING3_DEFERRED)
    assert len(tool.release_blockers({"CONFIRM-UNSOLV-001": tool.DEFERRED["CONFIRM-UNSOLV-001"]})) == 1


def test_bm10_included_requires_all_12_cases_and_an_active_bound_observation(tmp_path: Path) -> None:
    """OCR-BM00-2 activation: required whenever BM-10's owned paths are present."""
    bm10 = _docker_cases(["BM-10"])
    assert len(bm10) == 12
    assert BM10_BLOCKED.issubset(bm10)
    for name in ("ok", "missing", "skipped", "norecord", "failed"):
        (tmp_path / name).mkdir()
    result = _judge(tmp_path / "ok")
    assert result.eligible, result.errors
    assert bm10 <= set(result.scope.required)
    assert len(result.scope.required) == 48
    assert result.observation["required_cases"] == [CASE]
    rows = {r[0]: r for r in result.rows}
    assert all(rows[c][2] == "PASS" for c in bm10)
    # Each former deferral now FAILs with a reason when its evidence is missing or not a pass.
    missing = _judge(tmp_path / "missing", main=_report(_main_cases() - {"ISO-EGRESS-001"}))
    _fails_with(missing, "ISO-EGRESS-001 (BM-10): required case missing from the report")
    skipped_main = _report(_main_cases())
    record = next(t for t in skipped_main["tests"] if t["cases"] == ["ISO-CAP-001"])
    record["outcome"], record["reason"] = "skipped", "NOT_RUN: evidence profile DOCKER not available"
    skipped_main["cases"]["ISO-CAP-001"] = {"result": "NOT_RUN", "tests": 1, "outcomes": {"skipped": 1}}
    skipped = _judge(tmp_path / "skipped", main=skipped_main)
    _fails_with(skipped, "ISO-CAP-001: result 'NOT_RUN', not 'PASS'")
    _fails_with(skipped, "every docker test must pass")
    _fails_with(_judge(tmp_path / "norecord", supply=(True, False)), "no egress observation record was supplied")
    failed, _, _ = active_record(load_rc=1, load_err="Error: syntax error")
    _fails_with(_judge(tmp_path / "failed", record=failed), "observation status is 'FAILED'")


def test_with_bm10_absent_nothing_of_bm10_is_required(tmp_path: Path) -> None:
    errors: list[str] = []
    scope = tool.compute_scope(frozenset(_owned_file(m) for m in [*MERGED, "BM-11"]), CATALOG, DAG, errors)
    assert errors == []
    assert not _docker_cases(["BM-10"]) & set(scope.required)
    assert len(scope.required) == 24


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda r: r.update(extra_unknown={"x": 1}), "unknown key(s) extra_unknown; the schema is closed"),
        (lambda r: r.update(unsupported=True), "unknown key(s) unsupported"),
        (lambda r: r["counts"].update(forward_external_v6=7), "unknown key(s) counts.forward_external_v6"),
        (lambda r: r["controls"]["exclusion"].update(note="x"), "unknown key(s) controls.exclusion.note"),
        (lambda r: r["table"].pop("deleted"), "lacks key(s) table.deleted"),
        (lambda r: r.update(reasons=["the observation table could not be deleted"]), "status ACTIVE with reasons"),
        (lambda r: r["table"].update(name="inet other"), "names table 'inet other'"),
        (lambda r: r["table"].update(deleted=False), "the observation table was not deleted"),
    ],
)
@pytest.mark.usefixtures("required")
def test_the_record_schema_is_closed(tmp_path: Path, mutate: Any, message: str) -> None:
    result = _judge(tmp_path, record_mutator=mutate)
    _fails_with(result, f"{CASE}: host observation: ")
    _fails_with(result, message)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda e: e.pop("owner"), "missing or empty owner"),
        (lambda e: e.pop("activation"), "missing or empty activation"),
        (lambda e: e.update(closure="  "), "missing or empty closure"),
        (lambda e: e.update(owner="BM-99"), "owner 'BM-99' is not a DAG module"),
        (lambda e: e.update(until_included="BM-15"), "until_included is not a list"),
        (lambda e: e.update(expires="never"), "unknown field(s) expires"),
    ],
)
def test_a_deferral_without_the_required_fields_is_refused_and_defers_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: Any, message: str
) -> None:
    deferred = copy.deepcopy(tool.DEFERRED)
    change(deferred["LAB-V18-001"])
    monkeypatch.setattr(tool, "DEFERRED", deferred)
    errors: list[str] = []
    scope = tool.compute_scope(frozenset(_owned_file(m) for m in MERGED), CATALOG, DAG, errors)
    assert any(e.startswith(f"deferral LAB-V18-001 is malformed: {message}") for e in errors), errors
    assert "LAB-V18-001" in scope.required
    assert "LAB-V18-001" not in scope.deferred


# ------------------------------------------------------------------ the CLI, isolated, on a synthetic artifact


def test_the_judge_help_offers_the_observation_options_under_isolation() -> None:
    done = subprocess.run(
        [*child_python("-I", "-S"), str(JUDGE_PATH), "--help"], capture_output=True, text=True, timeout=60, check=False
    )
    assert done.returncode == 0, done.stderr
    for option in ("--observed-report", "--observation ", "--observer"):
        assert option in done.stdout, option


def _git(root: Path, *args: str) -> str:
    proc = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, timeout=60, check=True)
    return proc.stdout.strip()


@pytest.mark.usefixtures("required")
def test_the_cli_judges_a_synthetic_artifact_directory(tmp_path: Path) -> None:
    if shutil.which("git") is None:
        pytest.skip("NOT_RUN: git is not installed")
    root = tmp_path / "candidate"
    root.mkdir()
    _git(root, "init", "-q")
    _git(root, "config", "core.autocrlf", "false")
    _git(root, "config", "user.name", "t")
    _git(root, "config", "user.email", "t@example.invalid")
    for rel in ("docs/pack/validation/gate_catalog.json", "orchestration/dag.json"):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO / rel, root / rel)
    for rel in sorted({_owned_file(m) for m in ALL}):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text("x\n", encoding="utf-8")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "candidate")
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "report.json").write_text(json.dumps(_report(_main_cases())), encoding="utf-8")
    (evidence / "docker-version.json").write_text(json.dumps({"Server": {"Version": "28.0.4"}}), encoding="utf-8")
    observed = json.dumps(_report({CASE})).encode("utf-8")
    (evidence / "observed-report.json").write_bytes(observed)
    record, _, _ = active_record(report=observed)
    (evidence / "egress-observation.json").write_text(json.dumps(record), encoding="utf-8")

    def run(*extra: str) -> tuple[int, dict[str, Any]]:
        out = tmp_path / "accounting.json"
        code = tool.main(
            [
                "--report",
                str(evidence / "report.json"),
                "--expected-head",
                _git(root, "rev-parse", "HEAD"),
                "--docker-version",
                str(evidence / "docker-version.json"),
                "--root",
                str(root),
                "--json-out",
                str(out),
                *extra,
            ]
        )
        return code, json.loads(out.read_text(encoding="utf-8"))

    code, out = run(
        "--observed-report",
        str(evidence / "observed-report.json"),
        "--observation",
        str(evidence / "egress-observation.json"),
        "--observer",
        str(OBSERVER_PATH),
    )
    assert code == 0, out["violations"]
    assert out["observation"]["required_cases"] == [CASE]
    assert out["observation"]["observed_report_sha256"] == hashlib.sha256(observed).hexdigest()
    assert any(r["case"] == CASE and r["result"] == "PASS" for r in out["required"])
    code, out = run()  # the same artifact without the observed inputs
    assert code == 1
    assert any("no observed report was supplied" in v for v in out["violations"])
    assert any("no egress observation record was supplied" in v for v in out["violations"])
