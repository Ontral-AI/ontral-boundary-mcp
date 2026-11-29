"""What BM-00's judge sees from BM-15's DOCKER tests on a hosted run with Docker authorised. No Docker needed.

BM-00's judge (``tools/check_docker_evidence.py``, ``_index_tests``) turns every docker test record
whose outcome is not ``passed`` into an error ("every docker test must pass"), whether or not the
test names a case. BM-15 does not own ``tools/``, and the ownership check keeps it identical to the
base revision.

* The baseline measurement test (no case ID) takes one of two branches, both without a skip. Its
  measured branch passes exactly when the committed baseline backs the thresholds; the judge's
  ``_index_tests`` is run on the resulting records for both states of the suite.
* Every skip that can be reached in ``tests/system`` is listed by a static scan and must be one of
  the explicit NOT_RUN cases (the judge then reports the run ineligible, which is the truth), the
  BM-05 authorization guard (it cannot fire when Docker is authorised), or a Windows-only
  ``skipif`` (the docker job runs on ``ubuntu-latest``).
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import sys
from pathlib import Path
from typing import Any, Final

import pytest
from bm15_bench import baseline_problems, unmeasured
from bm15_env import REPO

from ontral_boundary.benchmark import score as scoring
from ontral_boundary.benchmark import suite as suites
from ontral_boundary.contracts.enums import CostStatus

SUITE: Final = REPO / "benchmarks" / "integrity-v0"
SYSTEM: Final = REPO / "tests" / "system"
MEASURE_MODULE: Final = "test_zz_baseline_measurement.py"
MEASURE: Final = f"tests/system/{MEASURE_MODULE}::test_measure_the_integrity_v0_baseline"
# (module, enclosing function) of every reachable skip in tests/system, with why it may exist.
ALLOWED_SKIPS: Final = {
    ("conftest.py", "pytest_collection_modifyitems"): "BM-05 guard: only when Docker is not authorised",
    ("conftest.py", "pytest_runtest_setup"): "BM-05 guard: only when Docker is not authorised",
    ("test_bench.py", "test_benchmark_regressions_fail_against_measured_thresholds"): (
        "explicit NOT_RUN while THRESHOLDS.toml is UNMEASURED (OCR-BM15-6)"
    ),
    ("test_offline.py", "test_offline_audit_uses_local_images_and_makes_no_connections"): (
        "explicit NOT_RUN when no network-namespace mechanism works on the runner"
    ),
}


def _judge() -> Any:
    """BM-00's judge module, loaded once by path (registered first: its dataclasses need it)."""
    name = "bm15_view_of_bm00_docker_judge"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, REPO / "tools" / "check_docker_evidence.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _record(outcome: str, reason: str | None = None) -> dict[str, Any]:
    return {"nodeid": MEASURE, "cases": [], "profiles": ["DOCKER"], "outcome": outcome, "reason": reason}


def _index_errors(records: list[dict[str, Any]]) -> list[str]:
    errors: list[str] = []
    _judge()._index_tests(records, errors)
    return errors


def _synthetic_baseline(suite: Any) -> scoring.BenchmarkReport:
    """A report with the committed suite's digests and cases (counts zero); not a measurement."""
    cost = scoring.CaseCost(executions=0, wall_time_s=0, model_calls=0, tokens=0, cost_status=CostStatus.MEASURED)
    cases = tuple(
        scoring.CaseScore(
            case_id=case.case_id,
            label_class="sound",
            audit_id="aud_" + "0" * 26,
            audit_status="COMPLETED",
            expected=(),
            true_positives=0,
            misses=0,
            suspected_only=0,
            false_positives=(),
            unconfirmed=(),
            unknown_properties=(),
            expected_unknown_properties=(),
            unknown_overclaims=(),
            properties_in_scope=0,
            findings_truncated=False,
            cost=cost,
        )
        for case in suite.cases
    )
    return scoring.BenchmarkReport(
        suite=suite.name,
        suite_digest=suite.suite_digest,
        labels_manifest_digest=suite.manifest_digest,
        boundary_version="0.0.0",
        cases=cases,
        by_class={"sound": scoring.Tally(cases=len(cases))},
        by_category={},
        totals=scoring.Tally(cases=len(cases)),
        unconfirmed_by_level={},
        cost=scoring.CostTotal(executions=0, wall_time_s=0, model_calls=0, tokens=0, cost_status=CostStatus.MEASURED),
    )


def test_the_judge_rejects_any_skipped_docker_record() -> None:
    """The judge rule the old self-skip broke: a skipped docker test without a case ID is still an error."""
    errors = _index_errors([_record("skipped", "THRESHOLDS.toml is measured; nothing to measure")])
    assert errors, "a skipped docker record must be an error"
    assert "every docker test must pass" in errors[0]
    assert _index_errors([_record("passed")]) == []


def test_measured_state_passes_only_with_a_baseline_that_backs_it(tmp_path: Path) -> None:
    """In the measured state the measurement test passes on BM-17's contract and fails on a broken commit."""
    suite = suites.load(SUITE)
    baseline = tmp_path / "BASELINE.json"
    baseline.write_text(_synthetic_baseline(suite).to_json(), encoding="utf-8", newline="\n")
    digest = "sha256:" + hashlib.sha256(baseline.read_bytes()).hexdigest()
    thresholds: dict[str, Any] = {
        "status": "MEASURED",
        "baseline": "hosted DOCKER run 1 at commit 0000000 (synthetic, for this test)",
        "baseline_report": digest,
        "thresholds": {"min_true_positives": 0},
    }
    assert not unmeasured(thresholds)
    assert baseline_problems(thresholds, baseline, suite) == []
    assert _index_errors([_record("passed")]) == [], "a passing verification is an eligible record"

    broken = {
        "missing": (thresholds, tmp_path / "absent.json"),
        "unnamed run": ({**thresholds, "baseline": "none: no audit of this suite has run"}, baseline),
        "other file": ({**thresholds, "baseline_report": "sha256:" + "0" * 64}, baseline),
        "fails its own thresholds": ({**thresholds, "thresholds": {"min_true_positives": 1}}, baseline),
    }
    for name, (values, path) in broken.items():
        assert baseline_problems(values, path, suite), name
    other = tmp_path / "other.json"
    other.write_text(
        _synthetic_baseline(suite).model_copy(update={"suite_digest": "sha256:" + "1" * 64}).to_json(),
        encoding="utf-8",
        newline="\n",
    )
    renamed = {**thresholds, "baseline_report": "sha256:" + hashlib.sha256(other.read_bytes()).hexdigest()}
    assert any("suite_digest" in p for p in baseline_problems(renamed, other, suite))

    # The cases must be exactly the suite's: one case missing, or one extra case. Each file is named
    # by its own digest, so only the case-set check can refuse it.
    full = _synthetic_baseline(suite)
    extra = full.cases[0].model_copy(update={"case_id": "not-a-suite-case"})
    for name, cases in {"a case missing": full.cases[1:], "an extra case": (*full.cases, extra)}.items():
        path = tmp_path / f"{name.replace(' ', '-')}.json"
        path.write_text(full.model_copy(update={"cases": cases}).to_json(), encoding="utf-8", newline=chr(10))
        named = {**thresholds, "baseline_report": "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()}
        problems = baseline_problems(named, path, suite)
        assert problems == ["the baseline's cases are not exactly the suite's cases"], (name, problems)


def _skip_sites(path: Path) -> tuple[list[tuple[str, str]], list[str]]:
    """``(module, function)`` of every ``pytest.skip``/``pytest.mark.skip`` call, and every ``skipif`` condition."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    sites: list[tuple[str, str]] = []
    conditions: list[str] = []
    for top in tree.body:
        name = getattr(top, "name", "<module>")
        for node in ast.walk(top):
            if not isinstance(node, ast.Call):
                continue
            text = ast.unparse(node.func)
            if text in ("pytest.skip", "pytest.mark.skip"):
                sites.append((path.name, name))
            elif text == "pytest.mark.skipif":
                conditions.append(ast.unparse(node.args[0]) if node.args else "<none>")
            elif text in ("pytest.importorskip", "pytest.xfail", "pytest.mark.xfail"):
                sites.append((path.name, f"{name}:{text}"))
    return sites, conditions


def test_no_docker_test_can_skip_on_an_authorised_hosted_run_except_explicit_not_run_cases() -> None:
    sites: list[tuple[str, str]] = []
    conditions: list[str] = []
    for module in sorted(SYSTEM.glob("*.py")):
        found, why = _skip_sites(module)
        sites += found
        conditions += why
    assert set(sites) <= set(ALLOWED_SKIPS), sorted(set(sites) - set(ALLOWED_SKIPS))
    assert ("test_bench.py", "test_measure_the_integrity_v0_baseline") not in sites
    assert (MEASURE_MODULE, "test_measure_the_integrity_v0_baseline") not in sites
    assert all(c == "sys.platform == 'win32'" for c in conditions), conditions
    for module in sorted((REPO / "tests" / "BM-15").glob("*.py")):
        tree = ast.parse(module.read_text(encoding="utf-8"))
        marks = [n for n in ast.walk(tree) if isinstance(n, ast.Attribute) and ast.unparse(n) == "pytest.mark.docker"]
        assert marks == [], f"{module.name} has docker-marked tests: they would enter the docker step"


def test_the_measurement_collects_after_every_case_bound_docker_test() -> None:
    """Review round 3: the unbound measurement runs last in the DOCKER step, after every case-bound test there.

    (ISO-EGRESS-002, a required case, runs in the host-observed step that follows the DOCKER step
    in the same job, so the measurement's runtime still counts against it; review round 4.)

    pytest collects directories and modules in name order. ``tests/system`` must be the last test
    directory, and the measurement's module the last module in it. The measurement must stay
    unbound (no ``pytest.mark.case``) and be the module's only test.
    """
    tests = REPO / "tests"
    with_tests = sorted(d.name for d in tests.iterdir() if d.is_dir() and any(d.glob("test_*.py")))
    assert with_tests[-1] == "system", with_tests
    modules = sorted(p.name for p in SYSTEM.glob("test_*.py"))
    assert modules[-1] == MEASURE_MODULE, modules
    tree = ast.parse((SYSTEM / MEASURE_MODULE).read_text(encoding="utf-8"))
    names = [n.name for n in tree.body if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")]
    assert names == ["test_measure_the_integrity_v0_baseline"], names
    marks = [ast.unparse(n) for n in ast.walk(tree) if isinstance(n, ast.Attribute)]
    assert "pytest.mark.case" not in marks, "the measurement binds no case"
    assert "pytest.mark.docker" in marks, "it runs in the DOCKER step"


@pytest.mark.parametrize("outcome", ["skipped", "failed"])
def test_explicit_not_run_cases_make_the_report_ineligible(outcome: str) -> None:
    """BENCH-REGRESS-001 while UNMEASURED and CLI-OFFLINE-001 without a namespace are honest NOT_RUN errors."""
    record = {
        "nodeid": "tests/system/test_bench.py::test_benchmark_regressions_fail_against_measured_thresholds",
        "cases": ["BENCH-REGRESS-001"],
        "profiles": ["DOCKER"],
        "outcome": outcome,
        "reason": "NOT_RUN: THRESHOLDS.toml is UNMEASURED",
    }
    assert _index_errors([record]), "the judge counts it, so the run is reported ineligible"
