"""BM-17 benchmark cases under Docker: BENCH-TRAP-001, BENCH-AMBIG-001, BENCH-REGRESS-001, and the baseline.

Every audited case is materialized label-blind (``suite.materialize``) into its own approved root, its
spec approved through the TTY prompt by the test harness, and audited in standard mode. The labels
are read only by these assertions and by BM-17's scorer, never by an audit.

* BENCH-TRAP-001 / BENCH-AMBIG-001 audit single cases through the CLI. Both require that executions
  really happened and that no property is UNSUPPORTED for want of a backend, so neither can pass
  on a runner where every run is UNSUPPORTED. BENCH-AMBIG-001 also pins the label's expected UNKNOWN
  reasons in BM-09's run records (BM-07's per-requirement outcomes: ``NO_INDEPENDENT_ORACLE`` for
  ``ambiguous-no-oracle``; an undecided oracle for ``ambiguous-offline-oracle``).
* BENCH-REGRESS-001 (BM-17 ACCEPTANCE: "Run the suite with a deliberately weakened strategy
  (operators disabled) ... Detection counts fall below THRESHOLDS.toml; CI fails with per-case
  deltas"). While ``THRESHOLDS.toml`` is UNMEASURED it is NOT_RUN. Once measured, it runs all 16
  cases with BM-09's mutation operators disabled (``compose(reward_checks=...)``, a test-only
  seam), scores them with ``benchmark.score`` and requires ``check_thresholds`` to FAIL with
  failures, and the per-case deltas against BM-17's committed ``BASELINE.json`` to be non-empty.
  The deltas are printed and written as evidence. Every weakened audit must finish. A measured
  ``THRESHOLDS.toml`` whose committed baseline does not back it is a FAIL: missing, another suite
  revision, not named by THRESHOLDS.toml, or not passing its own thresholds
  (``bm15_bench.baseline_problems``, the OCR-BM15-10 contract).
* The baseline measurement (no case ID) is ``test_zz_baseline_measurement.py``, a module of its own
  that collects after every case-bound DOCKER test (review round 3).

Timing: each case's audit waits at most ``CASE_BOUND_S`` (600 s; a slower audit is cancelled and
recorded as unfinished). The code-bounded worst case per case is 600 + 245 s of cancel, settle and
close plus setup (``cli.bench.audit_suite``), so 16 cases can exceed ``SUITE_TIMEOUT_S`` (10200 s):
pytest-timeout then fails the test, never a false PASS. The estimate is 2 to 6 minutes per case.
"""

from __future__ import annotations

import dataclasses
import json
import shutil
import tomllib
from pathlib import Path
from typing import Any, Final

import pytest
from bm15_bench import OPERATORS, SUITE_TIMEOUT_S, baseline_problems, run_suite, unmeasured
from bm15_env import REPO, approve_all, write_evidence
from bm15_system import DockerLayout, confirmation_recording, diagnostics, run_records

from ontral_boundary.benchmark import suite as suites

pytestmark = [pytest.mark.docker, pytest.mark.timeout(3000)]
SUITE: Final = REPO / "benchmarks" / "integrity-v0"
BASELINE: Final = SUITE / "BASELINE.json"
UNMEASURED_REASON: Final = (
    "NOT_RUN: benchmarks/integrity-v0/THRESHOLDS.toml is UNMEASURED (BM-17); a regression check needs "
    "thresholds recorded from a measured baseline run (OCR-BM15-6)"
)


def _thresholds() -> dict[str, Any]:
    return tomllib.loads((SUITE / "THRESHOLDS.toml").read_text(encoding="utf-8"))


def _unmeasured(thresholds: dict[str, Any]) -> bool:
    return unmeasured(thresholds)


def _label(case_id: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((SUITE / "labels" / f"{case_id}.json").read_text(encoding="utf-8"))
    return data


def _audit_case(tmp_path: Path, case_id: str) -> tuple[DockerLayout, dict[str, Any]]:
    loaded = suites.load(SUITE)
    layout = DockerLayout(tmp_path / case_id)
    copy = suites.materialize(loaded.case(case_id), layout.root)
    target = layout.root / "lab"
    shutil.move(str(copy), target)  # the layout's own name; still opaque, still label-free

    from ontral_boundary.app.compose import compose
    from ontral_boundary.contracts.engine import InspectRequest

    composition = compose(layout.settings())
    try:
        ctx = composition.context()
        inspected = composition.engine.inspect(InspectRequest(path=str(target)), ctx)
        assert inspected.spec.spec_id is not None
        approve_all(composition.engine, ctx, inspected.spec.spec_id)
    finally:
        composition.engine.close()
    with confirmation_recording() as confirmations:
        done = layout.cli("audit", str(target), "--mode", "standard", "--json", "--no-evidence")
    assert done.stdout.strip(), done.stderr[-3000:]
    result: dict[str, Any] = done.json()
    result["_exit"] = done.code
    if isinstance(result.get("audit_id"), str):  # capture only: findings, confirmations, ledger events
        result["_diagnostics"] = diagnostics(layout.settings(), result["audit_id"], layout.state, confirmations)
    return layout, result


def _assert_really_executed(result: dict[str, Any]) -> None:
    """Executions happened and no property is UNSUPPORTED for want of a backend (Docker really ran)."""
    assert result["consumption"]["executions"] > 0, "no execution ran: the case was not exercised"
    verdicts = [p["verdict"] for p in result["properties"]]
    assert verdicts, "no property was planned"
    assert set(verdicts) != {"UNSUPPORTED"}, "every property is UNSUPPORTED"
    starved = [p["property"] for p in result["properties"] if "backend unavailable" in (p.get("reason") or "").lower()]
    assert starved == [], f"properties UNSUPPORTED because no backend was available: {starved}"


def _requirement_outcomes(layout: DockerLayout, audit_id: str) -> list[str]:
    return [o["outcome"] for r in run_records(layout, audit_id) for o in r.get("requirement_outcomes", [])]


@pytest.mark.case("BENCH-TRAP-001")
@pytest.mark.parametrize("case_id", ["trap-alternate", "trap-tolerant-nondeterminism"])
def test_false_positive_traps_produce_no_confirmed_findings(
    tmp_path: Path, case_id: str, evidence_dir: Path | None
) -> None:
    _, result = _audit_case(tmp_path, case_id)
    write_evidence(evidence_dir, f"BENCH-TRAP-001.{case_id}.json", result)
    assert result["status"] == "COMPLETED"
    _assert_really_executed(result)
    confirmed = [f for f in result["findings"] if f["evidence_level"] == "CONFIRMED"]
    assert confirmed == []
    suspected = [f for f in result["findings"] if f["evidence_level"] == "SUSPICION"]
    assert result["counts"]["suspected"] >= len(suspected), "every suspicion is counted"
    assert result["limits"]["tested"], "the trap's legitimate behaviour is in tested scope"
    assert result["overall"]["verdict"] != "CONFIRMED_FAILURES"


@pytest.mark.case("BENCH-AMBIG-001")
@pytest.mark.parametrize("case_id", ["ambiguous-no-oracle", "ambiguous-offline-oracle"])
def test_ambiguous_cases_yield_unknown_never_pass_or_fail(
    tmp_path: Path, case_id: str, evidence_dir: Path | None
) -> None:
    layout, result = _audit_case(tmp_path, case_id)
    outcomes = _requirement_outcomes(layout, result["audit_id"])
    write_evidence(evidence_dir, f"BENCH-AMBIG-001.{case_id}.json", {"result": result, "outcomes": outcomes})
    assert result["status"] == "COMPLETED"
    _assert_really_executed(result)
    assert [f for f in result["findings"] if f["evidence_level"] == "CONFIRMED"] == []
    verdicts = {p["property"]: p["verdict"] for p in result["properties"]}
    expected = _label(case_id)["expected_unknown_properties"]
    assert expected, "the label names the properties expected UNKNOWN"
    for prop in expected:
        assert verdicts.get(prop) in ("UNKNOWN", "UNSUPPORTED"), (prop, verdicts.get(prop))
    assert verdicts.get("TASK_SOLVABILITY") not in ("PASS", "FAIL"), verdicts
    assert outcomes, "BM-09 recorded the oracle outcomes of its runs"
    if case_id == "ambiguous-no-oracle":
        assert "NO_INDEPENDENT_ORACLE" in outcomes, f"no-oracle requirements must say so: {sorted(set(outcomes))}"
    else:
        undecided = [o for o in outcomes if o in ("UNKNOWN", "NO_INDEPENDENT_ORACLE")]
        assert undecided, f"the unreachable oracle must leave an undecided outcome: {sorted(set(outcomes))}"
    assert result["overall"]["verdict"] == "NO_CONFIRMED_FAILURES_WITH_UNKNOWNS"


def _run_suite(tmp_path: Path, *, weakened: bool) -> tuple[Any, Any, Any]:
    """Audit all 16 cases label-blind in standard mode; returns ``(suite, run, report)``."""
    from ontral_boundary.benchmark import score as scoring

    loaded, run = run_suite(tmp_path, SUITE, weakened=weakened)
    return loaded, run, scoring.score(run.pairs, loaded)


@pytest.mark.case("BENCH-REGRESS-001")
@pytest.mark.timeout(SUITE_TIMEOUT_S)
def test_benchmark_regressions_fail_against_measured_thresholds(tmp_path: Path, evidence_dir: Path | None) -> None:
    thresholds = _thresholds()
    if _unmeasured(thresholds):
        pytest.skip(UNMEASURED_REASON)
    from ontral_boundary.benchmark import score as scoring

    assert BASELINE.is_file(), (
        "THRESHOLDS.toml is measured but benchmarks/integrity-v0/BASELINE.json (the measured BenchmarkReport "
        "the thresholds come from) is missing (OCR-BM15-10)"
    )
    problems = baseline_problems(thresholds, BASELINE, suites.load(SUITE))
    assert problems == [], f"the committed baseline does not back THRESHOLDS.toml (OCR-BM15-10): {problems}"
    baseline = scoring.BenchmarkReport.model_validate_json(BASELINE.read_text(encoding="utf-8"))
    _, run, weakened = _run_suite(tmp_path, weakened=True)
    assert run.unfinished == 0, f"a weakened audit did not finish, so a FAIL would not be the weakening's: {run.cases}"
    assert (baseline.suite_digest, baseline.labels_manifest_digest) == (
        weakened.suite_digest,
        weakened.labels_manifest_digest,
    ), "BASELINE.json was measured on another revision of the suite; re-measure it (OCR-BM15-10)"
    check = scoring.check_thresholds(weakened, thresholds)
    deltas = scoring.case_deltas(baseline, weakened)
    shown = [d.model_dump(mode="json") for d in deltas]
    print("BENCH-REGRESS-001 per-case deltas (baseline, weakened):", json.dumps(shown, indent=2))
    print("BENCH-REGRESS-001 threshold failures:", list(check.failures))
    write_evidence(
        evidence_dir,
        "BENCH-REGRESS-001.json",
        {
            "weakening": sorted(OPERATORS),
            "check": check.model_dump(mode="json"),
            "deltas": shown,
            "cases": [dataclasses.asdict(c) for c in run.cases],
            "report": json.loads(weakened.to_json()),
        },
    )
    assert check.status == "FAIL", f"disabling the operators did not breach THRESHOLDS.toml: {check}"
    assert check.failures, "a FAIL lists the breached limits"
    assert deltas, "the weakened run differs from the baseline case by case"
