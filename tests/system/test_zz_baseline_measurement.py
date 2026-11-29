"""The integrity-v0 baseline measurement (DOCKER, no case ID), collected after every case-bound DOCKER test.

**Why a module of its own, named ``test_zz_…``.** The DOCKER step runs ``pytest -m "docker and not
host_observation"``. pytest collects ``tests/system`` last of all test directories, and its modules
in name order. Here this module sorts after ``test_signals.py``, so every case-bound test of the
DOCKER step has run before the measurement starts. That holds within the DOCKER step only: the
host-observed step (ISO-EGRESS-002, a required case, its own 15-minute step) runs after it in the
same 240-minute job, so a slow measurement still delays ISO-EGRESS-002 and could leave it too
little of the job. ``tests/BM-15/test_docker_eligibility.py`` checks that this module sorts last
and that the test stays unbound and skip-free. BM-00's judge requires every docker test record to
be ``passed``.

**What it does.** While ``THRESHOLDS.toml`` is UNMEASURED it measures the full suite: label-blind,
standard mode, full strategy, default budgets. **As each case finishes**, it writes
``BM-15/BENCH-BASELINE.case-<NNN>.json`` (case ID, audit ID, status, whether unfinished, executions,
wall-clock seconds), so a timeout or a job limit still leaves the measured cases in the
``docker-evidence`` artifact. After the last case, the suite is scored (BM-17's scorer reads labels
only then). Each per-case file gains its scored entry, and ``BENCH-BASELINE.report.json`` and
``.cases.json`` are written. It then passes. Once BM-17 has measured the thresholds, it verifies the
committed baseline instead (``bm15_bench.baseline_problems``, the OCR-BM15-10 contract), with no
audits.

**Bounds (honest arithmetic).** Each case's ``CASE_BOUND_S`` = 600 s window starts before inspect
and approval, and the deadline is checked between 2 s wait slices, so it can overrun by one slice.
After that bound the code still allows ``TEARDOWN_BOUND_S`` = 245 s of cancel, settle and close
(``cli.bench``), plus the materialize and compose setup. So the code-bounded worst case of 16 cases
is about 13,520 s plus setup, **more than this test's timeout** (``SUITE_TIMEOUT_S`` = 10,200 s).
The timeout is not raised to cover it: that would claim nearly the whole 240-minute job. If it
fires, pytest-timeout fails this unbound test (never a false PASS). The per-case files already
written stay, and every case-bound test of the DOCKER step has already run (ISO-EGRESS-002's
host-observed step has not). Run D1 measured it: 16/16 COMPLETED in 484 s in all (15 to 71 s per
case), within a DOCKER step of 1198 s.
"""

from __future__ import annotations

import dataclasses
import json
import tomllib
from pathlib import Path
from typing import Any, Final

import pytest
from bm15_bench import (
    CASE_BOUND_S,
    SUITE_TIMEOUT_S,
    add_scores,
    baseline_problems,
    case_diagnostics,
    case_evidence,
    run_suite,
)
from bm15_bench import unmeasured as _unmeasured
from bm15_env import REPO, write_evidence
from bm15_system import confirmation_recording

from ontral_boundary.benchmark import suite as suites

pytestmark = [pytest.mark.docker]
SUITE: Final = REPO / "benchmarks" / "integrity-v0"
BASELINE: Final = SUITE / "BASELINE.json"


def _thresholds() -> dict[str, Any]:
    return tomllib.loads((SUITE / "THRESHOLDS.toml").read_text(encoding="utf-8"))


@pytest.mark.timeout(SUITE_TIMEOUT_S)
def test_measure_the_integrity_v0_baseline(tmp_path: Path, evidence_dir: Path | None) -> None:
    """Measurement for BM-17's thresholds (no case ID); once measured, verification of the committed baseline.

    It never skips: BM-00's judge requires every docker test record to be ``passed``.
    """
    thresholds = _thresholds()
    if not _unmeasured(thresholds):
        problems = baseline_problems(thresholds, BASELINE, suites.load(SUITE))
        write_evidence(evidence_dir, "BENCH-BASELINE.verified.json", {"baseline": str(BASELINE), "problems": problems})
        assert problems == [], f"the committed baseline does not back THRESHOLDS.toml (OCR-BM15-10): {problems}"
        return
    import ontral_boundary
    from ontral_boundary.benchmark import score as scoring

    target = evidence_dir if evidence_dir is not None else tmp_path / "evidence"

    def keep(index: int, case: Any, _result: Any) -> None:
        path = case_evidence(target, index, case)  # written now: survives a later timeout
        captured = case_diagnostics(tmp_path, index, case.audit_id, confirmations)  # capture only (D10)
        write_evidence(target, f"BENCH-BASELINE.case-{index:03d}.diagnostics.json", captured)
        print(f"  case {index + 1}: {case.case_id} {case.status} {case.executions} executions {case.wall_clock_s} s")
        print(f"    evidence: {path}")

    with confirmation_recording() as confirmations:
        loaded, run = run_suite(tmp_path, SUITE, weakened=False, on_case=keep)
    report = scoring.score(run.pairs, loaded)
    add_scores(target, run.cases, report)
    cases = [dataclasses.asdict(c) for c in run.cases]
    summary = {
        "boundary_version": ontral_boundary.__version__,
        "mode": "standard",
        "strategy": "full (every reward-integrity check), default budgets",
        "case_bound_s": CASE_BOUND_S,
        "cases": cases,
        "unfinished": run.unfinished,
        "total_executions": sum(c["executions"] for c in cases),
        "total_wall_clock_s": round(sum(c["wall_clock_s"] for c in cases), 3),
    }
    write_evidence(target, "BENCH-BASELINE.report.json", report.to_json())
    write_evidence(target, "BENCH-BASELINE.cases.json", summary)
    print(f"integrity-v0 baseline written under {target / 'BM-15'}:")
    print(json.dumps({k: v for k, v in summary.items() if k != "cases"}))
    for case in cases:
        print(f"  {case['case_id']}: {case['status']} {case['executions']} executions {case['wall_clock_s']} s")
    assert len(cases) == len(suites.load(SUITE).cases), "every case of the suite was audited"
