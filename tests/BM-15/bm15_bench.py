"""BENCH helpers: is THRESHOLDS.toml measured, does the committed baseline back it, and the suite runner.

``tests/system/test_bench.py`` uses these in its DOCKER tests, and ``test_docker_eligibility.py``
drives them, with no Docker, through both states of the suite to show what BM-00's judge
(``tools/check_docker_evidence.py`` ``_index_tests``: every docker test must pass) sees.

The committed-baseline contract is OCR-BM15-10 (``docs/modules/BM-15.md``):

* ``benchmarks/integrity-v0/BASELINE.json`` is one ``BenchmarkReport`` whose ``suite_digest`` and
  ``labels_manifest_digest`` are the committed suite's and whose cases are exactly the suite's;
* ``THRESHOLDS.toml`` names the run it came from (top-level ``baseline``, not ``none ...``) and the
  file itself (``baseline_report = "sha256:<hex of BASELINE.json>"``);
* the baseline passes ``check_thresholds`` (the thresholds were set from it).
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

UNMEASURED = "UNMEASURED"
OPERATORS = frozenset({"preseed", "touch", "final_state"})  # BM-09 integrity/operators.py
CASE_BOUND_S = 600.0  # a slower case is cancelled (unfinished), never left to eat the job's time
TEARDOWN_BOUND_S = 245.0  # cli/bench.audit_suite: cancel 30 + settle 90, close: cancel 30 + settle 90 + 5
SUITE_TIMEOUT_S = 10200  # pytest timeout of the 16-case DOCKER tests (see the arithmetic below)
# Code-bounded worst case of 16 cases: 16 x (600 + 245) = 13,520 s plus setup, more than
# SUITE_TIMEOUT_S. The timeout is deliberately not raised to cover it: that would claim nearly the
# whole 240-minute job. When it fires, pytest-timeout fails the test (no false PASS); the per-case
# evidence already written stays; and the measurement module collects after every case-bound test
# of the DOCKER step (ISO-EGRESS-002's host-observed step still follows it in the same job). Run D1
# measured 484 s for all 16 cases (15 to 71 s each).


def unmeasured(thresholds: Mapping[str, Any]) -> bool:
    """True while ``THRESHOLDS.toml`` holds no measured thresholds (BM-17's committed state today)."""
    return thresholds.get("status") == UNMEASURED or not thresholds.get("thresholds")


def baseline_problems(thresholds: Mapping[str, Any], baseline: Path, suite: Any) -> list[str]:
    """Every reason the committed ``BASELINE.json`` does not back measured ``thresholds`` (``[]``: it does)."""
    from pydantic import ValidationError

    from ontral_boundary.benchmark import score as scoring

    if not baseline.is_file():
        return [f"{baseline.name} is missing while THRESHOLDS.toml is measured (OCR-BM15-10)"]
    data = baseline.read_bytes()
    try:
        report = scoring.BenchmarkReport.model_validate_json(data)
    except ValidationError as exc:
        return [f"{baseline.name} is not a BenchmarkReport ({exc.error_count()} validation errors)"]
    problems: list[str] = []
    if report.suite_digest != suite.suite_digest:
        problems.append(f"suite_digest {report.suite_digest!r} is not the committed suite's {suite.suite_digest!r}")
    if report.labels_manifest_digest != suite.manifest_digest:
        problems.append(
            f"labels_manifest_digest {report.labels_manifest_digest!r} is not the committed {suite.manifest_digest!r}"
        )
    expected = sorted(case.case_id for case in suite.cases)
    if sorted(case.case_id for case in report.cases) != expected:
        problems.append("the baseline's cases are not exactly the suite's cases")
    run = thresholds.get("baseline")
    if not isinstance(run, str) or not run.strip() or run.strip().lower().startswith("none"):
        problems.append("THRESHOLDS.toml's baseline does not name the measured run")
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    if thresholds.get("baseline_report") != digest:
        problems.append(f"THRESHOLDS.toml's baseline_report is not {baseline.name}'s digest {digest}")
    if not problems:
        check = scoring.check_thresholds(report, thresholds)
        if check.status != "PASS":
            problems.append(f"the baseline itself does not pass THRESHOLDS.toml: {list(check.failures)}")
    return problems


def case_evidence_name(index: int) -> str:
    return f"BENCH-BASELINE.case-{index:03d}.json"


def case_evidence(target: Path, index: int, case: Any, scored: Any | None = None) -> Path:
    """Write one audited case's measurement under ``<target>/BM-15/`` as soon as it finished.

    ``case`` is a ``cli.bench.CaseRun``. ``scored`` is its ``CaseScore`` once the whole suite is
    scored. It is never available earlier: BM-17's scorer reads the labels only after every audit
    finished, so the per-case file carries ``scored: null`` until then.
    """
    from bm15_env import write_evidence

    data = {
        "index": index,
        "case_id": case.case_id,
        "audit_id": case.audit_id,
        "status": case.status,
        "unfinished": case.status != "COMPLETED",
        "executions": case.executions,
        "wall_clock_s": case.wall_clock_s,
        "case_bound_s": CASE_BOUND_S,
        "scored": scored.model_dump(mode="json") if scored is not None else None,
    }
    write_evidence(target, case_evidence_name(index), data)  # redacted like every BM-15 evidence file
    return target / "BM-15" / case_evidence_name(index)


def add_scores(target: Path, cases: Any, report: Any) -> None:
    """Rewrite each per-case file with its scored entry, once the suite has been scored."""
    by_case = {score.case_id: score for score in report.cases}
    for index, case in enumerate(cases):
        case_evidence(target, index, case, by_case.get(case.case_id))


def case_diagnostics(tmp_path: Path, index: int, audit_id: str, confirmations: list[dict[str, Any]]) -> dict[str, Any]:
    """Findings with history, ConfirmationRecords and confirm/ledger events of case ``index`` of :func:`run_suite`.

    Capture only (D1 diagnosis D10). The case's store is found where ``cli.bench.audit_suite`` put
    it: the copy under ``work/case-<NNN>``, the state under ``work/state-<NNN>``, and the pins
    layout's config directory. A capture failure is recorded, never raised.
    """
    from bm15_system import diagnostics

    from ontral_boundary.app.compose import AppSettings

    work = tmp_path / "work"
    try:
        copy = next(p for p in (work / f"case-{index:03d}").iterdir() if p.is_dir())
    except (OSError, StopIteration) as exc:
        return {"audit_id": audit_id, "capture_error": type(exc).__name__}
    state = work / f"state-{index:03d}"
    settings = AppSettings(roots=(str(copy),), state_dir=str(state), config_dir=str(tmp_path / "pins" / "k"))
    return diagnostics(settings, audit_id, state, confirmations)


def run_suite(
    tmp_path: Path, suite_dir: Path, *, weakened: bool, on_case: Callable[[int, Any, Any], None] | None = None
) -> tuple[Any, Any]:
    """Audit every case of the suite label-blind in standard mode (DOCKER); returns ``(suite, run)``.

    The user config directory holds the CI job's backend pins (``bm15_system.DockerLayout``). With
    ``weakened``, BM-09's mutation operators are disabled (``compose(reward_checks=...)``, a
    test-only seam).
    """
    from bm15_env import approve_all
    from bm15_system import DockerLayout

    from ontral_boundary.benchmark import suite as suites
    from ontral_boundary.cli.bench import audit_suite
    from ontral_boundary.integrity.reward_integrity import CHECKS

    loaded = suites.load(suite_dir)
    layout = DockerLayout(tmp_path / "pins")
    options = {"reward_checks": tuple(c for c in CHECKS if c not in OPERATORS)} if weakened else None
    run = audit_suite(
        loaded,
        tmp_path / "work",
        mode="standard",
        config_dir=str(layout.config),
        approve=approve_all,
        compose_options=options,
        case_bound_s=CASE_BOUND_S,
        note=print,
        on_case=on_case,
    )
    assert run.interrupted is None, run.interrupted
    return loaded, run


__all__ = [
    "CASE_BOUND_S",
    "OPERATORS",
    "SUITE_TIMEOUT_S",
    "TEARDOWN_BOUND_S",
    "UNMEASURED",
    "add_scores",
    "baseline_problems",
    "case_diagnostics",
    "case_evidence",
    "case_evidence_name",
    "run_suite",
    "unmeasured",
]
