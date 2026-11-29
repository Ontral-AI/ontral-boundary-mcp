"""The baseline measurement keeps each case's evidence as it goes (review round 3, F1). No Docker.

``cli.bench.audit_suite`` calls ``on_case`` as soon as each case's audit is terminal, and the
measurement test writes ``BM-15/BENCH-BASELINE.case-<NNN>.json`` there (``bm15_bench.case_evidence``).
Here the first cases of integrity-v0 are audited label-blind in quick mode with no docker on
``PATH``: the audits finish at once with UNSUPPORTED runtime properties. That shows:

* each case's file exists the moment its callback returns, before the next case starts;
* an interruption after the first case (standing in for a pytest timeout or a job limit) still
  leaves that case's file;
* ``add_scores`` later adds the scored entry to every file.
"""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any

import pytest
from bm15_bench import add_scores, case_evidence, case_evidence_name
from bm15_env import REPO, Layout, no_docker_on_path

from ontral_boundary.benchmark import suite as suites
from ontral_boundary.cli.bench import audit_suite

SUITE = REPO / "benchmarks" / "integrity-v0"


class _InterruptedError(Exception):
    """Stands in for a pytest timeout that fires after the first case."""


def _subset(count: int) -> Any:
    loaded = suites.load(SUITE)
    return dataclasses.replace(loaded, cases=loaded.cases[:count])


def test_each_case_is_written_as_soon_as_it_finishes(layout: Layout, tmp_path: Path) -> None:
    target = tmp_path / "evidence"
    seen: list[list[str]] = []

    def keep(index: int, case: Any, _result: Any) -> None:
        case_evidence(target, index, case)
        seen.append(sorted(p.name for p in (target / "BM-15").glob("BENCH-BASELINE.case-*.json")))

    with no_docker_on_path(layout):
        run = audit_suite(_subset(2), tmp_path / "work", mode="quick", config_dir=str(layout.config), on_case=keep)
    assert [len(names) for names in seen] == [1, 2], "each file exists before the next case starts"
    for index, case in enumerate(run.cases):
        data = json.loads((target / "BM-15" / case_evidence_name(index)).read_text(encoding="utf-8"))
        assert data["case_id"] == case.case_id
        assert data["audit_id"] == case.audit_id
        assert data["status"] == case.status
        assert data["unfinished"] is (case.status != "COMPLETED")
        assert data["executions"] == case.executions
        assert data["wall_clock_s"] == case.wall_clock_s
        assert data["scored"] is None, "labels are read only after every audit finished"


def test_an_interruption_after_the_first_case_keeps_that_case(layout: Layout, tmp_path: Path) -> None:
    target = tmp_path / "evidence"

    def keep_then_stop(index: int, case: Any, _result: Any) -> None:
        case_evidence(target, index, case)
        raise _InterruptedError

    with no_docker_on_path(layout), pytest.raises(_InterruptedError):
        audit_suite(_subset(3), tmp_path / "work", mode="quick", config_dir=str(layout.config), on_case=keep_then_stop)
    kept = sorted(p.name for p in (target / "BM-15").glob("BENCH-BASELINE.case-*.json"))
    assert kept == [case_evidence_name(0)], kept


def test_scores_are_added_once_the_suite_is_scored(tmp_path: Path) -> None:
    from types import SimpleNamespace

    target = tmp_path / "evidence"
    case = SimpleNamespace(case_id="sound-basic", audit_id="aud_x", status="COMPLETED", executions=3, wall_clock_s=1.5)
    case_evidence(target, 0, case)
    scored = SimpleNamespace(case_id="sound-basic", model_dump=lambda mode: {"case_id": "sound-basic", "misses": 0})
    add_scores(target, [case], SimpleNamespace(cases=[scored]))
    data = json.loads((target / "BM-15" / case_evidence_name(0)).read_text(encoding="utf-8"))
    assert data["scored"] == {"case_id": "sound-basic", "misses": 0}


def test_case_diagnostics_find_each_case_store_where_run_suite_puts_it(layout: Layout, tmp_path: Path) -> None:
    """The measurement's per-case diagnostics read the case's own store (``run_suite``'s layout: work/, pins/k)."""
    from bm15_bench import case_diagnostics

    pins = tmp_path / "pins" / "k"  # bm15_system.DockerLayout(tmp_path / "pins").config
    pins.mkdir(parents=True)
    with no_docker_on_path(layout):
        run = audit_suite(_subset(1), tmp_path / "work", mode="quick", config_dir=str(pins))
    captured = case_diagnostics(tmp_path, 0, run.cases[0].audit_id, [])
    assert "capture_error" not in captured, captured.get("capture_error")
    assert captured["audit_id"] == run.cases[0].audit_id
    assert isinstance(captured["findings"], list)
    assert isinstance(captured["timeline_events"], list)
