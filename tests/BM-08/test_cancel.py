"""CANCEL-001 (fake-backend parts plus the DOCKER test) and CANCEL-002 (two real processes)."""

from __future__ import annotations

import importlib
import json
import os
import subprocess
import sys
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from bm08_fakes import LabStrategy, clean_observations, lab_strategies, make_finding

from ontral_boundary.audit.context import CancelFlag, StrategyContext, Timeline
from ontral_boundary.contracts.engine import AuditRequest
from ontral_boundary.contracts.enums import AuditMode, AuditStatus, OverallVerdict, Property, Verdict
from ontral_boundary.contracts.ports import StrategyOutput

HERE = Path(__file__).resolve().parent
PROC = HERE / "bm08_proc.py"


def _child_env() -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    env.pop("PYTEST_CURRENT_TEST", None)
    return env


# ------------------------------------------------------------------------------ CANCEL-001 (fake backend)
@pytest.mark.case("CANCEL-001")
def test_cancel_stops_two_in_flight_runs_and_keeps_completed_evidence(harness: Any, write_evidence: Any) -> None:
    env = harness.manifest.environment_id
    in_flight = threading.Semaphore(0)
    torn_down: list[str] = []

    def quick_finding(strategy: LabStrategy, ctx: StrategyContext) -> StrategyOutput:
        with ctx.execution():
            pass
        finding = make_finding(
            environment_id=env, label="completed", prop=Property.TASK_SOLVABILITY, requirement_id=None
        )
        return StrategyOutput(
            findings=(finding,), property_observations=clean_observations(strategy.properties, strategy.name)
        )

    def blocking_run(strategy: LabStrategy, ctx: StrategyContext) -> StrategyOutput:
        backend = ctx.backend
        assert backend is not None
        handle = backend.run(None, None, _Opts(), ctx.run_context())  # type: ignore[arg-type]
        try:
            in_flight.release()
            ctx.sleep(3600)
            ctx.cancel.raise_if_cancelled()
        finally:
            backend.teardown(handle)
            torn_down.append(ctx.step_id)
        return StrategyOutput(property_observations=clean_observations(strategy.properties, strategy.name))

    engine = harness.engine(strategies=lab_strategies(blocking_run, **{"solvability": quick_finding}))
    ctx = harness.ctx()
    handle = engine.start(AuditRequest(environment_id=env, mode=AuditMode.STANDARD), ctx)
    assert in_flight.acquire(timeout=20)
    assert in_flight.acquire(timeout=20)
    assert len(harness.backend.active) == 2
    cancelled = engine.cancel(handle.audit_id, "user cancel", ctx)
    assert cancelled.status == "CANCELLED"
    assert cancelled.partial_evidence_retained is True
    assert harness.backend.active == set()  # both runs' resources removed
    assert handle.audit_id in harness.backend.ended  # BM-05 end_audit ran at audit end
    assert len(torn_down) == 2
    result = engine.status(handle.audit_id, ctx)
    assert result.status is AuditStatus.CANCELLED
    assert result.overall is not None
    assert result.overall.verdict is OverallVerdict.INCOMPLETE
    props = {p.property: p.verdict for p in result.properties}
    assert props[Property.TASK_SOLVABILITY] is Verdict.INCONCLUSIVE  # the completed step's finding is kept
    assert Verdict.PASS not in [v for p, v in props.items() if p is not Property.TASK_SOLVABILITY]
    assert {v for p, v in props.items() if p is not Property.TASK_SOLVABILITY} == {Verdict.NOT_RUN}
    assert len(harness.store.findings.query(audit_id=handle.audit_id)) == 1
    assert engine.cancel(handle.audit_id, "again", ctx).status == "ALREADY_TERMINAL"
    record = engine.record(handle.audit_id, ctx)
    write_evidence(
        "cancel_001_fake.json",
        {
            "cancel": cancelled.model_dump(mode="json"),
            "result": result.model_dump(mode="json"),
            "steps": [s.model_dump(mode="json") for s in record.steps],
        },
    )


@pytest.mark.case("CANCEL-001")
def test_step_completing_as_cancel_arrives_keeps_its_evidence(harness: Any) -> None:
    """A step that returns a complete output right after the cancel is DONE; the audit is still CANCELLED."""
    entered = threading.Event()

    def finishes_anyway(strategy: LabStrategy, ctx: StrategyContext) -> StrategyOutput:
        entered.set()
        ctx.sleep(3600)  # returns at the cancel
        return StrategyOutput(property_observations=clean_observations(strategy.properties, strategy.name))

    engine = harness.engine(strategies=lab_strategies(finishes_anyway))
    ctx = harness.ctx()
    request = AuditRequest(
        environment_id=harness.manifest.environment_id, mode=AuditMode.QUICK, budget=_one_at_a_time()
    )
    handle = engine.start(request, ctx)
    assert entered.wait(20)
    assert engine.cancel(handle.audit_id, "race", ctx).status == "CANCELLED"
    record = engine.record(handle.audit_id, ctx)
    states = [s.state for s in record.steps]
    assert states[0] == "DONE"
    assert set(states[1:]) == {"SKIPPED_CANCEL"}
    result = engine.status(handle.audit_id, ctx)
    assert result.overall is not None
    assert result.overall.verdict is OverallVerdict.INCOMPLETE
    assert result.limits.may_claim is False


def _one_at_a_time() -> Any:
    from ontral_boundary.contracts.records import Budget

    return Budget(max_concurrency=1)


class _Opts:
    offline = False

    def model_copy(self, update: dict[str, Any]) -> _Opts:
        return self


# --------------------------------------------------------------------------------------------- CANCEL-002
@pytest.mark.case("CANCEL-002")
def test_cancel_from_another_process_through_the_durable_flag(harness: Any, write_evidence: Any) -> None:
    out = harness.base / "process_a.json"
    base = [str(harness.state), str(harness.keyhome), str(harness.root)]
    with subprocess.Popen(
        [sys.executable, str(PROC), "audit", *base, str(out)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=_child_env(),
    ) as proc_a:
        try:
            assert proc_a.stdout is not None
            first = json.loads(proc_a.stdout.readline())
            audit_id = first["audit_id"]
            assert first["in_flight"] == 2
            b1 = subprocess.run(
                [sys.executable, str(PROC), "cancel", *base, audit_id],
                capture_output=True,
                text=True,
                env=_child_env(),
                timeout=120,
                check=True,
            )
            first_cancel = json.loads(b1.stdout.strip().splitlines()[-1])
            assert first_cancel["status"] == "CANCEL_REQUESTED"
            _, a_stderr = proc_a.communicate(timeout=120)
            assert proc_a.returncode == 0, a_stderr[-2000:]
        finally:
            if proc_a.poll() is None:
                proc_a.kill()
                proc_a.communicate(timeout=10)
    summary = json.loads(out.read_text(encoding="utf-8"))
    b2 = subprocess.run(
        [sys.executable, str(PROC), "cancel", *base, audit_id],
        capture_output=True,
        text=True,
        env=_child_env(),
        timeout=120,
        check=True,
    )
    second_cancel = json.loads(b2.stdout.strip().splitlines()[-1])
    assert second_cancel["status"] == "ALREADY_TERMINAL"
    assert summary["status"] == "CANCELLED"
    assert summary["overall"] == "INCOMPLETE"
    assert len(summary["strategies_started"]) == 2  # scheduling stopped: no further step started
    assert set(summary["steps"].values()) == {"SKIPPED_CANCEL"}
    assert Verdict.PASS.value not in summary["properties"].values()
    # A observed the flag within one poll interval of its creation.
    flag = CancelFlag(harness.store, audit_id)
    flag_at = json.loads(flag.path.read_text(encoding="utf-8"))["at_ms"]
    events = Timeline(harness.store, audit_id).read()
    observed = next(e for e in events if e["event"] == "audit.cancel_observed")
    observed_ms = int(datetime.fromisoformat(observed["ts"].replace("Z", "+00:00")).timestamp() * 1000)
    latency_ms = observed_ms - flag_at
    assert latency_ms <= summary["poll_interval_s"] * 1000 + 300, latency_ms
    stored = harness.store.audits.get(audit_id)
    assert stored.status is AuditStatus.CANCELLED
    write_evidence(
        "cancel_002.json",
        {
            "process_a": summary,
            "process_b_first": first_cancel,
            "process_b_second": second_cancel,
            "flag_to_observed_ms": latency_ms,
            "audit_record": stored.model_dump(mode="json"),
        },
    )


# --------------------------------------------------------------------------------------------- CANCEL-001 (DOCKER)
@pytest.mark.docker
@pytest.mark.case("CANCEL-001")
def test_cancel_kills_real_children_and_cleans_up(harness: Any, tmp_path: Path, write_evidence: Any) -> None:
    """Standard audit with two concurrent real runs; ``cancel`` from a second process; everything removed in 30 s."""
    import time

    from ontral_boundary.contracts.ports import RunOptions
    from ontral_boundary.execution.plan import LABEL_AUDIT, LABEL_OWNER

    bm05 = importlib.import_module("bm05_engine")  # BM-05's real-engine test helpers (read, never edited)
    real = bm05.open_engine(tmp_path / "docker")
    snap = bm05.write_snapshot(tmp_path / "snap", {"environment/Dockerfile": f"FROM {bm05.TEST_IMAGE}\n"})
    plan = bm05.single_plan(bm05.phase("agent", "main", "sleep", "600", timeout_s=280))
    in_flight = threading.Semaphore(0)

    def sleeper(strategy: LabStrategy, ctx: StrategyContext) -> StrategyOutput:
        backend = ctx.backend
        assert backend is not None
        in_flight.release()
        backend.execute(plan, snap, RunOptions(limits=bm05.LIMITS), ctx.run_context())
        ctx.cancel.raise_if_cancelled()
        return StrategyOutput(property_observations=clean_observations(strategy.properties, strategy.name))

    engine = harness.engine(strategies=lab_strategies(sleeper), backend=real.backend)
    ctx = harness.ctx()
    try:
        handle = engine.start(
            AuditRequest(environment_id=harness.manifest.environment_id, mode=AuditMode.STANDARD), ctx
        )
        assert in_flight.acquire(timeout=120)
        assert in_flight.acquire(timeout=120)
        deadline = time.monotonic() + 240
        while sum(1 for c in real.cli.calls if c[:1] == ("exec",)) < 2 and time.monotonic() < deadline:
            threading.Event().wait(0.5)  # bounded poll of the real engine's recorded calls
        base = [str(harness.state), str(harness.keyhome), str(harness.root)]
        fired = time.monotonic()
        b = subprocess.run(
            [sys.executable, str(PROC), "cancel", *base, handle.audit_id],
            capture_output=True,
            text=True,
            env=_child_env(),
            timeout=60,
            check=True,
        )
        assert json.loads(b.stdout.strip().splitlines()[-1])["status"] == "CANCEL_REQUESTED"
        assert engine.join(handle.audit_id, 30 + 5)
        assert time.monotonic() - fired <= 35.0
        result = engine.status(handle.audit_id, ctx)
        listing = real.labelled(LABEL_AUDIT, handle.audit_id)
        receipts = harness.store.receipts.query(audit_id=handle.audit_id)
        assert listing == {"containers": [], "networks": [], "volumes": []}
        assert result.status is AuditStatus.CANCELLED
        assert result.overall is not None
        assert result.overall.verdict is OverallVerdict.INCOMPLETE
        assert Verdict.PASS not in {p.verdict for p in result.properties}
        write_evidence(
            "cancel_001_docker.json",
            {
                "result": result.model_dump(mode="json"),
                "listing": listing,
                "receipts": [r.model_dump(mode="json") for r in receipts],
            },
        )
    finally:
        real.backend.cleanup_by_label({LABEL_OWNER: real.owner})
