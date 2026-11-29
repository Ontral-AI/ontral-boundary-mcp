"""Ctrl-C cancels owned audits and cleans up (CLI-SIGINT-001), plus the controller's unit behaviour."""

from __future__ import annotations

import os
import re
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from bm15_env import CLI_CODE, python_flags, write_evidence
from bm15_system import AUDIT_LABEL, DockerLayout, labelled, run_records, timeline

from ontral_boundary.app.signals import ShutdownController
from ontral_boundary.contracts.engine import AuthorityConfig, CallContext, CancelResult, Principal
from ontral_boundary.contracts.errors import BoundaryError
from ontral_boundary.workspace.scope import RootScope

FIRST_RUN_TIMEOUT_S = 1200.0


class _Engine:
    """Records cancels of owned audits (unit test of the controller; no Docker)."""

    def __init__(self, running: tuple[str, ...]) -> None:
        self.running = running
        self.cancelled: list[tuple[str, str | None]] = []
        self.waited: list[str] = []

    def owned_running(self, ctx: CallContext) -> tuple[str, ...]:
        return self.running

    def cancel(self, audit_id: str, reason: str | None, ctx: CallContext) -> CancelResult:
        self.cancelled.append((audit_id, reason))
        return CancelResult(audit_id=audit_id, status="CANCEL_REQUESTED", next_actions=())

    def audit_wait(self, audit_id: str, wait_s: float, ctx: CallContext) -> Any:
        """Terminal only after the cancel arrived (the controller must wait for it)."""
        from ontral_boundary.contracts.enums import AuditStatus
        from ontral_boundary.contracts.fakes import canned_audit_running

        self.waited.append(audit_id)
        status = AuditStatus.CANCELLED if any(a == audit_id for a, _ in self.cancelled) else AuditStatus.RUNNING
        return canned_audit_running(audit_id).model_copy(update={"status": status})


def _ctx(root: Path) -> CallContext:
    return CallContext(
        principal=Principal(kind="local", subject="t"),
        roots=RootScope.from_settings([root]),
        authority=AuthorityConfig(),
    )


def test_shutdown_cancels_each_owned_audit_once(tmp_path: Path) -> None:
    engine = _Engine(("aud_01JABCDEFGHJKMNPQRSTVWXYZ0", "aud_01JABCDEFGHJKMNPQRSTVWXYZ1"))
    ctx = CallContext(
        principal=Principal(kind="local", subject="t"),
        roots=RootScope.from_settings([tmp_path]),
        authority=AuthorityConfig(),
    )
    controller = ShutdownController(engine, lambda: ctx)
    assert controller.wait(0) is False  # not requested yet (a call: no mypy narrowing)
    controller.request("interrupted by SIGINT")
    controller.request("a later reason is ignored")
    assert controller.requested is True
    first = controller.shutdown()
    second = controller.shutdown()
    assert first is second
    assert [a for a, _ in engine.cancelled] == list(engine.running)
    assert all(reason == "interrupted by SIGINT" for _, reason in engine.cancelled)
    assert set(engine.waited) == set(engine.running), "shutdown waits until each audit is terminal"


def test_the_first_signal_requests_shutdown_and_a_second_one_raises(tmp_path: Path) -> None:
    engine = _Engine(())
    ctx = CallContext(
        principal=Principal(kind="local", subject="t"),
        roots=RootScope.from_settings([tmp_path]),
        authority=AuthorityConfig(),
    )
    controller = ShutdownController(engine, lambda: ctx)
    with controller.installed():
        signal.raise_signal(signal.SIGINT)
        assert controller.requested is True
        with pytest.raises(KeyboardInterrupt):
            signal.raise_signal(signal.SIGINT)


def _drain(stream: Any, sink: list[str]) -> None:
    sink.extend(line.decode("utf-8", "replace") for line in iter(stream.readline, b""))


_RUN_SAFE = re.compile(r"[^A-Za-z0-9_.-]")  # BM-08 audit/context.py: how a step ID enters a run ID


def _get(event: dict[str, Any], name: str) -> Any:
    if name in event:
        return event[name]
    fields = event.get("fields")
    return fields.get(name) if isinstance(fields, dict) else None


def _assert_partial_evidence(
    audit_id: str,
    events: list[dict[str, Any]],
    records: list[dict[str, Any]],
    full: Any,
    receipts: list[Any],
    *,
    signalled: list[dict[str, Any]],
) -> None:
    """CLI-SIGINT-001's "partial evidence retained", as the engine's contracts define partial evidence.

    The signal arrives once the first run has finished, so the second run is in flight. BM-09 keeps
    a run's evidence per run: its run record goes to the CAS, and the ``strategy.run`` event names
    the record digest, the moment the run ends. BM-08 keeps receipts and findings per completed
    step ("as each step ends", CANCEL-001: "completed steps' evidence retained"). A step cancelled
    mid-way returns no output, so the receipts of the runs it had finished are not stored. That is
    by contract, which is why no receipt is required at this trigger. So:

    (a) every ``strategy.run`` event names a record digest that resolves in the CAS to a BM-09 run
        record; at least one exists, including every run finished before the signal;
    (b) the terminal audit record (``audit_record.json``) exists, CANCELLED, with every step terminal;
    (c) every step that ended DONE or UNSUPPORTED with executions has its receipts in the store,
        and every stored receipt belongs to this audit.
    """
    from ontral_boundary.audit.runner import TERMINAL_STEP_STATES

    run_events = [e for e in events if _get(e, "event") == "strategy.run"]
    assert run_events, "partial evidence: the finished run's record is named in the timeline"
    digests = [_get(e, "record") for e in run_events]
    assert all(isinstance(d, str) and d.startswith("sha256:") for d in digests), digests
    assert len(records) == len(run_events), "every strategy.run record digest resolves in the CAS"
    assert all("run_class" in r for r in records), "each is a BM-09 run record"
    before = {_get(e, "record") for e in signalled if _get(e, "event") == "strategy.run"}
    assert before, "a run had finished when the signal was sent"
    assert before <= set(digests), "every run finished before the signal kept its record"

    assert full is not None, "the terminal audit record (audit_record.json) exists"
    assert full.status.value == "CANCELLED", full.status
    terminal = {state.value for state in TERMINAL_STEP_STATES}
    assert full.steps, "the record lists the audit's steps"
    assert all(step.state in terminal for step in full.steps), [(s.step_id, s.state) for s in full.steps]

    assert all(r.audit_id == audit_id for r in receipts)
    for event in events:
        completed = _get(event, "state") in ("DONE", "UNSUPPORTED") and (_get(event, "executions") or 0) > 0
        if _get(event, "event") == "step.ended" and completed:
            step = _RUN_SAFE.sub("-", str(_get(event, "step_id")))[:48]
            prefix = f"run_{audit_id}.{step}."
            assert any(r.run_id.startswith(prefix) for r in receipts), f"step {step} completed: its receipts are kept"


def _read_back(layout: DockerLayout, audit_id: str) -> tuple[Any, Any, list[Any], Any]:
    """The stored result, the terminal audit record, the stored receipts and the startup recovery report."""
    from ontral_boundary.app.compose import compose

    composition = compose(layout.settings())
    try:
        with composition.engine.sessions.open() as store:
            record = store.audits.get(audit_id)
            receipts = list(store.receipts.query(audit_id=audit_id))
        try:  # the terminal audit_record.json; its absence is check (b)'s failure, after evidence capture
            full = composition.engine.audits.record(audit_id, composition.context())
        except BoundaryError:
            full = None
        return record, full, receipts, composition.recovery
    finally:
        composition.engine.close()


@pytest.mark.docker
@pytest.mark.timeout(2400)
@pytest.mark.case("CLI-SIGINT-001")
@pytest.mark.skipif(sys.platform == "win32", reason="NOT_RUN: SIGINT delivery to a child needs POSIX signals")
def test_ctrl_c_during_the_second_run_cancels_and_cleans_up(tmp_path: Path, evidence_dir: Path | None) -> None:
    layout = DockerLayout(tmp_path)
    layout.approve("v18")
    lab = layout.env_dir("v18")
    env = {**os.environ, "PYTHONIOENCODING": "utf-8", "NO_COLOR": "1"}
    process = subprocess.Popen(
        [sys.executable, *python_flags(), "-c", CLI_CODE, "audit", str(lab), "--mode", "standard", *layout.flags()],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=tmp_path,
        env=env,
    )
    out: list[str] = []
    err: list[str] = []
    readers = [
        threading.Thread(target=_drain, args=(process.stdout, out), daemon=True),
        threading.Thread(target=_drain, args=(process.stderr, err), daemon=True),
    ]
    for reader in readers:
        reader.start()
    audit_id = None
    runs: list[dict[str, Any]] = []
    try:
        deadline = time.monotonic() + FIRST_RUN_TIMEOUT_S
        while time.monotonic() < deadline and process.poll() is None:
            found = re.search(r"audit (aud_[0-9A-Z]{26}) started", "".join(err))
            audit_id = found.group(1) if found else None
            runs = (
                [e for e in timeline(layout.state, audit_id) if str(e.get("event", "")).endswith(".run")]
                if audit_id
                else []
            )
            if runs:  # the first run finished: the second one is in flight
                break
            time.sleep(1.0)
        assert audit_id is not None, "".join(err)[-3000:]
        assert process.poll() is None, "the audit ended before the second run"
        process.send_signal(signal.SIGINT)
        code = process.wait(timeout=600)
    finally:
        if process.poll() is None:
            process.kill()
        for reader in readers:
            reader.join(timeout=30)
        for stream in (process.stdout, process.stderr):
            if stream is not None:
                stream.close()
    assert code == 3, "".join(err)[-3000:]

    record, full, receipts, recovery = _read_back(layout, audit_id)
    assert record.status.value == "CANCELLED", record.status
    assert recovery is not None
    assert audit_id not in {sw.audit_id for sw in recovery.swept}, "it never stayed RUNNING"
    residual = labelled(layout, AUDIT_LABEL, audit_id)
    events = timeline(layout.state, audit_id)
    records = run_records(layout, audit_id)
    write_evidence(  # captured before the partial-evidence checks, so a failure still leaves it
        evidence_dir,
        "CLI-SIGINT-001.json",
        {
            "exit": code,
            "audit": record.model_dump(mode="json"),
            "audit_record": full.model_dump(mode="json") if full is not None else None,
            "residual": residual,
            "receipts": [r.model_dump(mode="json") for r in receipts],
            "run_records": records,
            "timeline": events[-400:],
            "stderr": "".join(err)[-4000:],
        },
    )
    assert residual == [], residual
    _assert_partial_evidence(audit_id, events, records, full, receipts, signalled=runs)
