"""The DOCKER tests' diagnostic capture works on a real audit and never fails one (D1 diagnosis D10). No Docker.

``bm15_system.confirmation_recording`` and ``bm15_system.diagnostics`` are what DEMO-001, the BENCH
cases and the baseline measurement now write: each finding with its history, each
``ConfirmationRecord`` (outcome, reasons, controls), and the timeline's ``confirm.*`` and
``budget.refused`` events. A standard audit of Reservation Lab runs here through BM-05's real
``DockerBackend`` over its in-process fake engine (read, never edited), so the capture is exercised
on the same objects the hosted run produces. A broken store or timeline gives a recorded
``capture_error``, never an exception.
"""

from __future__ import annotations

import importlib
import sys
from pathlib import Path
from typing import Any

from bm15_env import Layout, approve_all
from bm15_system import confirmation_recording, diagnostics

from ontral_boundary.app.compose import compose
from ontral_boundary.contracts.engine import AuditRequest, InspectRequest
from ontral_boundary.contracts.enums import TERMINAL_AUDIT_STATUSES, AuditMode

BM05 = Path(__file__).resolve().parents[1] / "BM-05"
if str(BM05) not in sys.path:
    sys.path.append(str(BM05))


def _factory(config: Any, sink: Any) -> Any:
    fakes = importlib.import_module("bm05_fakes")
    from ontral_boundary.execution.run import DockerBackend

    return DockerBackend(config, cli=fakes.backend_cli(), resolution=fakes.recorded_resolution(), sink=sink)


def test_a_standard_audit_yields_findings_confirmations_and_events(layout: Layout) -> None:
    composition = compose(layout.settings(docker_search_path=None), backend_factory=_factory)
    engine, ctx = composition.engine, composition.context()
    try:
        inspected = engine.inspect(InspectRequest(path=str(layout.env_dir())), ctx)
        assert inspected.spec.spec_id is not None
        approve_all(engine, ctx, inspected.spec.spec_id)
        with confirmation_recording() as confirmations:
            handle = engine.audit_start(
                AuditRequest(environment_id=inspected.environment_id, mode=AuditMode.STANDARD, wait_s=0), ctx
            )
            result = engine.audit_wait(handle.audit_id, 100, ctx)
            while result.status not in TERMINAL_AUDIT_STATUSES:
                result = engine.audit_wait(handle.audit_id, 100, ctx)
    finally:
        engine.close()
    captured = diagnostics(layout.settings(), handle.audit_id, layout.state, confirmations)
    assert "capture_error" not in captured, captured.get("capture_error")
    assert captured["findings"], "the audit's findings, from the store"
    assert all("history" in f for f in captured["findings"]), "each with its history"
    assert captured["confirmations"], "the confirmer was reached and its records kept"
    for entry in captured["confirmations"]:
        assert entry["audit_id"] == handle.audit_id
        assert "record" in entry or "error" in entry, entry
        if "record" in entry:
            assert {"outcome", "reasons", "controls"} <= set(entry["record"]), sorted(entry["record"])
    names = [str(e.get("event")) for e in captured["timeline_events"]]
    assert any(n.startswith("confirm.") for n in names), names


def test_a_capture_failure_is_recorded_not_raised(tmp_path: Path, layout: Layout) -> None:
    missing = layout.settings(state_dir=str(tmp_path / "no-such" / "state"), config_dir=str(tmp_path / "file"))
    (tmp_path / "file").write_text("not a directory", encoding="utf-8")
    captured = diagnostics(missing, "aud_" + "0" * 26, tmp_path / "no-such", [])
    assert "capture_error" in captured
    assert captured["confirmations"] == []
