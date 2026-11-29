"""Process-level regressions.

EXEC-ORPHAN-001 hand-off (BM-05 must-prove item 15): BM-08 owns the INCOMPLETE status of an orphaned
audit. A child process starts an audit and is killed mid-audit; ``AuditEngine.recover`` (BM-02 sweep)
then records the audit INCOMPLETE with reason OWNER_EXITED and sweeps its label through the backend.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from ontral_boundary.contracts.enums import AuditStatus, OverallVerdict

PROC = Path(__file__).resolve().parent / "bm08_proc.py"


def test_killed_owner_leaves_an_incomplete_audit_after_recovery(harness: Any, write_evidence: Any) -> None:
    env = dict(os.environ, PYTHONUTF8="1")
    env.pop("PYTEST_CURRENT_TEST", None)
    base = [str(harness.state), str(harness.keyhome), str(harness.root)]
    with subprocess.Popen(
        [sys.executable, str(PROC), "audit", *base, str(harness.base / "unused.json")],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    ) as child:
        try:
            assert child.stdout is not None
            audit_id = json.loads(child.stdout.readline())["audit_id"]
        finally:
            child.kill()
            child.communicate(timeout=30)
    assert harness.store.audits.get(audit_id).status is AuditStatus.RUNNING  # orphaned, not terminal
    engine = harness.engine(strategies=[])
    report = engine.recover()
    stored = harness.store.audits.stored(audit_id)
    assert [s.audit_id for s in report.swept] == [audit_id]
    assert stored.status is AuditStatus.INCOMPLETE
    assert stored.terminal_reason == "OWNER_EXITED"
    assert stored.result.overall is not None
    assert stored.result.overall.verdict is OverallVerdict.INCOMPLETE
    assert ("cleanup_by_label", {"ontral.boundary.audit": audit_id}) in harness.backend.calls
    write_evidence(
        "exec_orphan_001_audit_status.json", {"swept": report.to_json(), "audit": stored.result.model_dump(mode="json")}
    )


def test_a_step_that_ignores_cancel_neither_blocks_the_audit_nor_process_exit(harness: Any) -> None:
    """Regression: abandoned step threads must not keep the process alive (they once did: pool threads)."""
    env = dict(os.environ, PYTHONUTF8="1")
    env.pop("PYTEST_CURRENT_TEST", None)
    done = subprocess.run(
        [sys.executable, str(PROC), "stuck", str(harness.state), str(harness.keyhome), str(harness.root)],
        capture_output=True,
        text=True,
        env=env,
        timeout=90,
        check=True,
    )
    outcome = json.loads(done.stdout.strip().splitlines()[-1])
    assert outcome == {"cancel": "CANCELLED", "status": "CANCELLED"}
