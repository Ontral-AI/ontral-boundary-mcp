"""STORE-CONCUR-001: two real processes share one state directory safely.

Two ``python -I`` writer processes (a CLI and a server stand-in, each a fake engine writer)
start 20 audits each against the same state directory at the same moment. Bounded: 40
audits, two processes, 120 s timeout each.
"""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.contracts.enums import AuditStatus

PER_PROCESS = 20
TIMEOUT_S = 120.0


@pytest.mark.case("STORE-CONCUR-001")
def test_two_processes_write_forty_audits(kit: Any, write_evidence: Any) -> None:
    kit.open()  # create the key, layout and schema once
    kit.close_all()
    go = kit.dirs.base / "go"
    commands = [
        [
            *kit.python_args(), str(kit.helpers / "writer.py"), "--state", str(kit.dirs.state),
            "--keyhome", str(kit.dirs.keyhome), "--root", str(kit.dirs.root), "--tag", tag,
            "--count", str(PER_PROCESS), "--go", str(go),
        ]
        for tag in ("cli", "server")
    ]  # fmt: skip
    processes = [
        subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=kit.dirs.base)
        for command in commands
    ]
    ready_deadline = time.monotonic() + 60
    while not all(Path(f"{go}.{tag}.ready").exists() for tag in ("cli", "server")):
        assert all(p.poll() is None for p in processes), "a writer exited before it was ready"
        assert time.monotonic() < ready_deadline, "writers never became ready"
        time.sleep(0.01)
    started = time.monotonic()
    go.write_text("go")
    results = []
    try:
        for process in processes:
            out, err = process.communicate(timeout=TIMEOUT_S)
            results.append((process.returncode, out, err))
    finally:
        for process in processes:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=30)
    elapsed = time.monotonic() - started
    for code, _, err in results:
        assert code == 0, err[-2000:]
        assert "locked" not in err.lower()
    lines = [[json.loads(line) for line in out.splitlines() if line] for _, out, _ in results]
    starts = [per_process.pop(0)["start_ns"] for per_process in lines]
    reported = [item["audit_id"] for per_process in lines for item in per_process]
    assert len(reported) == 2 * PER_PROCESS
    assert len(set(reported)) == len(reported), "IDs are unique"
    spans = [(start, per_process[-1]["t_ns"]) for start, per_process in zip(starts, lines, strict=True)]
    overlap_ms = (min(end for _, end in spans) - max(start for start, _ in spans)) // 1_000_000
    assert overlap_ms > 0, "the two writers must actually run at the same time"

    store = kit.open()
    audits = store.audits.query()
    assert sorted(a.result.audit_id for a in audits) == sorted(reported)
    assert {a.status for a in audits} == {AuditStatus.COMPLETED}
    assert len(store.runs.query()) == 2 * PER_PROCESS
    report = store.doctor()
    assert report.integrity_failures == ()
    assert report.healthy
    assert store.table("idempotency_keys").count() == 2 * PER_PROCESS
    assert store.table("handles").count() == 2 * PER_PROCESS
    write_evidence(
        "store_concur_001.json",
        {
            "processes": 2,
            "audits_per_process": PER_PROCESS,
            "exit_codes": [code for code, _, _ in results],
            "stderr_bytes": [len(err) for _, _, err in results],
            "locked_errors": sum(err.lower().count("locked") for _, _, err in results),
            "record_counts": report.record_counts,
            "unique_ids": len(set(reported)),
            "elapsed_s": round(elapsed, 1),
            "writers_overlap_ms": overlap_ms,
        },
    )
