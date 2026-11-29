"""STORE-CRASH-001 helper: an audit owner that is killed mid-audit, inside its final write.

Run as ``python -I crasher.py --state S --keyhome K --root R --ready READYFILE``. It creates
a RUNNING audit owned by itself, registers a run with a snapshot directory below ``tmp/`` and
a container label, then opens the write transaction that would mark the audit COMPLETED,
writes READYFILE (atomically) with the audit ID and blocks inside the uncommitted
transaction until the test kills it. If nobody kills it within the bound it exits 6.
Boundary-owned test code only.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

from ontral_boundary.contracts.fakes import canned_audit_completed, canned_audit_running
from ontral_boundary.contracts.ids import mint_handle
from ontral_boundary.store.mac import FileKeyProvider
from ontral_boundary.store.models import RunRecord
from ontral_boundary.store.store import Store

BLOCK_S = 90.0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--state", required=True)
    parser.add_argument("--keyhome", required=True)
    parser.add_argument("--root", required=True)
    parser.add_argument("--ready", required=True)
    args = parser.parse_args()
    store = Store.open(args.state, FileKeyProvider(args.keyhome), approved_roots=[args.root])
    audit_id = mint_handle("aud")
    store.audits.create(canned_audit_running(audit_id))
    snapshot = store.layout.tmp_dir / f"snap_{audit_id[-8:].lower()}"
    snapshot.mkdir()
    (snapshot / "task.toml").write_bytes(b'version = "1.0"\n')
    store.runs.put(
        RunRecord(
            run_id=f"run_{audit_id[-8:].lower()}",
            audit_id=audit_id,
            snapshot_rel=f"tmp/{snapshot.name}",
            container_labels=(f"ontral.boundary.audit={audit_id}",),
            started_ms=1,
        )
    )
    with store.db.write():
        store.audits.update(canned_audit_completed(audit_id))
        ready = Path(args.ready)
        temp = ready.with_suffix(".tmp")
        temp.write_text(json.dumps({"audit_id": audit_id, "pid": os.getpid(), "snapshot": snapshot.name}))
        os.replace(temp, ready)
        time.sleep(BLOCK_S)  # killed here, before COMMIT
    return 6


if __name__ == "__main__":
    sys.exit(main())
