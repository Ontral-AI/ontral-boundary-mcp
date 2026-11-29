"""STORE-CONCUR-001 helper: one process playing a fake engine that writes N audits.

Run as ``python -I writer.py --state S --keyhome K --root R --tag T --count N --go GOFILE``.
It opens the store, writes GOFILE.<tag>.ready, waits (bounded) for GOFILE so both writers start
together, then for each audit:
reserves an idempotency key, creates a RUNNING audit, binds its handle, registers a run,
appends a log line and completes the audit. It prints one JSON line per audit and exits 0;
on a store error it prints the error code to stderr and exits 3. Boundary-owned test code
only; it reads nothing from the environment.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from ontral_boundary.contracts.canonical import digest
from ontral_boundary.contracts.errors import BoundaryError
from ontral_boundary.contracts.fakes import canned_audit_completed, canned_audit_running
from ontral_boundary.contracts.ids import mint_handle
from ontral_boundary.contracts.records import LogRecord
from ontral_boundary.store.handles import local_principal
from ontral_boundary.store.mac import FileKeyProvider
from ontral_boundary.store.models import RunRecord
from ontral_boundary.store.store import Store

GO_WAIT_S = 30.0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--state", required=True)
    parser.add_argument("--keyhome", required=True)
    parser.add_argument("--root", required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--count", type=int, required=True)
    parser.add_argument("--go", required=True)
    args = parser.parse_args()
    if not 1 <= args.count <= 200:
        print("count out of range", file=sys.stderr)
        return 2
    principal = local_principal()
    try:
        with Store.open(args.state, FileKeyProvider(args.keyhome), approved_roots=[args.root]) as store:
            Path(f"{args.go}.{args.tag}.ready").write_text("ready")
            deadline = time.monotonic() + GO_WAIT_S
            while not Path(args.go).exists():
                if time.monotonic() > deadline:
                    print("go file never appeared", file=sys.stderr)
                    return 4
                time.sleep(0.005)
            print(json.dumps({"tag": args.tag, "start_ns": time.time_ns()}), flush=True)
            for index in range(args.count):
                audit_id = mint_handle("aud")
                request = digest({"writer": args.tag, "index": index})
                existing = store.idempotency.reserve(f"{args.tag}-{index}", principal, request, audit_id=audit_id)
                if existing is not None:
                    print(f"unexpected existing reservation for {args.tag}-{index}", file=sys.stderr)
                    return 5
                store.audits.create(canned_audit_running(audit_id))
                store.handles.bind(audit_id, principal)
                store.runs.put(RunRecord(run_id=f"run_{args.tag}_{index}", audit_id=audit_id, started_ms=index))
                store.append_log(
                    LogRecord.model_validate(
                        {
                            "ts": "2026-11-12T00:00:00Z",
                            "level": "INFO",
                            "event": "audit.done",
                            "audit_id": audit_id,
                            "module": "BM-08",
                            "fields": {"writer": args.tag},
                        }
                    )
                )
                store.audits.update(canned_audit_completed(audit_id))
                line = {"tag": args.tag, "index": index, "audit_id": audit_id, "t_ns": time.time_ns()}
                print(json.dumps(line), flush=True)
    except BoundaryError as exc:
        print(f"BoundaryError {exc.code.value}: {exc.message}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
