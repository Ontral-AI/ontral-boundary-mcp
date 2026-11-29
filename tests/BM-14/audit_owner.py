"""Test-only stand-in for "an engine owned by a separate CLI process" (MCP-STATELESS-002).

Usage: ``python -I -B -X pycache_prefix=<dir> audit_owner.py <store_dir> <audit_id> <principal> <duration_s>
<ready_file>``. The ready file holds the process's bytecode settings as JSON (``bm14_python``).
It creates a RUNNING audit record in the shared test store, advances its timeline for
``duration_s`` seconds and then marks it COMPLETED, while MCP server processes come and go and
only read the store. It runs no environment code and opens no network connection.
"""

from __future__ import annotations

import sys
from pathlib import Path


def main() -> int:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import json

    import bm14_doubles
    from bm14_python import child_report

    store, audit_id, principal, duration, ready = sys.argv[1:6]
    bm14_doubles.create_audit(Path(store), audit_id, kind="audit", principal=principal, driver="external")
    Path(ready).write_text(json.dumps(child_report(), sort_keys=True), encoding="utf-8")
    bm14_doubles.drive_audit(Path(store), audit_id, duration_s=float(duration), phases=20)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
