"""Test-only launcher: serve a BM-14 server on stdio for one scenario, with a test-double engine.

Usage (from the BM-14 tests only): ``python -I -B -X pycache_prefix=<dir> stdio_launcher.py
<scenario.json>`` (``tests/BM-14/bm14_python.py`` builds the flags). The engine is BM-00's
``FakeEngine`` (or a store/paging subclass from ``bm14_doubles``), which refuses to construct
unless ``PYTEST_CURRENT_TEST`` is set, so this launcher cannot serve a real host. It is
not the product entry point (BM-15 owns ``boundary mcp serve`` and ``ontral-boundary-mcp``).
Logs go to the scenario's log file, never to stdout (stdout is the protocol channel).
"""

from __future__ import annotations

import json
import logging
import os
import sys
from pathlib import Path


def main() -> int:
    here = Path(__file__).resolve().parent
    sys.path.insert(0, str(here))
    scenario = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    log_file = scenario.get("log_file")
    logging.basicConfig(
        filename=log_file,
        level=logging.INFO,
        format="%(asctime)s %(process)d %(name)s %(levelname)s %(message)s",
    )
    pid_file = scenario.get("pid_file")
    if pid_file:
        with Path(pid_file).open("a", encoding="utf-8") as handle:
            handle.write(f"{os.getpid()}\n")
    report_file = scenario.get("child_python_file")
    if report_file:
        from bm14_python import child_report

        with Path(report_file).open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(child_report(), sort_keys=True) + "\n")

    import anyio
    import bm14_doubles

    from ontral_boundary.mcp_server import build_server, serve_stdio

    engine = bm14_doubles.build_engine(scenario)
    settings = bm14_doubles.build_settings(scenario)
    server = build_server(engine, settings)
    logging.getLogger("bm14.launcher").info("serving scenario %s on stdio", Path(sys.argv[1]).name)
    anyio.run(serve_stdio, server)
    logging.getLogger("bm14.launcher").info("stdin closed; exiting")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
