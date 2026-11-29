"""One remote replica process for MCP-STATELESS-HTTP-001 (started by the test, never by hand).

Usage: ``python bm16_replica.py <config.json>``. The config names the shared lab directory (store,
key and environments), the canonical URI, the issuer stand-in's URLs and a ``ready`` file. The
replica binds its own listening socket on 127.0.0.1 with a kernel-chosen port (no port is picked
by the test, so there is no bind race), serves on it with the production plugin (``server_for``),
and writes ``{"port": N}`` to the ``ready`` file once uvicorn has started. It serves until the test
terminates it. The lab gate opens when ``<lab>/release`` exists, so the test can release audits
running in this process.
"""

from __future__ import annotations

import json
import logging
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from bm16_http import reserve_socket, run_and_drain  # noqa: E402
from bm16_lab import Gate, Lab  # noqa: E402
from bm16_remote import default_principals, template_settings  # noqa: E402

from ontral_boundary.remote.plugin import build_app, server_for  # noqa: E402
from ontral_boundary.remote.settings import RemoteSettings  # noqa: E402


def announce_when_started(server: object, ready: Path, port: int) -> threading.Thread:
    """Write ``{"port": port}`` to ``ready`` (atomically) once ``server.started`` is true."""

    def watch() -> None:
        while not getattr(server, "started", False):
            time.sleep(0.05)
        partial = ready.with_suffix(".partial")
        partial.write_text(json.dumps({"port": port}), encoding="utf-8")
        partial.replace(ready)

    thread = threading.Thread(target=watch, name="bm16-replica-ready", daemon=True)
    thread.start()
    return thread


def main() -> int:
    config = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    logging.basicConfig(level=logging.INFO, stream=sys.stderr, format="%(name)s %(message)s")
    base = Path(config["lab"])
    lab = Lab(base, gate=Gate(release_file=base / "release"))
    sock, port = reserve_socket()
    settings = RemoteSettings(
        canonical_uri=config["canonical_uri"],
        bind=f"127.0.0.1:{port}",
        issuer=config["issuer"],
        jwks_uri=config["jwks_uri"],
        principals=default_principals(lab),
    )
    remote = build_app(lab.engine, settings, template_settings(lab))
    server = server_for(remote)
    announce_when_started(server, Path(config["ready"]), port)
    run_and_drain(server, [sock])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
