"""A transparent stdio relay that records the MCP protocol handshake between a host and a server.

Hosts rarely show which protocol revision they negotiated. Put this relay in front of the server
command to record it::

    python -I tests/compat/stdio_tee.py --log init.jsonl -- \\
        ontral-boundary-mcp --root ... --state-dir ... --config-dir ...

Every byte is forwarded unchanged in both directions. For the first ``MAX_LOGGED`` messages, only
the method, the ID, the protocol version, capabilities, client and server info and protocol-related
``_meta`` keys are written to ``--log`` (each line capped at ``MAX_LINE`` characters). Tool
arguments and results are never logged.
The relay exits when either side closes.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import subprocess
import sys
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any, Final

MAX_LOGGED: Final = 8
MAX_LINE: Final = 4000
_KEPT_PARAMS: Final = ("protocolVersion", "capabilities", "clientInfo")
_KEPT_RESULT: Final = (
    "protocolVersion",
    "serverInfo",
    "capabilities",
    "supportedVersions",
    "supportedProtocolVersions",
)


class InitLog:
    """Thread-safe, bounded log of the first protocol messages (protocol fields only)."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock = threading.Lock()
        self._ids: set[Any] = set()
        self._count = 0

    def _write(self, direction: str, message: dict[str, Any]) -> None:
        with self._lock:
            if self._count >= MAX_LOGGED:
                return
            self._count += 1
            entry = {"at": datetime.now(UTC).isoformat(timespec="seconds"), "direction": direction, "message": message}
            with self._path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry)[:MAX_LINE] + "\n")

    def observe(self, direction: str, line: bytes) -> None:
        """Record protocol-relevant fields of the first messages (never tool arguments or results)."""
        try:
            message = json.loads(line)
        except ValueError:
            return
        if not isinstance(message, dict):
            return
        if "method" in message:
            raw_params = message.get("params")
            params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}
            kept: dict[str, Any] = {k: params[k] for k in _KEPT_PARAMS if k in params}
            raw_meta = params.get("_meta")
            meta: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
            kept["_meta"] = {k: v for k, v in meta.items() if "protocol" in k.lower() or "client" in k.lower()}
            if message.get("id") is not None:
                self._ids.add(message.get("id"))
            self._write(direction, {"method": message["method"], "id": message.get("id"), "params": kept})
        elif message.get("id") in self._ids:
            raw_result = message.get("result")
            result: dict[str, Any] = raw_result if isinstance(raw_result, dict) else {}
            kept_result: dict[str, Any] = {k: result[k] for k in _KEPT_RESULT if k in result}
            self._write(direction, {"id": message.get("id"), "result": kept_result, "error": message.get("error")})


def _pump(source: IO[bytes], sink: IO[bytes], log: InitLog, direction: str) -> None:
    try:
        for line in iter(source.readline, b""):
            log.observe(direction, line)
            sink.write(line)
            sink.flush()
    except (OSError, ValueError):
        pass
    finally:
        with contextlib.suppress(OSError):
            sink.close()


def main(argv: list[str] | None = None) -> int:
    """Run the server command behind the relay; return its exit code."""
    parser = argparse.ArgumentParser(description="Record the MCP initialize exchange on stdio.")
    parser.add_argument("--log", type=Path, required=True)
    parser.add_argument("command", nargs=argparse.REMAINDER, help="-- followed by the server command")
    args = parser.parse_args(argv)
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("no server command given")
    log = InitLog(args.log)
    child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    assert child.stdin is not None
    assert child.stdout is not None
    up = threading.Thread(target=_pump, args=(sys.stdin.buffer, child.stdin, log, "host->server"), daemon=True)
    down = threading.Thread(target=_pump, args=(child.stdout, sys.stdout.buffer, log, "server->host"), daemon=True)
    up.start()
    down.start()
    down.join()
    try:
        return child.wait(timeout=30)
    except subprocess.TimeoutExpired:
        child.kill()
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
