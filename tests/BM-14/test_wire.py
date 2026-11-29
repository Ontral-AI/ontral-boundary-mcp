"""Raw stdio wire transcripts: the JSON-RPC lines the server actually reads and writes.

These talk to the test launcher with hand-written newline-delimited JSON-RPC (no SDK client), so
the recorded transcript shows the real negotiation and serialization: the 2026-07-28 per-request
envelope (``server/discover`` and ``tools/call`` carrying ``_meta``) and the 2025-11-25
``initialize`` handshake on the same server program.
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import threading
from pathlib import Path
from typing import Any

import pytest
from bm14_harness import LAUNCHER, Harness
from bm14_python import child_argv, with_pycache_env

ENVELOPE = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientInfo": {"name": "bm14-raw", "version": "0"},
    "io.modelcontextprotocol/clientCapabilities": {},
}
READ_TIMEOUT_S = 30.0


class RawServer:
    """The stdio launcher with pipes; every line in either direction is kept for the transcript."""

    def __init__(self, harness: Harness) -> None:
        env = with_pycache_env(
            {
                k: v
                for k, v in os.environ.items()
                if k in ("PYTEST_CURRENT_TEST", "TMP", "TEMP", "TMPDIR", "SYSTEMROOT", "PATH")
            }
        )
        self.process = subprocess.Popen(
            child_argv(str(LAUNCHER), str(harness.scenario_file)),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
            cwd=str(harness.directory),
        )
        self.lines: queue.Queue[bytes] = queue.Queue()
        self.transcript: list[dict[str, Any]] = []
        self._pump_thread = threading.Thread(target=self._pump, daemon=True)
        self._pump_thread.start()

    def _pump(self) -> None:
        assert self.process.stdout is not None
        for line in self.process.stdout:
            self.lines.put(line)

    def send(self, message: dict[str, Any]) -> None:
        assert self.process.stdin is not None
        raw = json.dumps(message, separators=(",", ":")) + "\n"
        self.transcript.append({"to_server": raw})
        self.process.stdin.write(raw.encode("utf-8"))
        self.process.stdin.flush()

    def receive(self, request_id: int) -> dict[str, Any]:
        while True:
            raw = self.lines.get(timeout=READ_TIMEOUT_S)
            self.transcript.append({"from_server": raw.decode("utf-8")})
            message: dict[str, Any] = json.loads(raw)
            if message.get("id") == request_id:
                return message

    def close(self) -> int:
        try:
            if self.process.stdin is not None:
                self.process.stdin.close()
            return self.process.wait(timeout=15)
        finally:
            if self.process.poll() is None:
                self.process.kill()
                self.process.wait(timeout=15)
            self._pump_thread.join(timeout=15)
            if self.process.stdout is not None:
                self.process.stdout.close()


@pytest.mark.case("MCP-DISCOVER-001")
def test_modern_envelope_on_the_raw_wire(make_harness: Any, write_evidence: Any) -> None:
    harness = make_harness("stdio")
    server = RawServer(harness)
    try:
        server.send({"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {"_meta": ENVELOPE}})
        discovered = server.receive(1)
        server.send(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"_meta": ENVELOPE, "name": "boundary_status", "arguments": {"audit_id": "nope"}},
            }
        )
        invalid = server.receive(2)
        server.send({"jsonrpc": "2.0", "id": 3, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}})
        refused = server.receive(3)
    finally:
        code = server.close()
    write_evidence("wire_modern_stdio.json", server.transcript)
    assert code == 0
    result = discovered["result"]
    assert result["supportedVersions"] == ["2026-07-28"]
    assert result["resultType"] == "complete"
    assert set(result["capabilities"]) == {"tools", "resources", "prompts"}
    assert "io.modelcontextprotocol/serverInfo" in result.get("_meta", {})
    call = invalid["result"]
    assert call["isError"] is True
    assert call["structuredContent"]["error"]["code"] == "INVALID_ARGUMENT"
    assert call["resultType"] == "complete"
    assert refused["error"]["code"] == -32022, "a modern connection refuses the legacy handshake"


@pytest.mark.case("MCP-LEGACY-001")
def test_legacy_handshake_on_the_raw_wire(make_harness: Any, write_evidence: Any) -> None:
    harness = make_harness("stdio")
    server = RawServer(harness)
    try:
        server.send(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": {"name": "bm14-raw", "version": "0"},
                },
            }
        )
        initialized = server.receive(1)
        server.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        server.send({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        listing = server.receive(2)
        server.send(
            {"jsonrpc": "2.0", "id": 3, "method": "resources/read", "params": {"uri": "boundary://guide/audit-modes"}}
        )
        guide = server.receive(3)
    finally:
        code = server.close()
    write_evidence("wire_legacy_stdio.json", server.transcript)
    assert code == 0
    init = initialized["result"]
    assert init["protocolVersion"] == "2025-11-25"
    assert init["serverInfo"]["name"] == "ontral-boundary"
    assert "Only the user can approve a spec" in init["instructions"]
    tools = listing["result"]["tools"]
    assert [t["name"] for t in tools][:2] == ["boundary_inspect", "boundary_spec_draft"]
    assert len(tools) == 12
    assert "resultType" not in listing["result"] or listing["result"]["resultType"] == "complete"
    contents = guide["result"]["contents"]
    assert contents[0]["mimeType"] == "text/markdown"
    assert "ttlMs" not in guide["result"], "2026-only cache fields are not sent to a 2025-11-25 client"


def test_raw_server_helper_reaps_the_process(make_harness: Any) -> None:
    harness = make_harness("stdio")
    server = RawServer(harness)
    assert server.close() == 0
    assert server.process.poll() is not None
    assert Path(harness.scenario["pid_file"]).exists()
