"""``ontral-boundary-mcp`` serves stdio with clean stdout (STDIO-ENTRY-001)."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import anyio
import pytest
from bm15_env import STDIO_CODE, Layout, child_env, python_flags, write_evidence
from mcp import Client
from mcp.client.stdio import StdioServerParameters, stdio_client

EXPECTED_TOOLS = 12


def _has_id(line: bytes, wanted: int) -> bool:
    try:
        message = json.loads(line)
    except ValueError:
        return False
    return isinstance(message, dict) and message.get("id") == wanted


def _argv(layout: Layout) -> list[str]:
    return [*python_flags(), "-c", STDIO_CODE, *layout.flags()]


@pytest.mark.case("STDIO-ENTRY-001")
def test_sdk_client_discovers_tools_and_calls_inspect(layout: Layout, evidence_dir: Path | None) -> None:
    errlog_path = layout.base / "stdio-stderr.log"
    observed: dict[str, Any] = {}

    async def drive() -> None:
        params = StdioServerParameters(
            command=sys.executable, args=_argv(layout), env=child_env(layout), cwd=str(layout.base)
        )
        started = time.monotonic()
        with errlog_path.open("w", encoding="utf-8") as errlog:
            async with Client(stdio_client(params, errlog=errlog)) as client:
                tools = await client.list_tools()
                observed["startup_and_discovery_s"] = round(time.monotonic() - started, 3)
                observed["tools"] = sorted(t.name for t in tools.tools)
                result = await client.call_tool("boundary_inspect", {"path": str(layout.env_dir())})
                observed["inspect_is_error"] = result.is_error
                observed["inspect"] = result.structured_content

    anyio.run(drive)
    assert len(observed["tools"]) == EXPECTED_TOOLS
    assert "boundary_audit" in observed["tools"]
    assert observed["inspect_is_error"] is False, observed["inspect"]
    assert observed["inspect"]["environment_id"].startswith("env_")
    stderr = errlog_path.read_text(encoding="utf-8")
    assert "startup_ms=" in stderr
    write_evidence(evidence_dir, "STDIO-ENTRY-001.sdk.json", {**observed, "stderr": stderr[-4000:]})


@pytest.mark.case("STDIO-ENTRY-001")
def test_stdout_carries_only_protocol_messages(layout: Layout, evidence_dir: Path | None) -> None:
    requests = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "bm15-raw", "version": "1"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "boundary_inspect", "arguments": {"path": str(layout.env_dir())}},
        },
    ]
    started = time.monotonic()
    process = subprocess.Popen(
        [sys.executable, *_argv(layout)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=layout.base,
        env=child_env(layout),
    )
    stdin, stdout = process.stdin, process.stdout
    assert stdin is not None
    assert stdout is not None
    out_lines: list[bytes] = []
    reader = threading.Thread(target=lambda: out_lines.extend(iter(stdout.readline, b"")), daemon=True)
    reader.start()
    try:
        for request in requests:
            stdin.write(json.dumps(request).encode("utf-8") + b"\n")
            stdin.flush()
        deadline = time.monotonic() + 240
        while time.monotonic() < deadline and not any(_has_id(line, 3) for line in out_lines):
            time.sleep(0.2)
        stdin.close()  # the host exits: the server shuts down cleanly
        code = process.wait(timeout=120)
    finally:
        if process.poll() is None:
            process.kill()
    reader.join(timeout=30)
    stderr_bytes = process.stderr.read() if process.stderr is not None else b""
    stdout.close()
    if process.stderr is not None:
        process.stderr.close()
    elapsed = round(time.monotonic() - started, 3)
    assert code == 0, stderr_bytes.decode("utf-8", "replace")[-3000:]
    lines = [line for line in b"".join(out_lines).decode("utf-8").splitlines() if line.strip()]
    messages = [json.loads(line) for line in lines]  # every stdout line is one JSON-RPC message
    assert all(m.get("jsonrpc") == "2.0" for m in messages)
    by_id = {m.get("id"): m for m in messages if "id" in m}
    assert {1, 2, 3} <= set(by_id)
    assert len(by_id[2]["result"]["tools"]) == EXPECTED_TOOLS
    assert "result" in by_id[3], by_id[3]
    assert by_id[3]["result"]["isError"] is False
    stderr = stderr_bytes.decode("utf-8", "replace")
    assert "startup_ms=" in stderr
    write_evidence(
        evidence_dir,
        "STDIO-ENTRY-001.raw.json",
        {"stdout_lines": len(lines), "elapsed_s": elapsed, "stderr_tail": stderr[-2000:]},
    )
