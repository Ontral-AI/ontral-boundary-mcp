"""One harness, three transports: the same scenario served in-process or in a stdio subprocess.

* ``direct``: ``Client(server)``; the SDK's in-process modern path (no JSON-RPC framing).
* ``memory``: ``Client(InMemoryTransport(server))``; the real JSON-RPC dispatcher over memory streams
  (the in-process transport the acceptance tests use alongside stdio).
* ``stdio``: ``Client(stdio_client(...))``; a real subprocess (``python -I -B -X pycache_prefix=<the
  parent's> stdio_launcher.py``, see ``bm14_python``) speaking newline-delimited JSON-RPC over
  pipes. Each ``client()`` starts a fresh process; the
  process is closed, killed if needed and checked gone afterwards.

Engine calls are read back from the recorder (in memory, or the subprocess's JSON-lines file).
"""

from __future__ import annotations

import json
import os
import secrets
import sys
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Final

import anyio
import anyio.to_thread
import bm14_doubles as doubles
from bm14_python import isolated_flags, with_pycache_env
from mcp import Client
from mcp.client._memory import InMemoryTransport
from mcp.client.stdio import StdioServerParameters, get_default_environment, stdio_client

from ontral_boundary.mcp_server import build_server

HERE: Final = Path(__file__).resolve().parent
LAUNCHER: Final = HERE / "stdio_launcher.py"
TRANSPORTS: Final = ("memory", "stdio")
PROCESS_GONE_TIMEOUT_S: Final = 10.0


def _process_alive(pid: int) -> bool:
    if sys.platform == "win32":
        import ctypes

        synchronize = 0x00100000
        query = 0x1000
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = kernel32.OpenProcess(synchronize | query, False, pid)
        if not handle:
            return False
        try:
            return int(kernel32.WaitForSingleObject(handle, 0)) != 0
        finally:
            kernel32.CloseHandle(handle)
    else:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        return True


def wait_gone(pid: int, timeout_s: float = PROCESS_GONE_TIMEOUT_S) -> bool:
    """True once ``pid`` has exited (polls for at most ``timeout_s``)."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if not _process_alive(pid):
            return True
        time.sleep(0.05)
    return not _process_alive(pid)


class Harness:
    """Builds a scenario's server for ``transport`` and opens clients against it."""

    def __init__(self, directory: Path, transport: str, scenario: dict[str, Any]) -> None:
        if transport not in ("direct", "memory", "stdio"):
            raise ValueError(f"unknown transport {transport}")
        self.directory = directory
        self.transport = transport
        directory.mkdir(parents=True, exist_ok=True)
        key_file = directory / "state.key"
        if not key_file.exists():
            key_file.write_text(secrets.token_hex(32), encoding="utf-8")
        self.clock = doubles.FileClock(directory / "clock.txt")
        self.scenario: dict[str, Any] = {
            "roots": [str(directory / "root")],
            "state_key_file": str(key_file),
            "nonce_dir": str(directory / "nonces"),
            "clock_file": str(self.clock.path),
            "calls_file": str(directory / "calls.jsonl"),
            "log_file": str(directory / "server.log"),
            "pid_file": str(directory / "pids.txt"),
            "child_python_file": str(directory / "child_python.jsonl"),
            **scenario,
        }
        for root in self.scenario["roots"]:
            Path(root).mkdir(parents=True, exist_ok=True)
        self.scenario_file = directory / "scenario.json"
        self.scenario_file.write_text(json.dumps(self.scenario, indent=1), encoding="utf-8")
        self._engine: doubles.RecordingEngine | None = None
        self._server: Any = None
        self._settings: Any = None
        if transport != "stdio":
            in_process = {**self.scenario, "calls_file": None}
            self._engine = doubles.build_engine(in_process)
            self._settings = doubles.build_settings(in_process)
            self._server = build_server(self._engine, self._settings)
        self.pids: list[int] = []

    @property
    def root(self) -> Path:
        return Path(self.scenario["roots"][0])

    @property
    def engine(self) -> doubles.RecordingEngine:
        """The in-process recorder (not available for stdio, whose engine lives in the subprocess)."""
        if self._engine is None:
            raise RuntimeError("the stdio engine lives in the subprocess; use calls()")
        return self._engine

    @property
    def settings(self) -> Any:
        """The in-process ``ServerSettings`` (stdio settings live in the subprocess)."""
        if self._settings is None:
            raise RuntimeError("no in-process settings for stdio")
        return self._settings

    @property
    def server(self) -> Any:
        if self._server is None:
            raise RuntimeError("no in-process server for stdio")
        return self._server

    def calls(self) -> list[dict[str, Any]]:
        """Every engine call so far (in-process recorder or the subprocess's call log)."""
        if self._engine is not None:
            return list(self._engine.calls)
        return doubles.read_calls(Path(self.scenario["calls_file"]))

    def methods(self) -> list[str]:
        return [call["method"] for call in self.calls()]

    def server_log(self) -> str:
        path = Path(self.scenario["log_file"])
        return path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""

    def _child_env(self) -> dict[str, str]:
        env = get_default_environment()
        for name in ("PYTEST_CURRENT_TEST", "TMP", "TEMP", "TMPDIR"):
            value = os.environ.get(name)
            if value is not None:
                env[name] = value
        return with_pycache_env(env)

    @asynccontextmanager
    async def client(self, **kwargs: Any) -> AsyncIterator[Client]:
        """An entered ``Client`` for this transport; for stdio the process is reaped on exit."""
        if self.transport == "direct":
            async with Client(self.server, **kwargs) as client:
                yield client
            return
        if self.transport == "memory":
            async with Client(InMemoryTransport(self.server), **kwargs) as client:
                yield client
            return
        params = StdioServerParameters(
            command=sys.executable,
            args=[*isolated_flags(), str(LAUNCHER), str(self.scenario_file)],
            env=self._child_env(),
            cwd=str(self.directory),
        )
        before = self._pids()
        errlog_path = self.directory / "stderr.log"
        with errlog_path.open("a", encoding="utf-8") as errlog:
            try:
                async with Client(stdio_client(params, errlog=errlog), **kwargs) as client:
                    yield client
            finally:
                new = [pid for pid in self._pids() if pid not in before]
                self.pids.extend(new)
                for pid in new:
                    gone = await anyio.to_thread.run_sync(wait_gone, pid)
                    if not gone:
                        raise AssertionError(f"stdio server process {pid} survived the client")

    def child_reports(self) -> list[dict[str, Any]]:
        """What each stdio server process reported about its bytecode settings (``bm14_python``)."""
        path = Path(self.scenario["child_python_file"])
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]

    def _pids(self) -> list[int]:
        path = Path(self.scenario["pid_file"])
        if not path.exists():
            return []
        return [int(line) for line in path.read_text(encoding="utf-8").split() if line.strip()]


__all__ = ["LAUNCHER", "TRANSPORTS", "Harness", "wait_gone"]
