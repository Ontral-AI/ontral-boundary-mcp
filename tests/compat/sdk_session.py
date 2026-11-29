"""Drive an *installed* ``ontral-boundary-mcp`` over stdio with the official MCP Python SDK client.

This is the SDK reference client used for REL-PKG-001 (``--mode pkg``: discovery plus
``boundary_inspect``) and COMPAT-INSPECTOR-001 (``--mode inspector``: every tool, resource template,
resource and prompt listed and called, and the MRTR approval round made visible). It is a
command-line program, not a pytest module, because the evidence must come from a built wheel in a
clean environment rather than from the development checkout.

Rules it keeps:

* The server always gets ``--root``, ``--state-dir`` and ``--config-dir`` (no default directories).
* The approval round is answered with ``decline``: the driver shows the form the server offers and
  proves nothing is approved without a human. It never answers ``accept``.
* Every wait is bounded (``--call-timeout`` per request, ``--session-timeout`` overall).
* On Windows the server's process tree is polled with ``netstat -ano`` during the session and any
  non-loopback TCP or UDP endpoint is recorded. This is an observation, not a proof: a connection
  shorter than the poll interval can be missed.

Usage::

    python tests/compat/sdk_session.py --server C:/venv/Scripts/ontral-boundary-mcp.exe \
        --root C:/scratch/proj --state-dir C:/scratch/state --config-dir C:/scratch/cfg \
        --lab examples/reservation-lab --mode inspector --out C:/evidence/inspector.json

Exit status: 0 when every required step of the chosen mode succeeded, 1 otherwise, 2 for usage errors.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import subprocess
import sys
import threading
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from importlib.metadata import version as dist_version
from pathlib import Path
from typing import Any, Final

import anyio
import mcp_types as types
from mcp import Client
from mcp.client.stdio import StdioServerParameters, stdio_client

EXPECTED_TOOLS: Final = 12
EXPECTED_PROMPTS: Final = 4
NETSTAT_INTERVAL_S: Final = 0.25
NETSTAT_TIMEOUT_S: Final = 10
MAX_TEXT: Final = 600
STATUS_WAIT_S: Final = 110
MAX_STATUS_POLLS: Final = 40
_RUNNING: Final = frozenset({"CREATED", "QUEUED", "RUNNING"})
_LOOPBACK: Final = re.compile(r"^(127\.|\[::1\]|::1|0\.0\.0\.0|\[::\]|\*)")


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _short(value: Any) -> Any:
    """A compact rendering for evidence: long strings are cut, containers are summarised by keys."""
    if isinstance(value, str):
        return value if len(value) <= MAX_TEXT else value[:MAX_TEXT] + "...[cut]"
    if isinstance(value, dict):
        return {k: _short(v) for k, v in list(value.items())[:40]}
    if isinstance(value, list):
        return [_short(v) for v in value[:20]]
    return value


# --------------------------------------------------------------------------------------------
# Network observation (Windows only)
# --------------------------------------------------------------------------------------------
class NetObserver:
    """Poll ``netstat -ano`` for endpoints owned by processes in the server's tree."""

    def __init__(self, root_pid: int) -> None:
        self._root_pid = root_pid
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.polls = 0
        self.pids: set[int] = set()
        self.remote_endpoints: set[str] = set()
        self.supported = platform.system() == "Windows"

    def _tree(self) -> set[int]:
        """PIDs descending from the driver. A child counts only when it was created after its parent,
        so a stale ``ParentProcessId`` that points at a reused PID never adds unrelated processes."""
        script = (
            "Get-CimInstance Win32_Process | ForEach-Object "
            '{ "$($_.ProcessId) $($_.ParentProcessId) $($_.CreationDate.ToFileTimeUtc())" }'
        )
        try:
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-Command", script],
                capture_output=True,
                text=True,
                timeout=NETSTAT_TIMEOUT_S * 3,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return set()
        created: dict[int, int] = {}
        children: dict[int, list[int]] = {}
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) == 3 and all(part.isdigit() for part in parts):
                pid, ppid, ticks = (int(part) for part in parts)
                created[pid] = ticks
                children.setdefault(ppid, []).append(pid)
        found: set[int] = set()
        frontier = [self._root_pid]
        while frontier:
            parent = frontier.pop()
            for child in children.get(parent, []):
                if child in found or created.get(child, 0) < created.get(parent, 0):
                    continue
                found.add(child)
                frontier.append(child)
        return found

    def _poll(self) -> None:
        while not self._stop.is_set():
            if self.polls % 4 == 0:  # the tree changes mostly at startup; refresh it now and then
                self.pids |= self._tree()
            try:
                out = subprocess.run(
                    ["netstat", "-ano"], capture_output=True, text=True, timeout=NETSTAT_TIMEOUT_S, check=False
                ).stdout
            except (OSError, subprocess.TimeoutExpired):
                out = ""
            self.polls += 1
            for line in out.splitlines():
                parts = line.split()
                if len(parts) < 4 or parts[0] not in ("TCP", "UDP") or not parts[-1].isdigit():
                    continue
                if int(parts[-1]) not in self.pids:
                    continue
                remote = parts[2]
                if parts[0] == "UDP" or _LOOPBACK.match(remote):
                    if parts[0] == "UDP" and not _LOOPBACK.match(parts[1]):
                        self.remote_endpoints.add(f"UDP local {parts[1]}")
                    continue
                self.remote_endpoints.add(f"TCP {parts[1]} -> {remote}")
            self._stop.wait(NETSTAT_INTERVAL_S)

    def start(self) -> None:
        if self.supported:
            self._thread = threading.Thread(target=self._poll, daemon=True)
            self._thread.start()

    def stop(self) -> dict[str, Any]:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=NETSTAT_TIMEOUT_S * 4)
        return {
            "method": "netstat -ano polling of the server process tree"
            if self.supported
            else "not observed (non-Windows)",
            "polls": self.polls,
            "server_tree_pids": len(self.pids),
            "non_loopback_endpoints": sorted(self.remote_endpoints),
        }


# --------------------------------------------------------------------------------------------
# Session
# --------------------------------------------------------------------------------------------
class Recorder:
    """Collects steps and failures for the evidence file."""

    def __init__(self) -> None:
        self.steps: list[dict[str, Any]] = []
        self.failures: list[str] = []

    def step(self, name: str, **fields: Any) -> None:
        self.steps.append({"step": name, **{k: _short(v) for k, v in fields.items()}})

    def fail(self, message: str) -> None:
        self.failures.append(message)


def _has_docker(directory: str) -> bool:
    """True when ``directory`` holds a ``docker`` executable (hidden from the server with --hide-docker)."""
    return any((Path(directory) / name).is_file() for name in ("docker", "docker.exe"))


def _structured(result: types.CallToolResult) -> dict[str, Any]:
    data = result.structured_content
    return data if isinstance(data, dict) else {}


def _error_code(data: dict[str, Any]) -> str | None:
    error = data.get("error")
    if isinstance(error, dict) and isinstance(error.get("code"), str):
        return str(error["code"])
    code = data.get("code")
    return str(code) if isinstance(code, str) else None


async def _call(client: Client, rec: Recorder, name: str, arguments: dict[str, Any], timeout: float) -> dict[str, Any]:
    started = time.monotonic()
    try:
        with anyio.fail_after(timeout):
            result = await client.session.call_tool(name, arguments, allow_input_required=True)
    except TimeoutError:
        rec.step(f"tools/call {name}", arguments=arguments, outcome="TIMEOUT", seconds=timeout)
        rec.fail(f"{name}: no response within {timeout} s")
        return {}
    except Exception as exc:  # noqa: BLE001 - a protocol error is recorded, never hidden
        rec.step(f"tools/call {name}", arguments=arguments, outcome="PROTOCOL_ERROR", error=repr(exc))
        rec.fail(f"{name}: protocol error {exc!r}")
        return {}
    seconds = round(time.monotonic() - started, 3)
    if isinstance(result, types.InputRequiredResult):
        rec.step(
            f"tools/call {name}",
            arguments=arguments,
            outcome="input_required",
            input_request_keys=sorted(result.input_requests or {}),
            has_request_state=bool(result.request_state),
            seconds=seconds,
        )
        return {"_input_required": result}
    data = _structured(result)
    rec.step(
        f"tools/call {name}",
        arguments=arguments,
        outcome="tool_error" if result.is_error else "ok",
        error_code=_error_code(data),
        structured_keys=sorted(data)[:30],
        seconds=seconds,
    )
    return data


def _first_str(data: dict[str, Any], *keys: str) -> str | None:
    for key in keys:
        value = data.get(key)
        if isinstance(value, str) and value:
            return value
    return None


async def _approval_round(client: Client, rec: Recorder, spec_id: str, timeout: float) -> None:
    """Round 1 shows the form; round 2 answers ``decline`` with the server's request state."""
    with anyio.fail_after(timeout):
        first = await client.session.call_tool("boundary_spec_approve", {"spec_id": spec_id}, allow_input_required=True)
    if not isinstance(first, types.InputRequiredResult):
        data = _structured(first)
        rec.step("MRTR approval round 1", outcome="no input_required", error_code=_error_code(data))
        rec.fail("boundary_spec_approve did not return an InputRequiredResult to a client that declared elicitation")
        return
    requests = first.input_requests or {}
    shown: dict[str, Any] = {}
    for key, request in requests.items():
        if isinstance(request, types.ElicitRequest) and isinstance(request.params, types.ElicitRequestFormParams):
            shown[key] = {
                "message": request.params.message,
                "schema_properties": sorted(request.params.requested_schema.get("properties", {})),
            }
    rec.step(
        "MRTR approval round 1",
        outcome="input_required",
        result_type="input_required",
        input_requests=shown,
        request_state_chars=len(first.request_state or ""),
    )
    with anyio.fail_after(timeout):
        second = await client.session.call_tool(
            "boundary_spec_approve",
            {"spec_id": spec_id},
            input_responses={key: types.ElicitResult(action="decline") for key in requests},
            request_state=first.request_state,
            allow_input_required=True,
        )
    data = _structured(second) if isinstance(second, types.CallToolResult) else {}
    is_error = bool(getattr(second, "is_error", False))
    rec.step(
        "MRTR approval round 2 (decline)",
        outcome="tool_error" if is_error else "ok",
        error_code=_error_code(data),
        status=data.get("status"),
        approved_requirements=data.get("approved_requirements"),
    )
    if data.get("approved_requirements"):
        rec.fail("a declined approval round approved requirements")


async def _drive(args: argparse.Namespace, rec: Recorder, meta: dict[str, Any]) -> None:
    server_args = [
        "--root", args.root, "--state-dir", args.state_dir, "--config-dir", args.config_dir,
    ]  # fmt: skip
    env = dict(os.environ)
    if args.hide_docker:
        env["PATH"] = os.pathsep.join(p for p in env.get("PATH", "").split(os.pathsep) if not _has_docker(p))
        meta["docker_hidden_from_server"] = True
    params = StdioServerParameters(command=args.server, args=server_args, cwd=args.cwd or args.root, env=env)
    lab = str(Path(args.root) / args.lab)
    errlog_path = Path(args.out).with_suffix(".stderr.log")
    elicited: list[str] = []

    async def on_elicit(context: Any, params: Any) -> types.ElicitResult:
        elicited.append(str(getattr(params, "message", ""))[:MAX_TEXT])
        return types.ElicitResult(action="decline")

    started = time.monotonic()
    observer = NetObserver(os.getpid())
    observer.start()
    with errlog_path.open("w", encoding="utf-8") as errlog:
        async with Client(
            stdio_client(params, errlog=errlog),
            elicitation_callback=on_elicit,
            client_info=types.Implementation(name="boundary-bm18-sdk-reference-client", version="1"),
        ) as client:
            meta["startup_s"] = round(time.monotonic() - started, 3)
            meta["protocol_version"] = client.protocol_version
            info = client.server_info
            meta["server_info"] = {"name": info.name, "version": info.version} if info else None
            tools = await client.list_tools()
            names = [t.name for t in tools.tools]
            rec.step("tools/list", count=len(names), tools=names)
            if len(names) != EXPECTED_TOOLS:
                rec.fail(f"tools/list returned {len(names)} tools, expected {EXPECTED_TOOLS}")
            inspect = await _call(client, rec, "boundary_inspect", {"path": lab}, args.call_timeout)
            env_id = _first_str(inspect, "environment_id")
            meta["inspect_environment_id"] = env_id
            if not env_id:
                rec.fail("boundary_inspect returned no environment_id")
            if args.mode == "inspector":
                await _inspector(client, rec, args, lab=lab, env_id=env_id or "env_missing", meta=meta)
        meta["session_s"] = round(time.monotonic() - started, 3)
    meta["elicitation_callback_messages"] = elicited
    meta["network"] = observer.stop()
    if meta["network"].get("non_loopback_endpoints"):
        rec.fail("non-loopback network endpoints observed for the server process tree")
    meta["stderr_tail"] = errlog_path.read_text(encoding="utf-8", errors="replace")[-1500:]


async def _inspector(  # noqa: PLR0915 - one linear session script
    client: Client, rec: Recorder, args: argparse.Namespace, *, lab: str, env_id: str, meta: dict[str, Any]
) -> None:
    timeout = args.call_timeout
    templates = await client.list_resource_templates()
    rec.step("resources/templates/list", templates=[t.uri_template for t in templates.resource_templates])
    resources = await client.list_resources()
    static = [str(r.uri) for r in resources.resources]
    rec.step("resources/list", resources=static)
    for uri in static:
        content = await client.read_resource(uri)
        rec.step("resources/read", uri=uri, contents=len(content.contents))
    prompts = await client.list_prompts()
    rec.step("prompts/list", prompts=[(p.name, [a.name for a in p.arguments or []]) for p in prompts.prompts])
    if len(prompts.prompts) != EXPECTED_PROMPTS:
        rec.fail(f"prompts/list returned {len(prompts.prompts)} prompts, expected {EXPECTED_PROMPTS}")

    draft = await _call(client, rec, "boundary_spec_draft", {"environment_id": env_id}, timeout)
    validate = await _call(client, rec, "boundary_spec_validate", {"environment_id": env_id}, timeout)
    spec_id = _first_str(validate, "spec_id") or _first_str(draft, "spec_id")
    meta["spec_id"] = spec_id
    if spec_id:
        await _approval_round(client, rec, spec_id, timeout)
    else:
        rec.fail("no spec_id from boundary_spec_validate or boundary_spec_draft")
    audit = await _call(
        client, rec, "boundary_audit", {"environment_id": env_id, "mode": "quick", "wait_s": 0}, timeout
    )
    audit_id = _first_str(audit, "audit_id") or "aud_00000000000000000000000000"
    status: dict[str, Any] = {}
    deadline = time.monotonic() + args.audit_wait
    for _ in range(MAX_STATUS_POLLS):
        status = await _call(client, rec, "boundary_status", {"audit_id": audit_id, "wait_s": STATUS_WAIT_S}, timeout)
        if status.get("status") not in _RUNNING or time.monotonic() >= deadline:
            break
    meta["audit"] = {
        "audit_id": audit_id,
        "status": status.get("status"),
        "overall": status.get("overall"),
        "counts": status.get("counts"),
        "consumption": status.get("consumption"),
    }
    findings = status.get("findings")
    finding_id = None
    if isinstance(findings, list):
        for item in findings:
            if isinstance(item, dict) and isinstance(item.get("finding_id"), str):
                finding_id = item["finding_id"]
                break
    await _call(client, rec, "boundary_get", {"id": audit_id}, timeout)
    for uri in (f"boundary://audit/{audit_id}", f"boundary://environment/{env_id}"):
        try:
            content = await client.read_resource(uri)
            rec.step("resources/read", uri=uri, contents=len(content.contents))
        except Exception as exc:  # noqa: BLE001 - recorded; a missing object is a protocol error by design
            rec.step("resources/read", uri=uri, outcome="error", error=repr(exc)[:300])
    evidence = await _call(client, rec, "boundary_evidence", {"audit_id": audit_id}, timeout)
    packet_id = _first_str(evidence, "packet_id")
    await _call(
        client,
        rec,
        "boundary_verify",
        {"packet_id": packet_id} if packet_id else {"packet_path": str(Path(lab) / "missing-packet.json")},
        timeout,
    )
    await _call(client, rec, "boundary_diff", {"base": {"audit_id": audit_id}, "target_path": lab}, timeout)
    await _call(
        client,
        rec,
        "boundary_confirm",
        {"finding_id": finding_id, "reproductions": 1}
        if finding_id
        else {"finding_id": "fnd_00000000000000000000000000"},
        timeout,
    )
    await _call(client, rec, "boundary_cancel", {"audit_id": audit_id, "reason": "inspector session end"}, timeout)
    for name, arguments in (
        ("audit_environment", {"path": lab}),
        ("review_boundary_findings", {"audit_id": audit_id}),
        ("prepare_environment_fix", {"finding_id": finding_id or "fnd_00000000000000000000000000"}),
        ("review_change_before_reaudit", {"base": audit_id}),
    ):
        try:
            got = await client.get_prompt(name, arguments)
            rec.step("prompts/get", prompt=name, messages=len(got.messages))
        except Exception as exc:  # noqa: BLE001 - recorded
            rec.step("prompts/get", prompt=name, outcome="error", error=repr(exc)[:300])
            rec.fail(f"prompt {name} failed")
    called = {s["step"].removeprefix("tools/call ") for s in rec.steps if s["step"].startswith("tools/call ")}
    called |= {"boundary_spec_approve"} if any(s["step"].startswith("MRTR") for s in rec.steps) else set()
    meta["tools_called"] = sorted(called)
    if len(called) != EXPECTED_TOOLS:
        rec.fail(f"called {len(called)} of {EXPECTED_TOOLS} tools")


def main(argv: list[str] | None = None) -> int:
    """Run one session and write the evidence JSON; see the module docstring."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--server", required=True, help="path of the installed ontral-boundary-mcp executable")
    parser.add_argument("--root", required=True)
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--config-dir", required=True)
    parser.add_argument("--cwd", default=None)
    parser.add_argument("--lab", default="examples/reservation-lab", help="lab path relative to --root")
    parser.add_argument("--mode", choices=("pkg", "inspector"), default="pkg")
    parser.add_argument("--out", required=True)
    parser.add_argument("--call-timeout", type=float, default=180.0)
    parser.add_argument(
        "--audit-wait", type=int, default=0, help="seconds to keep polling boundary_status (inspector mode)"
    )
    parser.add_argument("--session-timeout", type=float, default=1800.0)
    parser.add_argument("--hide-docker", action="store_true", help="drop PATH entries holding a docker executable")
    args = parser.parse_args(argv)
    rec = Recorder()
    meta: dict[str, Any] = {
        "started_at": _now(),
        "mode": args.mode,
        "client": "mcp Python SDK Client (reference client)",
        "sdk_version": dist_version("mcp"),
        "python": platform.python_version(),
        "os": f"{platform.system()} {platform.release()}",
        "server_command": [
            args.server,
            "--root",
            args.root,
            "--state-dir",
            args.state_dir,
            "--config-dir",
            args.config_dir,
        ],
    }

    async def bounded() -> None:
        with anyio.fail_after(args.session_timeout):
            await _drive(args, rec, meta)

    runner: Callable[[], Awaitable[None]] = bounded
    try:
        anyio.run(runner)
    except Exception as exc:  # noqa: BLE001 - the session failure is the evidence
        rec.fail(f"session failed: {exc!r}"[:MAX_TEXT])
    meta["finished_at"] = _now()
    meta["result"] = "PASS" if not rec.failures else "FAIL"
    Path(args.out).write_text(
        json.dumps({**meta, "failures": rec.failures, "steps": rec.steps}, indent=2, default=str) + "\n",
        encoding="utf-8",
    )
    sys.stdout.write(f"{meta['result']} {args.out}\n")
    return 0 if not rec.failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
