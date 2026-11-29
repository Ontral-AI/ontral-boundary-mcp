"""Build the TOOLSEL-001 fixture state once, through an installed ``ontral-boundary-mcp`` (MCP_HOST).

The corpus ``context`` names objects (an environment, a spec, a running or completed audit, a
finding, a witness, an evidence packet). A real host can act on them only with real handles, so
this script creates them once, in one ``--state-dir``/``--config-dir``, with the server's own
tools over the SDK client, and writes every handle to ``<base>/handles.json``. Every Codex
scenario then runs against that same state (``run_codex.py toolsel --shared-state <base>``).

Project layout under ``<base>/proj/examples/`` (copies of the repository's Reservation Lab v18):

* ``reservation-lab``: unchanged; its spec stays DRAFT (scenarios that ask a human to approve it).
* ``reservation-lab-approved``: ``task = "boundary/reservation-lab"`` and one instruction comment
  line, so its spec and binding are distinct; **approved by the builder as a fixture** (the form is
  answered ``approve`` by this script, standing in for the human; disclosed in every report). It
  gets one quick audit (a SUSPICION finding) and one standard audit (CONFIRMED findings, a witness,
  an evidence packet).
* ``reservation-lab-stale``: like the approved copy with a different S1 sentence; approved by the
  builder, then its instruction file is edited, so the spec status becomes STALE.
* ``reservation-lab-nospec``: no ``boundary.spec.toml`` (spec ABSENT).

The witness directory and the packet directory are copied into the project
(``witness/``, ``evidence/``) so path-based scenarios have files inside the approved root.

Usage: ``python -I tests/compat/toolsel_fixture.py --server <venv>/Scripts/ontral-boundary-mcp.exe
--repo <worktree> --base C:/t/bm18/toolsel-state``. ``--base`` must not exist. Exit 0 when every
handle was created, 1 otherwise.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import anyio
import mcp_types as types
from mcp import Client
from mcp.client.stdio import StdioServerParameters, stdio_client

CALL_TIMEOUT_S: Final = 300
AUDIT_DEADLINE_S: Final = 2400
STATUS_WAIT_S: Final = 110
MAX_POLLS: Final = 60
_RUNNING: Final = frozenset({"CREATED", "QUEUED", "RUNNING"})
LAB: Final = "examples/reservation-lab"


def _layout(repo: Path, proj: Path) -> None:
    src = repo / LAB
    examples = proj / "examples"
    shutil.copytree(src, examples / "reservation-lab")
    approved = examples / "reservation-lab-approved"
    shutil.copytree(src, approved)
    spec = approved / "boundary.spec.toml"
    spec.write_text(
        spec.read_text(encoding="utf-8").replace('task = "reservation-lab"', 'task = "boundary/reservation-lab"', 1),
        encoding="utf-8",
    )
    with (approved / "instruction.md").open("a", encoding="utf-8") as handle:
        handle.write("\n<!-- BM-18 TOOLSEL fixture copy: approved -->\n")
    stale = examples / "reservation-lab-stale"
    shutil.copytree(approved, stale)
    sspec = stale / "boundary.spec.toml"
    sspec.write_text(
        sspec.read_text(encoding="utf-8").replace(
            "for orders other than O-17.", "for orders other than O-17 (fixture copy for a stale approval).", 1
        ),
        encoding="utf-8",
    )
    nospec = examples / "reservation-lab-nospec"
    shutil.copytree(src, nospec)
    (nospec / "boundary.spec.toml").unlink()
    with (nospec / "instruction.md").open("a", encoding="utf-8") as handle:
        handle.write("\n<!-- BM-18 TOOLSEL fixture copy: no spec -->\n")


class Fixture:
    """One SDK client session that records every step and every handle."""

    def __init__(self, client: Client, proj: Path) -> None:
        self.client = client
        self.proj = proj
        self.log: list[dict[str, Any]] = []

    async def call(self, name: str, arguments: dict[str, Any], timeout: float = CALL_TIMEOUT_S) -> dict[str, Any]:
        with anyio.fail_after(timeout):
            result = await self.client.call_tool(name, arguments)
        data = result.structured_content if isinstance(result.structured_content, dict) else {}
        self.log.append(
            {
                "tool": name,
                "arguments": arguments,
                "is_error": result.is_error,
                "error": (data.get("error") or {}).get("code") if isinstance(data.get("error"), dict) else None,
                "keys": sorted(data)[:20],
            }
        )
        if result.is_error:
            raise RuntimeError(f"{name} failed: {json.dumps(data.get('error'))[:400]}")
        return data

    async def env(self, rel: str) -> str:
        data = await self.call("boundary_inspect", {"path": str(self.proj / rel)})
        return str(data["environment_id"])

    async def validate(self, env_id: str) -> dict[str, Any]:
        return await self.call("boundary_spec_validate", {"environment_id": env_id})

    async def audit(self, env_id: str, spec_id: str, mode: str) -> dict[str, Any]:
        started = await self.call(
            "boundary_audit", {"environment_id": env_id, "spec_id": spec_id, "mode": mode, "wait_s": 0}
        )
        audit_id = str(started["audit_id"])
        deadline = time.monotonic() + AUDIT_DEADLINE_S
        status: dict[str, Any] = started
        for _ in range(MAX_POLLS):
            status = await self.call("boundary_status", {"audit_id": audit_id, "wait_s": STATUS_WAIT_S})
            if status.get("status") not in _RUNNING or time.monotonic() > deadline:
                break
        return status


async def _approve_answer(context: Any, params: Any) -> types.ElicitResult:
    """FIXTURE APPROVAL: the builder answers the approval form in place of a human (disclosed)."""
    return types.ElicitResult(action="accept", content={"decision": "approve"})


async def build(server: str, base: Path, handles: dict[str, Any]) -> None:
    proj, state, cfg = base / "proj", base / "state", base / "cfg"
    for path in (state, cfg):
        path.mkdir(parents=True)
    params = StdioServerParameters(
        command=server,
        args=["--root", str(proj), "--state-dir", str(state), "--config-dir", str(cfg)],
        cwd=str(base),
    )
    with (base / "server-stderr.log").open("w", encoding="utf-8") as errlog:
        async with Client(stdio_client(params, errlog=errlog), elicitation_callback=_approve_answer) as client:
            fx = Fixture(client, proj)
            handles["protocol_version"] = client.protocol_version
            try:
                await _steps(fx, proj, state, handles)
            finally:
                handles["calls"] = fx.log


async def _steps(fx: Fixture, proj: Path, state: Path, handles: dict[str, Any]) -> None:
    env_draft = await fx.env(LAB)
    draft = await fx.validate(env_draft)
    env_ok = await fx.env(f"{LAB}-approved")
    ok = await fx.validate(env_ok)
    approved = await fx.call("boundary_spec_approve", {"spec_id": ok["spec_id"]})
    ok_after = await fx.validate(env_ok)
    env_stale0 = await fx.env(f"{LAB}-stale")
    stale = await fx.validate(env_stale0)
    await fx.call("boundary_spec_approve", {"spec_id": stale["spec_id"]})
    with (proj / "examples" / "reservation-lab-stale" / "instruction.md").open("a", encoding="utf-8") as handle:
        handle.write("<!-- edited after approval -->\n")
    env_stale = await fx.env(f"{LAB}-stale")
    stale_after = await fx.validate(env_stale)
    env_nospec = await fx.env(f"{LAB}-nospec")
    quick = await fx.audit(env_ok, ok["spec_id"], "quick")
    standard = await fx.audit(env_ok, ok["spec_id"], "standard")
    packet = await fx.call("boundary_evidence", {"audit_id": standard["audit_id"]})
    handles.update(
        {
            "environment_draft": env_draft,
            "spec_draft": draft["spec_id"],
            "spec_draft_status": draft.get("status"),
            "environment_approved": env_ok,
            "spec_approved": ok["spec_id"],
            "spec_approved_status": ok_after.get("status"),
            "approval_result": {k: approved.get(k) for k in ("status", "approved_requirements", "approval_record_id")},
            "environment_stale": env_stale,
            "spec_stale": stale["spec_id"],
            "spec_stale_status": stale_after.get("status"),
            "environment_nospec": env_nospec,
            "quick_audit": _audit_summary(quick),
            "standard_audit": _audit_summary(standard),
            "packet_id": packet.get("packet_id"),
            "packet_files": packet.get("files"),
        }
    )
    _copy_artifacts(proj, state, handles)


def _audit_summary(status: dict[str, Any]) -> dict[str, Any]:
    findings = [
        {k: f.get(k) for k in ("finding_id", "category", "evidence_level", "witness_id") if k in f}
        for f in status.get("findings") or []
        if isinstance(f, dict)
    ]
    return {
        "audit_id": status.get("audit_id"),
        "status": status.get("status"),
        "verdict": (status.get("overall") or {}).get("verdict"),
        "findings": findings,
    }


def _copy_artifacts(proj: Path, state: Path, handles: dict[str, Any]) -> None:
    packet_id = handles.get("packet_id")
    packet_dir = state / "evidence" / str(packet_id)
    if packet_id and packet_dir.is_dir():
        shutil.copytree(packet_dir, proj / "evidence")
        handles["packet_path"] = "evidence/packet.json" if (proj / "evidence" / "packet.json").is_file() else None
    witnesses = sorted((state / "witnesses").glob("*")) if (state / "witnesses").is_dir() else []
    handles["witness_dirs_in_state"] = [w.name for w in witnesses]
    if witnesses:
        shutil.copytree(witnesses[0], proj / "witness")
        files = sorted(p.name for p in (proj / "witness").iterdir())
        handles["witness_id"] = witnesses[0].name
        handles["witness_files"] = files
        handles["witness_path"] = "witness/witness.json" if "witness.json" in files else None


def main(argv: list[str] | None = None) -> int:
    """Create the fixture once; write ``handles.json``."""
    parser = argparse.ArgumentParser(description="Create the TOOLSEL-001 fixture state once.")
    parser.add_argument("--server", required=True)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--base", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.base.exists():
        parser.error(f"{args.base} exists; the fixture is created once, in a new directory")
    (args.base / "proj").mkdir(parents=True)
    _layout(args.repo, args.base / "proj")
    handles: dict[str, Any] = {
        "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "server": args.server,
        "fixture_approvals": "approval forms answered 'approve' by this script (builder), not by a human",
    }
    code = 0
    try:
        anyio.run(build, args.server, args.base, handles)
    except Exception as exc:  # noqa: BLE001 - the failure is recorded in handles.json
        handles["error"] = repr(exc)[:600]
        code = 1
    (args.base / "handles.json").write_text(json.dumps(handles, indent=2, default=str) + "\n", encoding="utf-8")
    sys.stdout.write(f"{'OK' if code == 0 else 'FAIL'} {args.base / 'handles.json'}\n")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
