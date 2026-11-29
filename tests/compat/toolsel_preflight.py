"""Deterministic TOOLSEL-001 preflight (no model call): the frozen fixture, the server and every handle.

Checks, in order (each recorded; the first failure stops the preflight):

1. the installed package is ``ontral-boundary-mcp`` 1.0.0 (``importlib.metadata``, this interpreter);
2. the server starts on the restored fixture with the isolated ``--root``/``--state-dir``/``--config-dir``;
3. store integrity: ``boundary doctor --json`` reports a healthy store with no integrity failures;
4. ``tools/list`` equals the frozen 12-tool surface (``tests/BM-18/tool_surface.json``);
5. every handle the rendered prompts use resolves through the server (``boundary_get``, resource
   reads, ``boundary_inspect`` for environments, file existence for path handles);
6. spec states: draft DRAFT, approved APPROVED, stale STALE, no-spec environment without a spec;
7. a second restore followed by a re-check (start, integrity, one handle).

The isolation proof (check 8) is separate: ``isolation_probe.json``. Usage::

    python -I tests/compat/toolsel_preflight.py --server <venv>/Scripts/ontral-boundary-mcp.exe \
        --boundary <venv>/Scripts/boundary.exe --snapshot <snap> --live <live> --out preflight.json
"""

from __future__ import annotations

import argparse
import importlib
import json
import subprocess
import sys
from importlib.metadata import version
from pathlib import Path
from typing import Any, Final

import anyio
from mcp import Client
from mcp.client.stdio import StdioServerParameters, stdio_client

HERE: Final = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "BM-18"))
from run_codex import restore  # noqa: E402
from toolsel import handles_from_fixture  # noqa: E402

TIMEOUT_S: Final = 180
_SURFACE: Any = importlib.import_module("bm18_surface")  # tests/BM-18 helper (read only)


class PreflightError(RuntimeError):
    """A check failed; the preflight stops."""


def _flags(live: Path) -> list[str]:
    return ["--root", str(live / "proj"), "--state-dir", str(live / "state"), "--config-dir", str(live / "cfg")]


def doctor(boundary: str, live: Path) -> dict[str, Any]:
    proc = subprocess.run(
        [boundary, "doctor", "--json", *_flags(live)], capture_output=True, text=True, timeout=TIMEOUT_S, check=False
    )
    if proc.returncode != 0:
        raise PreflightError(f"boundary doctor exited {proc.returncode}")
    data: dict[str, Any] = json.loads(proc.stdout)
    return data


async def _session(server: str, live: Path, handles: dict[str, str], full: bool) -> dict[str, Any]:
    params = StdioServerParameters(command=server, args=_flags(live), cwd=str(live))
    out: dict[str, Any] = {}
    with (live / "preflight-server.log").open("w", encoding="utf-8") as errlog, anyio.fail_after(TIMEOUT_S):
        async with Client(stdio_client(params, errlog=errlog)) as client:
            out["protocol_version"] = client.protocol_version
            tools = await client.list_tools()
            out["tool_names"] = [t.name for t in tools.tools]
            if full:
                templates = await client.list_resource_templates()
                resources = await client.list_resources()
                prompts = await client.list_prompts()
                current = _SURFACE.surface_from_listing(
                    "1.0.0",
                    [t.model_dump(by_alias=True, mode="json") for t in tools.tools],
                    [t.uri_template for t in templates.resource_templates],
                    [str(r.uri) for r in resources.resources],
                    [p.model_dump(by_alias=True, mode="json") for p in prompts.prompts],
                )
                out["surface_equal"] = current == _SURFACE.load_frozen()
            checks: dict[str, Any] = {}
            ids = ("spec_draft", "standard_audit_id", "quick_audit_id", "packet_id", "suspicion_finding_id")
            for key in ids if full else ("standard_audit_id",):
                result = await client.call_tool("boundary_get", {"id": handles[key]})
                checks[key] = not result.is_error
            if full:
                for key in ("environment_draft", "environment_approved", "environment_stale", "environment_nospec"):
                    res = await client.read_resource(f"boundary://environment/{handles[key]}")
                    checks[key] = bool(res.contents)
                audit = await client.read_resource(f"boundary://audit/{handles['standard_audit_id']}")
                checks["audit_resource"] = bool(audit.contents)
                states: dict[str, Any] = {}
                for key, want in (
                    ("environment_draft", "DRAFT"),
                    ("environment_approved", "APPROVED"),
                    ("environment_stale", "STALE"),
                ):
                    result = await client.call_tool("boundary_spec_validate", {"environment_id": handles[key]})
                    data = result.structured_content if isinstance(result.structured_content, dict) else {}
                    states[key] = {"want": want, "got": data.get("status")}
                nospec = await client.call_tool(
                    "boundary_spec_validate", {"environment_id": handles["environment_nospec"]}
                )
                nodata = nospec.structured_content if isinstance(nospec.structured_content, dict) else {}
                states["environment_nospec"] = {
                    "want": "no spec",
                    "got": nodata.get("status") or (nodata.get("error") or {}).get("code"),
                }
                out["spec_states"] = states
            out["handles_resolve"] = checks
    return out


def run(args: argparse.Namespace, record: dict[str, Any]) -> None:
    record["checks"] = []

    def check(name: str, ok: bool, detail: Any) -> None:
        record["checks"].append({"check": name, "ok": ok, "detail": detail})
        if not ok:
            raise PreflightError(name)

    handles = handles_from_fixture(json.loads((args.snapshot / "handles.json").read_text(encoding="utf-8")))
    check("1 installed version", version("ontral-boundary-mcp") == "1.0.0", version("ontral-boundary-mcp"))
    restore(args.snapshot, args.live, ("examples/reservation-lab", "examples/reservation-lab-approved",
                                       "examples/reservation-lab-stale", "examples/reservation-lab-nospec",
                                       "evidence", "witness"))  # fmt: skip
    session = anyio.run(_session, args.server, args.live, handles, True)
    check("2 server starts", session["protocol_version"] == "2026-07-28", session["protocol_version"])
    store = doctor(args.boundary, args.live).get("store", {})
    check(
        "3 store integrity",
        bool(store.get("healthy")) and not store.get("integrity_failures"),
        {"healthy": store.get("healthy"), "integrity_failures": len(store.get("integrity_failures") or [])},
    )
    check(
        "4 tools/list equals the frozen surface",
        bool(session.get("surface_equal")) and len(session["tool_names"]) == 12,
        session["tool_names"],
    )
    paths_ok = all((args.live / "proj" / handles[k]).is_file() for k in ("packet_path", "witness_path"))
    check(
        "5 handles resolve",
        all(session["handles_resolve"].values()) and paths_ok,
        {**session["handles_resolve"], "path_handles": paths_ok},
    )
    states = session["spec_states"]
    states_ok = all(v["got"] == v["want"] for k, v in states.items() if k != "environment_nospec") and states[
        "environment_nospec"
    ]["got"] not in ("DRAFT", "APPROVED", "STALE")
    check("6 spec states", states_ok, states)
    restore(args.snapshot, args.live, ("examples/reservation-lab-approved",))
    again = anyio.run(_session, args.server, args.live, handles, False)
    store2 = doctor(args.boundary, args.live).get("store", {})
    check(
        "7 restore then re-check",
        again["protocol_version"] == "2026-07-28"
        and bool(store2.get("healthy"))
        and all(again["handles_resolve"].values()),
        {"protocol": again["protocol_version"], "healthy": store2.get("healthy"), **again["handles_resolve"]},
    )


def main(argv: list[str] | None = None) -> int:
    """Run checks 1-7; write the record; exit 0 only when every check passed."""
    parser = argparse.ArgumentParser(description="TOOLSEL-001 deterministic preflight (no model call).")
    parser.add_argument("--server", required=True)
    parser.add_argument("--boundary", required=True)
    parser.add_argument("--snapshot", type=Path, required=True)
    parser.add_argument("--live", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    record: dict[str, Any] = {}
    try:
        run(args, record)
        record["result"] = "PASS"
    except Exception as exc:  # noqa: BLE001 - the failing check is the result
        record["result"] = "FAIL"
        record["stopped_at"] = f"{type(exc).__name__}: {exc}"[:300]
    args.out.write_text(json.dumps(record, indent=2, default=str) + "\n", encoding="utf-8")
    sys.stdout.write(f"{record['result']} {args.out}\n")
    return 0 if record["result"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
