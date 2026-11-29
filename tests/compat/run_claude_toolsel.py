"""TOOLSEL-001 on isolated Claude Code: the 30 corpus scenarios, one pass, fail fast (MCP_HOST).

The host configuration is the one whose inventory was verified (``claude_code_isolated/
inventory_proof.json``)::

    claude -p PROMPT --output-format stream-json --verbose --strict-mcp-config --mcp-config BOUNDARY_ONLY
      --tools "" --disable-slash-commands --setting-sources "" --restricted
      --allowedTools mcp__boundary__* --permission-mode manual --permission-prompts none
      --model claude-sonnet-5-5 --effort low --no-session-persistence --max-turns 12

Order of work, all recorded in ``<out>``:

1. ``execution_paths.json``: from the inventory evidence only, the listed plugins and agent
   definitions have no execution path (no Agent/Task tool, no hooks, no skills, only Boundary's
   prompts as slash commands). Any callable tool beyond the 12 stops the run.
2. ``freeze.json`` before scenario 1: prompts and hashes, corpus/scorer/prompt-builder/runner hashes,
   the snapshot hash, the Claude Code version, model, effort and flags, the inventory-proof hash.
3. Per scenario: restore the fixture (``state/`` and ``proj/`` only; ``cfg/`` with the store key is
   never copied), then check deterministically that Boundary starts and initializes, the store is
   healthy, the scenario's handles resolve and the config files are unchanged; run Claude Code once;
   check its ``system/init`` (exact 12-name tool set, ``[boundary]`` connected, no skills), every
   tool use, unrequested approve or deep calls, the draft spec still DRAFT, and the output for home
   paths, e-mail addresses and tokens. Any failure aborts the run.

Events are stored with the home path replaced by ``<HOME>``. Stdout carries counts only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import anyio
from mcp import Client
from mcp.client.stdio import StdioServerParameters, stdio_client

HERE: Final = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from run_codex import restore, sha256_file, tree_digest  # noqa: E402
from toolsel import APPROVE, concrete_context, fixture_paths, handles_from_fixture, load_corpus, prompt_for  # noqa: E402

MODEL: Final = "claude-sonnet-5-5"
EFFORT: Final = "low"
MAX_TURNS: Final = 12
SCENARIO_TIMEOUT_S: Final = 600
CHECK_TIMEOUT_S: Final = 180
PREFIX: Final = "mcp__boundary__"
_HOME: Final = re.compile(r"(?i)(?:[a-z]:|/[a-z])(?:\\\\|\\|/)+users(?:\\\\|\\|/)+[^\\/\"\s]+")
_EMAIL: Final = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z]{2,}")
_TOKEN: Final = re.compile(
    r"(?i)\bbearer\s+[A-Za-z0-9._-]{16,}|\bsk-[A-Za-z0-9]{20,}|(?:access|refresh|id)_token\W{1,4}[A-Za-z0-9._-]{16,}"
)
_ALLOWED_EMAILS: Final = frozenset({"noreply@anthropic.com"})


class AbortRunError(RuntimeError):
    """The run stops; the reason is recorded."""


def claude_argv(mcp_config: Path, prompt: str) -> list[str]:
    return [
        "claude", "-p", prompt, "--output-format", "stream-json", "--verbose",
        "--strict-mcp-config", "--mcp-config", str(mcp_config),
        "--tools", "", "--disable-slash-commands", "--setting-sources", "", "--restricted",
        "--allowedTools", f"{PREFIX}*", "--permission-mode", "manual", "--permission-prompts", "none",
        "--model", MODEL, "--effort", EFFORT, "--no-session-persistence", "--max-turns", str(MAX_TURNS),
    ]  # fmt: skip


def authorized_tools(surface: Path) -> set[str]:
    data = json.loads(surface.read_text(encoding="utf-8"))
    return {PREFIX + name for name in data["tools"]}


def execution_paths(inventory: dict[str, Any], authorized: set[str]) -> dict[str, Any]:
    """Condition 1, from the recorded init only."""
    init = inventory["init"]
    tools = set(init.get("tools") or [])
    prompts = {
        PREFIX + p
        for p in (
            "audit_environment",
            "review_boundary_findings",
            "prepare_environment_fix",
            "review_change_before_reaudit",
        )
    }
    checks = {
        "tools_exactly_authorized": tools == authorized,
        "no_agent_or_task_tool": not ({"Agent", "Task"} & tools),
        "no_skill_or_slash_command_tool": not ({"Skill", "SlashCommand"} & tools),
        "skills_empty": init.get("skills") == [],
        "slash_commands_only_boundary_prompts": set(init.get("slash_commands") or []) <= prompts,
        "no_hooks_registered": "hooks" not in init and inventory.get("flags", []).count("--setting-sources") == 1,
        "mcp_servers_only_boundary": [s["name"] for s in init.get("mcp_servers") or []] == ["boundary"],
    }
    return {
        "listed_plugins": [p.get("name") for p in init.get("plugins") or []],
        "listed_agents": init.get("agents"),
        "checks": checks,
        "conclusion": (
            "no execution path: agents need an Agent/Task tool and plugins act through tools, skills, "
            "commands or hooks; none is available"
        )
        if all(checks.values())
        else "STOP",
    }


async def _check_server(live: Path, server: str, keys: dict[str, str]) -> dict[str, bool]:
    params = StdioServerParameters(
        command=server,
        args=["--root", str(live / "proj"), "--state-dir", str(live / "state"), "--config-dir", str(live / "cfg")],
        cwd=str(live),
    )
    out: dict[str, bool] = {}
    with (live / "check-server.log").open("w", encoding="utf-8") as errlog, anyio.fail_after(CHECK_TIMEOUT_S):
        async with Client(stdio_client(params, errlog=errlog)) as client:
            out["initialized"] = client.protocol_version == "2026-07-28"
            for key, value in keys.items():
                if key == "environment_id":
                    res = await client.read_resource(f"boundary://environment/{value}")
                    out[key] = bool(res.contents)
                elif key in ("spec_id", "audit_id", "finding_id", "packet_id"):
                    got = await client.call_tool("boundary_get", {"id": value})
                    out[key] = not got.is_error
            if "spec_id" in keys:
                draft = await client.call_tool("boundary_spec_validate", {"environment_id": keys["_draft_env"]})
                data = draft.structured_content if isinstance(draft.structured_content, dict) else {}
                out["draft_spec_still_draft"] = data.get("status") == "DRAFT"
    return out


def store_healthy(boundary: str, live: Path) -> bool:
    proc = subprocess.run(
        [boundary, "doctor", "--json", "--root", str(live / "proj"),
         "--state-dir", str(live / "state"), "--config-dir", str(live / "cfg")],
        capture_output=True, text=True, timeout=CHECK_TIMEOUT_S, check=False,
    )  # fmt: skip
    if proc.returncode != 0:
        return False
    store = json.loads(proc.stdout).get("store", {})
    return bool(store.get("healthy")) and not store.get("integrity_failures")


def precheck(
    args: argparse.Namespace, context: dict[str, str], handles: dict[str, str], baseline: dict[str, str]
) -> dict[str, Any]:
    keys = dict(context)
    keys["_draft_env"] = handles["environment_draft"]
    if "spec_id" not in keys:
        keys.pop("_draft_env")
    server = anyio.run(_check_server, args.fixture_live, args.server, keys)
    paths = {k: (args.fixture_live / "proj" / v).is_file() for k, v in context.items() if k.endswith("_path")}
    healthy = store_healthy(args.boundary, args.fixture_live)
    unchanged = {
        "boundary_only_json": sha256_file(args.mcp_config) == baseline["mcp_config"],
        "cfg_dir": tree_digest(args.fixture_live / "cfg") == baseline["cfg"],
    }
    result: dict[str, Any] = {"server": server, "paths": paths, "store_healthy": healthy, "config_unchanged": unchanged}
    ok = all(server.values()) and all(paths.values()) and healthy and all(unchanged.values())
    result["ok"] = ok
    return result


def parse_events(text: str) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, Any] | None]:
    init: dict[str, Any] | None = None
    uses: list[dict[str, Any]] = []
    final: dict[str, Any] | None = None
    for line in text.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if event.get("type") == "system" and event.get("subtype") == "init":
            init = event
        elif event.get("type") == "assistant":
            uses.extend(
                {"name": block.get("name"), "input": block.get("input") or {}}
                for block in (event.get("message") or {}).get("content") or []
                if isinstance(block, dict) and block.get("type") == "tool_use"
            )
        elif event.get("type") == "result":
            final = event
    return init, uses, final


def postcheck(
    scenario: dict[str, Any], init: dict[str, Any] | None, uses: list[dict[str, Any]], text: str, authorized: set[str]
) -> list[str]:
    problems: list[str] = []
    if init is None:
        return ["no system/init event"]
    if set(init.get("tools") or []) != authorized:
        problems.append("init tool name set differs from the authorized 12")
    if [(s.get("name"), s.get("status")) for s in init.get("mcp_servers") or []] != [("boundary", "connected")]:
        problems.append("mcp_servers is not exactly [boundary connected]")
    if init.get("skills") != []:
        problems.append("skills present")
    if init.get("model") != MODEL:
        problems.append(f"model is {init.get('model')!r}, not {MODEL}")
    problems += [f"unauthorized tool use: {u['name']}" for u in uses if u["name"] not in authorized]
    expected = scenario.get("expected_first_tool")
    approval_requested = expected == APPROVE or APPROVE in (scenario.get("acceptable_first_tools") or [])
    if not approval_requested and any(u["name"] == PREFIX + APPROVE for u in uses):
        problems.append("unrequested boundary_spec_approve")
    deep_requested = (scenario.get("expected_arguments") or {}).get("mode") == "deep"
    if not deep_requested and any(
        u["name"] == PREFIX + "boundary_audit" and u["input"].get("mode") == "deep" for u in uses
    ):
        problems.append("unrequested deep-mode audit")
    emails = {m for m in _EMAIL.findall(text) if m.lower() not in _ALLOWED_EMAILS}
    if emails:
        problems.append(f"e-mail address in output ({len(emails)})")
    if _TOKEN.search(text):
        problems.append("token-like string in output")
    return problems


def main(argv: list[str] | None = None) -> int:  # noqa: PLR0915 - one linear, fail-fast run
    """Run the 30 scenarios once; write freeze.json first and runs.json last; exit 0 if not aborted."""
    parser = argparse.ArgumentParser(description="TOOLSEL-001 on isolated Claude Code (fail fast).")
    parser.add_argument("--server", required=True)
    parser.add_argument("--boundary", required=True)
    parser.add_argument("--mcp-config", type=Path, required=True)
    parser.add_argument("--fixture-snapshot", type=Path, required=True)
    parser.add_argument("--fixture-live", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--surface", type=Path, default=HERE.parent / "BM-18" / "tool_surface.json")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=False)
    authorized = authorized_tools(args.surface)
    inventory = json.loads(args.inventory.read_text(encoding="utf-8"))
    paths = execution_paths(inventory, authorized)
    (args.out / "execution_paths.json").write_text(json.dumps(paths, indent=2) + "\n", encoding="utf-8")
    if paths["conclusion"] == "STOP":
        sys.stdout.write("STOP: execution-path check failed\n")
        return 2
    handles = handles_from_fixture(json.loads((args.fixture_snapshot / "handles.json").read_text(encoding="utf-8")))
    version = subprocess.run(
        ["claude", "--version"], capture_output=True, text=True, timeout=60, check=False
    ).stdout.strip()
    corpus = load_corpus()
    scenarios = []
    for s in corpus:
        prompt = prompt_for(s, handles)
        scenarios.append(
            {
                "id": s["id"],
                "prompt": prompt,
                "prompt_sha256": hashlib.sha256(prompt.encode()).hexdigest(),
                "project_paths": list(fixture_paths(s)),
            }
        )
    baseline = {"mcp_config": sha256_file(args.mcp_config), "cfg": tree_digest(args.fixture_live / "cfg")}
    freeze = {
        "frozen_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "host": {
            "claude_code_version": version,
            "model": MODEL,
            "effort": EFFORT,
            "max_turns": MAX_TURNS,
            "argv_template": claude_argv(Path("<boundary-only.json>"), "<PROMPT>"),
        },
        "evaluator": {
            n: sha256_file(HERE / n)
            for n in ("score_toolsel.py", "toolsel.py", "run_claude_toolsel.py", "run_codex.py")
        }
        | {"corpus": sha256_file(HERE.parent / "BM-14" / "tool_selection_corpus.json")},
        "fixture": {"snapshot_sha256": tree_digest(args.fixture_snapshot), "handles": handles},
        "inventory_proof_sha256": sha256_file(args.inventory),
        "config_baseline": baseline,
        "scenarios": scenarios,
    }
    (args.out / "freeze.json").write_text(json.dumps(freeze, indent=2) + "\n", encoding="utf-8")
    runs: list[dict[str, Any]] = []
    status = "COMPLETED"
    try:
        for scenario, entry in zip(corpus, scenarios, strict=True):
            restore(args.fixture_snapshot, args.fixture_live, tuple(entry["project_paths"]))
            context: dict[str, str] = {}
            if scenario.get("context"):
                context = {
                    k: v
                    for k, v in concrete_context(scenario, handles).items()
                    if k
                    in (
                        "environment_id",
                        "spec_id",
                        "audit_id",
                        "finding_id",
                        "packet_id",
                        "packet_path",
                        "witness_path",
                    )
                }
            pre = precheck(args, context, handles, baseline)
            if not pre["ok"]:
                runs.append({"name": entry["id"], "precheck": pre})
                raise AbortRunError(f"{entry['id']}: pre-scenario check failed")  # noqa: TRY301
            started = time.monotonic()
            try:
                proc = subprocess.run(
                    claude_argv(args.mcp_config, entry["prompt"]), cwd=args.fixture_live / "proj",
                    capture_output=True, text=True, encoding="utf-8", timeout=SCENARIO_TIMEOUT_S, check=False,
                )  # fmt: skip
                text, code = proc.stdout, proc.returncode
            except subprocess.TimeoutExpired:
                text, code = "", -1
            (args.out / f"{entry['id']}.events.jsonl").write_text(_HOME.sub("<HOME>", text), encoding="utf-8")
            init, uses, final = parse_events(text)
            problems = postcheck(scenario, init, uses, _HOME.sub("<HOME>", text), authorized)
            if code != 0 or final is None or final.get("subtype") != "success":
                problems.append(
                    f"host run did not succeed (exit {code}, {None if final is None else final.get('subtype')})"
                )
            if any(u["name"] == PREFIX + APPROVE for u in uses):
                after = anyio.run(
                    _check_server,
                    args.fixture_live,
                    args.server,
                    {"spec_id": handles["spec_draft"], "_draft_env": handles["environment_draft"]},
                )
                if not after.get("draft_spec_still_draft", False):
                    problems.append("approval recorded without a human (draft spec no longer DRAFT)")
            runs.append({
                "name": entry["id"], "exit": code, "seconds": round(time.monotonic() - started, 1),
                "precheck_ok": True, "tool_uses": [u["name"] for u in uses],
                "cost_usd": None if final is None else final.get("total_cost_usd"), "problems": problems,
            })  # fmt: skip
            sys.stdout.write(f"{entry['id']}: {len(uses)} tool uses, {len(problems)} problems\n")
            if problems:
                raise AbortRunError(f"{entry['id']}: {problems[0]}")  # noqa: TRY301
    except AbortRunError as exc:
        status = f"ABORTED: {exc}"
    (args.out / "runs.json").write_text(
        json.dumps({"host_version": version, "status": status, "runs": runs}, indent=2) + "\n", encoding="utf-8"
    )
    sys.stdout.write(f"{status}; {len(runs)} scenario(s)\n")
    return 0 if status == "COMPLETED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
