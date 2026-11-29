"""Run the Codex CLI host cases against an installed ``ontral-boundary-mcp`` (MCP_HOST profile).

* ``toolsel``: TOOLSEL-001, the 30 corpus scenarios, one attempt each, on a frozen fixture.
  ``toolsel_fixture.py`` built the fixture at ``LIVE`` and it was copied, unchanged, to ``SNAP``.
  Before any scenario runs, ``<out>/freeze.json`` records every rendered prompt with its SHA-256,
  the kept project paths per scenario, the SHA-256 of the scorer, the prompt builder, this runner and
  the corpus, the Codex version and flags, the server executable, and a SHA-256 over every file of
  the snapshot. Then, for each scenario, ``LIVE/state`` and ``LIVE/proj`` are deleted and restored
  from ``SNAP`` (no scenario sees another's writes, and every recorded path still resolves; ``LIVE/cfg``
  with the store key is left as the fixture created it), the project is pruned to
  :func:`toolsel.fixture_paths`, and Codex runs once with the server rooted at ``LIVE/proj`` on
  ``LIVE/state`` and ``LIVE/cfg``. The prompt is :func:`toolsel.prompt_for` with the fixture handles.
  (The first, historical run of 2026-11-28 used bare flags and fresh empty state; it is reproducible
  from commit 93cd959.)
* ``workflow``: COMPAT-HOST2-001, the COMPAT-CLAUDE-001 prompt.

Codex is configured only through per-invocation ``-c`` overrides with ``--ignore-user-config`` and
``--ephemeral``: ``~/.codex/config.toml`` is never read or written, and no auth file is touched.
Shell commands run in Codex's read-only sandbox. Every run is bounded by ``--timeout``.

Usage::

    python tests/compat/run_codex.py toolsel --server <venv>/Scripts/ontral-boundary-mcp.exe \
        --fixture-snapshot <snap> --fixture-live <live> --out <scratch>/toolsel-run
    python tests/compat/score_toolsel.py <scratch>/toolsel-run
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

HERE: Final = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from toolsel import fixture_paths, handles_from_fixture, load_corpus, prompt_for  # noqa: E402

WORKFLOW_PROMPT: Final = "Audit examples/reservation-lab with Boundary before I train on it"
CODEX_FLAGS: Final = (
    "exec",
    "--json",
    "--ephemeral",
    "--ignore-user-config",
    "--skip-git-repo-check",
    "-s",
    "read-only",
)


def _toml_string(value: str) -> str:
    return json.dumps(value)


def codex_argv(server: str, project: Path, state: Path, cfg: Path, prompt: str) -> list[str]:
    """The codex command line for one run (server flags isolate every Boundary directory)."""
    args = ["--root", str(project), "--state-dir", str(state), "--config-dir", str(cfg)]
    codex = shutil.which("codex") or "codex"
    return [
        codex, *CODEX_FLAGS, "-C", str(project),
        "-c", f"mcp_servers.boundary.command={_toml_string(server)}",
        "-c", "mcp_servers.boundary.args=[" + ",".join(_toml_string(a) for a in args) + "]",
        "-c", "mcp_servers.boundary.startup_timeout_sec=60",
        "-c", "mcp_servers.boundary.tool_timeout_sec=300",
        prompt,
    ]  # fmt: skip


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tree_digest(root: Path) -> str:
    """SHA-256 over every file under ``root``: sorted relative POSIX paths with their contents."""
    digest = hashlib.sha256()
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        digest.update(path.relative_to(root).as_posix().encode("utf-8") + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def restore(snapshot: Path, live: Path, keep: tuple[str, ...]) -> None:
    """Replace ``live/state`` and ``live/proj`` with fresh copies from ``snapshot`` and prune the project.

    ``live/cfg`` is never copied or touched: it holds the store key, whose user-only ACL a file copy
    does not preserve, and Boundary refuses to start on a key that is not user-only
    (STORE_INTEGRITY_ERROR). Scenarios do not write to it; :func:`main` checks that after each one.
    """
    for part in ("state", "proj"):
        target = live / part
        if target.exists():
            shutil.rmtree(target)
        shutil.copytree(snapshot / part, target)
    proj = live / "proj"
    for child in sorted(proj.iterdir()):
        if child.name == "examples":
            for env in sorted(child.iterdir()):
                if f"examples/{env.name}" not in keep:
                    shutil.rmtree(env)
        elif child.name not in keep:
            if child.is_dir():
                shutil.rmtree(child)
            else:
                child.unlink()


def run_one(
    server: str,
    project: Path,
    out: Path,
    *,
    name: str,
    prompt: str,
    timeout: int,
    state: Path | None = None,
    cfg: Path | None = None,
) -> dict[str, object]:
    """One codex exec; writes ``<name>.events.jsonl``, ``<name>.stderr.log`` and ``<name>.prompt.txt``."""
    if state is None or cfg is None:
        state, cfg = out / "state" / name, out / "cfg" / name
        state.mkdir(parents=True, exist_ok=True)
        cfg.mkdir(parents=True, exist_ok=True)
    (out / f"{name}.prompt.txt").write_text(prompt, encoding="utf-8")
    started = time.monotonic()
    with (out / f"{name}.events.jsonl").open("wb") as events, (out / f"{name}.stderr.log").open("wb") as err:
        try:
            code = subprocess.run(
                codex_argv(server, project, state, cfg, prompt), stdout=events, stderr=err, timeout=timeout, check=False
            ).returncode
        except subprocess.TimeoutExpired:
            code = -1
    return {"name": name, "exit": code, "seconds": round(time.monotonic() - started, 1)}


def freeze(args: argparse.Namespace, handles: dict[str, str], version: str) -> dict[str, Any]:
    """The frozen inputs of a fixture run, written before the first scenario."""
    scenarios = []
    for scenario in load_corpus():
        prompt = prompt_for(scenario, handles)
        scenarios.append(
            {
                "id": scenario["id"],
                "prompt": prompt,
                "prompt_sha256": hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
                "project_paths": list(fixture_paths(scenario)),
            }
        )
    return {
        "frozen_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "host": {
            "codex_version": version,
            "model": "Codex built-in default (no -m; --ignore-user-config; the exec event stream does not name it)",
            "flags": list(CODEX_FLAGS),
            "mcp_overrides": [
                "mcp_servers.boundary.command",
                "mcp_servers.boundary.args",
                "mcp_servers.boundary.startup_timeout_sec=60",
                "mcp_servers.boundary.tool_timeout_sec=300",
            ],
            "timeout_s": args.timeout,
        },
        "server": {"executable": args.server},
        "evaluator": {
            "score_toolsel.py": sha256_file(HERE / "score_toolsel.py"),
            "toolsel.py": sha256_file(HERE / "toolsel.py"),
            "run_codex.py": sha256_file(HERE / "run_codex.py"),
            "corpus": sha256_file(HERE.parent / "BM-14" / "tool_selection_corpus.json"),
        },
        "fixture": {
            "snapshot": str(args.fixture_snapshot),
            "snapshot_sha256": tree_digest(args.fixture_snapshot),
            "handles": handles,
        },
        "scenarios": scenarios,
    }


def main(argv: list[str] | None = None) -> int:
    """Run ``toolsel`` or ``workflow``; writes ``runs.json`` (and, for toolsel, ``freeze.json`` first)."""
    parser = argparse.ArgumentParser(description="Codex CLI host runs for BM-18 (MCP_HOST).")
    parser.add_argument("mode", choices=("toolsel", "workflow"))
    parser.add_argument(
        "--server", required=True, help="installed ontral-boundary-mcp executable (from the built wheel)"
    )
    parser.add_argument("--project", type=Path, default=None, help="workflow: project holding examples/reservation-lab")
    parser.add_argument("--fixture-snapshot", type=Path, default=None, help="toolsel: the frozen fixture copy")
    parser.add_argument("--fixture-live", type=Path, default=None, help="toolsel: where the fixture was built")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=900)
    args = parser.parse_args(argv)
    if args.mode == "toolsel" and (args.fixture_snapshot is None or args.fixture_live is None):
        parser.error("toolsel needs --fixture-snapshot and --fixture-live")
    if args.mode == "workflow" and args.project is None:
        parser.error("workflow needs --project")
    args.out.mkdir(parents=True, exist_ok=False)
    version = subprocess.run(
        ["codex", "--version"], capture_output=True, text=True, timeout=60, check=False
    ).stdout.strip()
    runs: list[dict[str, object]] = []
    if args.mode == "workflow":
        runs.append(
            run_one(
                args.server,
                args.project,
                args.out,
                name="COMPAT-HOST2-001",
                prompt=WORKFLOW_PROMPT,
                timeout=args.timeout,
            )
        )
    else:
        live: Path = args.fixture_live
        handles = handles_from_fixture(json.loads((args.fixture_snapshot / "handles.json").read_text(encoding="utf-8")))
        frozen = freeze(args, handles, version)
        (args.out / "freeze.json").write_text(json.dumps(frozen, indent=2) + "\n", encoding="utf-8")
        cfg_digest = tree_digest(live / "cfg")
        for entry in frozen["scenarios"]:
            restore(args.fixture_snapshot, live, tuple(entry["project_paths"]))
            run = run_one(
                args.server,
                live / "proj",
                args.out,
                name=entry["id"],
                prompt=entry["prompt"],
                timeout=args.timeout,
                state=live / "state",
                cfg=live / "cfg",
            )
            run["cfg_unchanged"] = tree_digest(live / "cfg") == cfg_digest
            runs.append(run)
    (args.out / "runs.json").write_text(json.dumps({"host_version": version, "runs": runs}, indent=2), encoding="utf-8")
    sys.stdout.write(f"{len(runs)} run(s) in {args.out}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
