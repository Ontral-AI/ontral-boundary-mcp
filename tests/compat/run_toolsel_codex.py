"""One command for both Codex CLI cases: probe, COMPAT-HOST2-001, TOOLSEL-001 (30 scenarios), then scoring.

Usage::

    python tests/compat/run_toolsel_codex.py --server <venv>/Scripts/ontral-boundary-mcp.exe \
        --project <scratch>/proj --fixture-snapshot <snap> --fixture-live <live> --out <scratch>/codex-run

Steps, in order, each exactly once:

1. **Probe**: one harmless ``codex exec`` without any MCP server ("Reply with the single word OK."),
   with ``--ignore-user-config --ephemeral``. Only the exit code and whether a turn completed are
   printed; the event stream goes to ``probe.events.jsonl`` and stderr is not echoed. Nothing reads,
   copies or prints an auth file or token. If the probe fails, nothing else runs (exit 3).
2. **COMPAT-HOST2-001**: ``run_codex.py workflow`` (the COMPAT-CLAUDE-001 prompt).
3. **TOOLSEL-001**: ``run_codex.py toolsel`` on the frozen fixture (``toolsel_fixture.py``), one
   attempt per scenario, each on a fresh restore of the snapshot, with no selective re-runs.
4. **Scoring**: ``score_toolsel.py`` on the TOOLSEL run (offline).

Exit status: 0 when TOOLSEL-001 scores PASS, 1 when it scores FAIL, 3 when the probe fails.
The COMPAT-HOST2-001 transcript is judged by a person from ``<out>/workflow``.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Final

HERE: Final = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import run_codex  # noqa: E402
import score_toolsel  # noqa: E402

PROBE_PROMPT: Final = "Reply with the single word OK."
PROBE_TIMEOUT_S: Final = 300


def probe(out: Path) -> bool:
    """True when Codex completes one turn (no MCP server, no user config, nothing persisted)."""
    codex = shutil.which("codex") or "codex"
    argv = [codex, "exec", "--json", "--ephemeral", "--ignore-user-config", "--skip-git-repo-check", "-s", "read-only"]
    events = out / "probe.events.jsonl"
    with events.open("wb") as sink:
        try:
            code = subprocess.run(
                [*argv, PROBE_PROMPT],
                stdout=sink,
                stderr=subprocess.DEVNULL,
                timeout=PROBE_TIMEOUT_S,
                check=False,
                cwd=out,
            ).returncode
        except subprocess.TimeoutExpired:
            code = -1
    completed = False
    for line in events.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            completed = completed or json.loads(line).get("type") == "turn.completed"
        except (ValueError, AttributeError):
            continue
    sys.stdout.write(f"probe: exit {code}, turn completed: {completed}\n")
    return code == 0 and completed


def main(argv: list[str] | None = None) -> int:
    """Probe, run COMPAT-HOST2-001 then TOOLSEL-001 once each, and score TOOLSEL-001."""
    parser = argparse.ArgumentParser(description="Codex CLI: probe, TOOLSEL-001, COMPAT-HOST2-001, scoring.")
    parser.add_argument("--server", required=True, help="installed ontral-boundary-mcp from the built 1.0.0 wheel")
    parser.add_argument(
        "--project", type=Path, required=True, help="workflow: project holding examples/reservation-lab"
    )
    parser.add_argument("--fixture-snapshot", type=Path, required=True, help="TOOLSEL: frozen fixture copy")
    parser.add_argument("--fixture-live", type=Path, required=True, help="TOOLSEL: where the fixture was built")
    parser.add_argument("--out", type=Path, required=True, help="new directory for all run output")
    parser.add_argument("--timeout", type=int, default=900, help="seconds per codex exec")
    args = parser.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=False)
    if not probe(args.out):
        sys.stdout.write("probe failed: Codex CLI cannot complete a turn; no case was run\n")
        return 3
    common = ["--server", args.server, "--timeout", str(args.timeout)]
    run_codex.main(["workflow", *common, "--project", str(args.project), "--out", str(args.out / "workflow")])
    fixture = ["--fixture-snapshot", str(args.fixture_snapshot), "--fixture-live", str(args.fixture_live)]
    run_codex.main(["toolsel", *common, *fixture, "--out", str(args.out / "toolsel")])
    return score_toolsel.main([str(args.out / "toolsel")])


if __name__ == "__main__":
    raise SystemExit(main())
