"""Print the modules whose dependencies are merged into the integration branch.

Usage (from the repository root)::

    python tools/ready_set.py [--branch integration] [--dag orchestration/dag.json]

A module counts as merged when a commit subject on the branch starts with ``<ID>:`` (for
example ``BM-04: Harbor adapter``), starts with ``Merge <ID>``, contains ``[<ID>]``, or is a
merge of its branch (``Merge branch 'bm-04-...'``). This is deliberately simple: the DAG is
small and humans start the sessions. Git runs with an argument vector and a timeout; nothing
is written. Exit 0 on success, 2 on git or DAG errors.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
GIT_TIMEOUT_S = 60
MAX_LOG_LINES = 100_000


def commit_subjects(repo: Path, branch: str) -> list[str]:
    proc = subprocess.run(
        ["git", "-C", str(repo), "log", f"--max-count={MAX_LOG_LINES}", "--format=%s", branch, "--"],
        capture_output=True,
        timeout=GIT_TIMEOUT_S,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.decode("utf-8", "replace").strip() or "git log failed")
    return proc.stdout.decode("utf-8", "replace").splitlines()


def merged_ids(subjects: list[str], ids: list[str]) -> set[str]:
    done: set[str] = set()
    for module_id in ids:
        number = module_id.split("-", 1)[1]
        branch_merge = re.compile(rf"^Merge branch '(?:[^']*/)?bm-{re.escape(number)}-")
        for line in subjects:
            if (
                line.startswith(f"{module_id}:")
                or line.startswith(f"Merge {module_id}")
                or f"[{module_id}]" in line
                or branch_merge.match(line)
            ):
                done.add(module_id)
                break
    return done


def ready_modules(dag: dict[str, Any], done: set[str]) -> list[dict[str, Any]]:
    modules: list[dict[str, Any]] = dag["modules"]
    ready = [m for m in modules if m["id"] not in done and all(d in done for d in m["dependencies"])]
    return sorted(ready, key=lambda m: (-int(m["effort_points"]), m["id"]))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="List modules whose dependencies are merged.")
    parser.add_argument("--repo", type=Path, default=REPO_ROOT)
    parser.add_argument("--branch", default="integration")
    parser.add_argument("--dag", type=Path, default=REPO_ROOT / "orchestration" / "dag.json")
    args = parser.parse_args(argv)
    try:
        dag = json.loads(args.dag.read_text(encoding="utf-8"))
        ids = [m["id"] for m in dag["modules"]]
        done = merged_ids(commit_subjects(args.repo, args.branch), ids)
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f"ready set error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    print(f"merged: {len(done)}/{len(ids)}" + (f" ({', '.join(sorted(done))})" if done else ""))
    for module in ready_modules(dag, done):
        details = f"effort {module['effort_points']}, prompt {module['prompt_file']}"
        print(f"READY  {module['id']}  {module['name']}  ({details})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
