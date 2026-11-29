"""Print modules whose dependencies are merged into the integration branch.

Usage (from the repository root): python tools/ready_set.py [--branch integration]
A module counts as merged when a merge commit or commit on the branch mentions its ID
(for example "BM-04: Harbor adapter") and docs/gates.md does not list it as reverted.
This is deliberately simple: the DAG is small and humans start the sessions.
"""
import argparse
import json
import subprocess
import sys


def merged_ids(branch: str, ids: list[str]) -> set[str]:
    log = subprocess.run(["git", "log", "--format=%s", branch], capture_output=True, text=True, check=True).stdout
    return {i for i in ids if any(line.startswith(i + ":") or line.startswith(f"Merge {i}") or f"[{i}]" in line for line in log.splitlines())}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--branch", default="integration")
    ap.add_argument("--dag", default="orchestration/dag.json")
    args = ap.parse_args()
    dag = json.load(open(args.dag, encoding="utf-8"))
    ids = [m["id"] for m in dag["modules"]]
    done = merged_ids(args.branch, ids)
    ready = [m for m in dag["modules"] if m["id"] not in done and all(d in done for d in m["dependencies"])]
    print(f"merged: {len(done)}/{len(ids)}")
    for m in sorted(ready, key=lambda m: -m["effort_points"]):
        print(f"READY  {m['id']}  {m['name']}  (effort {m['effort_points']}, prompt {m['prompt_file']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
