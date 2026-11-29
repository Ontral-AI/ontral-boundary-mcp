"""Fail when a module branch changes paths outside its owned paths in ``orchestration/dag.json``.

Usage (from the repository root)::

    python tools/check_ownership.py --branch bm-04-adapters --base integration
    python tools/check_ownership.py --base origin/integration --branch HEAD --branch-name "$BRANCH"

The module is inferred from the branch name (``bm-04-...`` -> ``BM-04``) unless ``--module`` is
given. Changed paths are ``git diff --name-only --no-renames <base>...<branch>`` (changes since
the merge base; a rename counts as a deletion plus an addition, and both must be owned).

The DAG is read from the *base* revision, so a branch cannot grant itself paths by editing the
DAG (``orchestration/dag.json`` is owned by BM-00 anyway). When the base has no
``orchestration/dag.json`` yet, the pack copy ``docs/pack/orchestration/dag.json`` at the base
is used. ``--dag FILE`` overrides both (for local experiments only).

Exit codes: 0 every changed path is owned by the module; 1 violations (each offending path is
listed with its owning module, or as unowned); 2 usage or git errors. Git runs with argument
vectors and a timeout; nothing is written.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
DAG_PATHS = ("orchestration/dag.json", "docs/pack/orchestration/dag.json")
GIT_TIMEOUT_S = 60
BRANCH_RE = re.compile(r"(?:^|/)bm-(\d{2})-[A-Za-z0-9._-]+$")


class OwnershipError(Exception):
    """A usage, git or DAG problem (exit code 2)."""


@dataclass(frozen=True)
class Violation:
    path: str
    owners: tuple[str, ...]

    def describe(self) -> str:
        if self.owners:
            return f"{self.path}  (owned by {', '.join(self.owners)})"
        return f"{self.path}  (unowned: no module owns this path)"


def git(repo: Path, *args: str) -> str:
    """Run git with an argument vector; raise ``OwnershipError`` on failure or timeout."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True,
            timeout=GIT_TIMEOUT_S,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise OwnershipError(f"git {args[0]} failed: {type(exc).__name__}") from None
    if proc.returncode != 0:
        message = proc.stderr.decode("utf-8", "replace").strip().splitlines()
        raise OwnershipError(f"git {' '.join(args[:2])} failed: {message[-1] if message else proc.returncode}")
    return proc.stdout.decode("utf-8", "surrogateescape")


def load_dag(repo: Path, base: str, dag_file: Path | None) -> dict[str, Any]:
    """The DAG from ``dag_file`` or from the base revision (see module docstring)."""
    if dag_file is not None:
        data: dict[str, Any] = json.loads(dag_file.read_text(encoding="utf-8"))
        return data
    for candidate in DAG_PATHS:
        try:
            text = git(repo, "show", f"{base}:{candidate}")
        except OwnershipError:
            continue
        loaded: dict[str, Any] = json.loads(text)
        return loaded
    raise OwnershipError(f"no DAG found at {base} (looked for {', '.join(DAG_PATHS)})")


def module_owned_paths(dag: dict[str, Any]) -> dict[str, tuple[str, ...]]:
    modules = dag.get("modules")
    if not isinstance(modules, list) or not modules:
        raise OwnershipError("the DAG has no modules")
    out: dict[str, tuple[str, ...]] = {}
    for module in modules:
        owned = module.get("owned_paths")
        if not isinstance(module.get("id"), str) or not isinstance(owned, list):
            raise OwnershipError("every DAG module needs an id and an owned_paths list")
        out[module["id"]] = tuple(str(p) for p in owned)
    return out


def path_matches(path: str, owned: str) -> bool:
    """``owned`` ending in ``/`` is a directory prefix; anything else must match exactly."""
    if owned.endswith("/"):
        return path.startswith(owned)
    return path == owned


def owners_of(path: str, ownership: dict[str, tuple[str, ...]]) -> tuple[str, ...]:
    return tuple(sorted(m for m, owned in ownership.items() if any(path_matches(path, o) for o in owned)))


def changed_paths(repo: Path, base: str, branch: str) -> list[str]:
    output = git(repo, "diff", "--name-only", "--no-renames", "-z", f"{base}...{branch}", "--")
    return sorted({p for p in output.split("\0") if p})


def infer_module(branch_name: str) -> str:
    match = BRANCH_RE.search(branch_name)
    if match is None:
        raise OwnershipError(f"cannot infer the module from branch name {branch_name!r}; pass --module BM-NN")
    return f"BM-{match.group(1)}"


def check(
    repo: Path, base: str, branch: str, module: str, dag_file: Path | None = None
) -> tuple[list[str], list[Violation]]:
    """Return ``(changed paths, violations)`` for ``module`` on ``branch`` relative to ``base``."""
    ownership = module_owned_paths(load_dag(repo, base, dag_file))
    if module not in ownership:
        raise OwnershipError(f"module {module} is not in the DAG")
    own = ownership[module]
    changed = changed_paths(repo, base, branch)
    violations = [
        Violation(path, owners_of(path, ownership)) for path in changed if not any(path_matches(path, o) for o in own)
    ]
    return changed, violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check that a module branch edits only its owned paths.")
    parser.add_argument("--repo", type=Path, default=REPO_ROOT, help="repository to inspect (default: this checkout)")
    parser.add_argument("--base", default="integration", help="base revision (default: integration)")
    parser.add_argument("--branch", default="HEAD", help="branch or revision to check (default: HEAD)")
    parser.add_argument("--branch-name", help="branch name used to infer the module (default: --branch or HEAD's name)")
    parser.add_argument("--module", help="module ID (default: inferred from the branch name)")
    parser.add_argument("--dag", type=Path, help="read the DAG from this file instead of the base revision")
    args = parser.parse_args(argv)

    try:
        name = args.branch_name or args.branch
        if not args.module and name == "HEAD":
            name = git(args.repo, "rev-parse", "--abbrev-ref", "HEAD").strip()
        module = args.module or infer_module(name)
        changed, violations = check(args.repo, args.base, args.branch, module, args.dag)
    except OwnershipError as exc:
        print(f"ownership check error: {exc}", file=sys.stderr)
        return 2

    if violations:
        print(
            f"ownership violation: {module} on {args.branch} changes {len(violations)} path(s) "
            f"outside its owned paths (base {args.base}):",
            file=sys.stderr,
        )
        for violation in violations:
            print(f"  {violation.describe()}", file=sys.stderr)
        print(
            "File an owner-change request in your docs/modules/<ID>.md instead of editing these paths.", file=sys.stderr
        )
        return 1
    print(f"ownership ok: {module} on {args.branch} changes {len(changed)} path(s), all owned (base {args.base})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
