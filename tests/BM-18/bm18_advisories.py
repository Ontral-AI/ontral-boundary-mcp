"""SDK advisory assessment for a release: the resolved ``mcp`` version against published advisories.

Used by ``test_security_docs.py`` (REL-SECURITY-001) and by the release workflow's pre-publish step::

    python tests/BM-18/bm18_advisories.py --lock uv.lock --assessment tests/BM-18/sdk_advisories.json \
        [--published advisories.json]

``--published`` is the GitHub API listing of the SDK's security advisories (fetched by the
workflow, never by tests). Exit 0 when publication may proceed, 1 when it must be blocked.
A release is blocked when the lock resolves a version other than the assessed one, when a
published advisory is not in the assessment, or when the resolved version is inside an affected
range of an advisory whose feature the release enables.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path
from typing import Any, Final

HERE: Final = Path(__file__).resolve().parent
ASSESSMENT: Final = HERE / "sdk_advisories.json"


def version_key(text: str) -> tuple[int, ...]:
    """A comparable key for ``X.Y.Z`` versions with an optional ``aN``/``bN``/``rcN`` pre-release.

    ``0`` means "from the beginning". A pre-release sorts before its final release.
    """
    match = re.fullmatch(r"(\d+(?:\.\d+)*)(?:(a|b|rc)(\d+))?", text)
    if match is None:
        raise ValueError(f"not a supported version: {text!r}")
    parts = [int(p) for p in match.group(1).split(".")]
    stage = {"a": 0, "b": 1, "rc": 2}.get(match.group(2) or "", 3)
    return (*parts, *([0] * (4 - len(parts))), stage, int(match.group(3) or 0))


def in_range(version: str, ranges: list[dict[str, str]]) -> bool:
    """True when ``version`` lies in any ``[introduced, fixed)`` or ``[introduced, last_affected]`` range."""
    key = version_key(version)
    for item in ranges:
        if version_key(item["introduced"]) > key:
            continue
        if "fixed" in item and key < version_key(item["fixed"]):
            return True
        if "last_affected" in item and key <= version_key(item["last_affected"]):
            return True
    return False


def locked_version(lock_path: Path, package: str = "mcp") -> str:
    lock = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    for entry in lock["package"]:
        if entry["name"] == package:
            return str(entry["version"])
    raise LookupError(f"{package} is not in {lock_path}")


def blockers(assessment: dict[str, Any], resolved: str, published_ids: set[str] | None = None) -> list[str]:
    """Reasons to block publication (empty when it may proceed)."""
    found: list[str] = []
    if assessment["resolved_version"] != resolved:
        found.append(f"uv.lock resolves mcp {resolved}, the assessment covers {assessment['resolved_version']}")
    enabled = assessment["enabled_features"]
    found.extend(
        f"{advisory['id']}: mcp {resolved} is affected and {advisory['feature']} is enabled"
        for advisory in assessment["advisories"]
        if in_range(resolved, advisory["affected"]) and enabled.get(advisory["feature"], True)
    )
    if published_ids is not None:
        missing = sorted(published_ids - {a["id"] for a in assessment["advisories"]})
        if missing:
            found.append(f"published advisories not assessed: {', '.join(missing)}")
    return found


def published_from_api(path: Path) -> set[str]:
    """Advisory IDs from a GitHub ``security-advisories`` API listing (``ghsa_id`` fields)."""
    data = json.loads(path.read_text(encoding="utf-8"))
    return {str(item["ghsa_id"]) for item in data if item.get("state", "published") == "published"}


def main(argv: list[str] | None = None) -> int:
    """Pre-publish gate; prints one line per blocker."""
    parser = argparse.ArgumentParser(description="Block publication on unassessed or applicable SDK advisories.")
    parser.add_argument("--lock", type=Path, default=HERE.parents[1] / "uv.lock")
    parser.add_argument("--assessment", type=Path, default=ASSESSMENT)
    parser.add_argument("--published", type=Path, default=None)
    args = parser.parse_args(argv)
    assessment = json.loads(args.assessment.read_text(encoding="utf-8"))
    resolved = locked_version(args.lock)
    published = published_from_api(args.published) if args.published else None
    problems = blockers(assessment, resolved, published)
    if published is None:
        problems.append("no live advisory listing given (--published); publication needs one")
    sys.stdout.write(f"mcp resolved in uv.lock: {resolved}\n")
    sys.stdout.write("\n".join(problems or ["no blocking advisory"]) + "\n")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
