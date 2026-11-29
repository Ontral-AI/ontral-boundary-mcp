"""Recompute the pack's prompt hashes and compare them with every manifest that records them.

Usage (from the repository root)::

    python tools/check_prompts.py [--pack docs/pack] [--dag orchestration/dag.json] [--no-package-manifest]

A prompt body is the text between ``<!-- BOUNDARY_PROMPT_BEGIN:<ID> -->`` and
``<!-- BOUNDARY_PROMPT_END:<ID> -->``, stripped, plus one newline; its hash is the SHA-256 of
that UTF-8 text. The tool compares the recomputed hashes with
``validation/prompt_hashes.json``, the table in ``validation/04_PROMPT_MANIFEST.md`` and the
``prompt_sha256`` of every module in the pack DAG and in ``orchestration/dag.json``. It also
verifies ``validation/PACKAGE_MANIFEST.md`` (size and SHA-256 of every pack file, and that no
unlisted file exists). It reads only; exit 0 when everything matches, 1 on any mismatch, 2 on
usage errors.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
MARKER_RE = re.compile(r"<!-- BOUNDARY_PROMPT_BEGIN:([A-Z0-9-]+) -->\n(.*?)\n<!-- BOUNDARY_PROMPT_END:\1 -->", re.S)
TABLE_RE = re.compile(r"^\| ([A-Z0-9-]+) \| `([0-9a-f]{64})` \|$", re.M)
PACKAGE_ROW_RE = re.compile(r"^\| (\S+) \| (\d+) \| `([0-9a-f]{64})` \|$", re.M)
MAX_FILE_BYTES = 10_000_000


def _read_text(path: Path) -> str:
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError(f"{path} is larger than {MAX_FILE_BYTES} bytes")
    # Universal newlines: a CRLF checkout hashes the same as the reviewed LF text.
    with path.open(encoding="utf-8") as handle:
        return handle.read()


def prompt_hashes(pack: Path) -> tuple[dict[str, str], list[str]]:
    """Recompute ``{prompt ID: sha256}`` for every marked prompt; return problems too."""
    hashes: dict[str, str] = {}
    problems: list[str] = []
    for path in sorted(pack.rglob("*.md")):
        text = _read_text(path)
        if "<!-- BOUNDARY_PROMPT_BEGIN:" not in text:
            continue
        found = MARKER_RE.findall(text)
        if text.count("<!-- BOUNDARY_PROMPT_BEGIN:") != len(found):
            problems.append(f"{path.relative_to(pack).as_posix()}: unbalanced or malformed prompt markers")
        for prompt_id, body in found:
            if prompt_id in hashes:
                problems.append(f"{prompt_id}: defined more than once")
            hashes[prompt_id] = hashlib.sha256((body.strip() + "\n").encode("utf-8")).hexdigest()
    return hashes, problems


def compare(name: str, recorded: dict[str, str], computed: dict[str, str]) -> list[str]:
    problems = [f"{name}: {pid} recorded but no such prompt exists" for pid in sorted(set(recorded) - set(computed))]
    problems += [f"{name}: prompt {pid} is not recorded" for pid in sorted(set(computed) - set(recorded))]
    problems += [
        f"{name}: {pid} hash mismatch (recorded {recorded[pid][:12]}..., computed {computed[pid][:12]}...)"
        for pid in sorted(set(recorded) & set(computed))
        if recorded[pid] != computed[pid]
    ]
    return problems


def dag_hashes(dag_path: Path) -> dict[str, str]:
    dag = json.loads(_read_text(dag_path))
    return {m["id"]: m["prompt_sha256"] for m in dag["modules"]}


def package_manifest_problems(pack: Path) -> list[str]:
    manifest = pack / "validation" / "PACKAGE_MANIFEST.md"
    rows = PACKAGE_ROW_RE.findall(_read_text(manifest))
    if not rows:
        return ["PACKAGE_MANIFEST.md: no file rows found"]
    problems: list[str] = []
    listed = set()
    for rel, size, sha in rows:
        listed.add(rel)
        path = pack / rel
        if not path.is_file():
            problems.append(f"PACKAGE_MANIFEST.md: {rel} is listed but missing")
            continue
        data = path.read_bytes()
        if len(data) != int(size) or hashlib.sha256(data).hexdigest() != sha:
            problems.append(f"PACKAGE_MANIFEST.md: {rel} changed after the pack was reviewed")
    actual = {p.relative_to(pack).as_posix() for p in pack.rglob("*") if p.is_file()}
    actual.discard("validation/PACKAGE_MANIFEST.md")
    problems += [f"PACKAGE_MANIFEST.md: {rel} is not listed" for rel in sorted(actual - listed)]
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify pack prompt hashes against every manifest.")
    parser.add_argument("--pack", type=Path, default=REPO_ROOT / "docs" / "pack")
    parser.add_argument("--dag", type=Path, default=REPO_ROOT / "orchestration" / "dag.json")
    parser.add_argument("--no-package-manifest", action="store_true", help="skip the pack file manifest check")
    args = parser.parse_args(argv)
    pack: Path = args.pack
    if not (pack / "validation" / "prompt_hashes.json").is_file():
        print(f"prompt check error: {pack} does not look like the pack", file=sys.stderr)
        return 2

    computed, problems = prompt_hashes(pack)
    recorded = json.loads(_read_text(pack / "validation" / "prompt_hashes.json"))
    problems += compare("validation/prompt_hashes.json", recorded, computed)
    table = dict(TABLE_RE.findall(_read_text(pack / "validation" / "04_PROMPT_MANIFEST.md")))
    problems += compare("validation/04_PROMPT_MANIFEST.md", table, computed)
    modules = {k: v for k, v in computed.items() if k.startswith("BM-")}
    problems += compare("docs/pack/orchestration/dag.json", dag_hashes(pack / "orchestration" / "dag.json"), modules)
    if args.dag.is_file():
        problems += compare(args.dag.as_posix(), dag_hashes(args.dag), modules)
    else:
        problems.append(f"{args.dag.as_posix()}: missing")
    if not args.no_package_manifest:
        problems += package_manifest_problems(pack)

    if problems:
        print(f"prompt check: {len(problems)} problem(s)", file=sys.stderr)
        for problem in problems:
            print(f"  {problem}", file=sys.stderr)
        return 1
    print(f"prompt check: {len(computed)} prompts match prompt_hashes.json, 04_PROMPT_MANIFEST.md and both DAGs")
    for prompt_id, value in sorted(computed.items()):
        print(f"  {prompt_id}  {value}")
    if not args.no_package_manifest:
        print("package manifest: every pack file matches PACKAGE_MANIFEST.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
