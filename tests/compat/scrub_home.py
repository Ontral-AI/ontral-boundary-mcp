"""Count or replace the local home path (``%USERPROFILE%``) in evidence files; prints counts only.

Every form of ``<drive>:\\Users\\<account>`` is matched case-insensitively: backslashes (also JSON
escaped and doubled), forward slashes, MSYS ``/c/Users/<account>`` and the ``\\\\?\\`` prefix.
``--scrub`` replaces each occurrence with ``<HOME>``, inside plain files, ``.gz`` streams and
``.tar.gz`` archives (rebuilt). Wheels and sdists of the release are never rewritten (their bytes
are the published artifacts); they are counted and reported. Usage::

    python -I tests/compat/scrub_home.py [--scrub] --account NAME PATH [PATH ...]
"""

from __future__ import annotations

import argparse
import gzip
import io
import json
import re
import sys
import tarfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

ARTIFACT_SUFFIXES: Final = (".whl",)


def pattern(account: str) -> re.Pattern[bytes]:
    sep = rb"(?:\\\\|\\|/)+"
    name = re.escape(account.encode("utf-8"))
    return re.compile(
        rb"(?i)(?:\\\\\?\\\\|\\\\\?\\|//\?/)?(?:[a-z]:|/[a-z])" + sep + rb"users" + sep + name + rb"(?![a-z0-9_])"
    )


@dataclass
class Report:
    """Occurrence counts (never content)."""

    hits: int = 0
    files: list[str] = field(default_factory=list)
    artifact_hits: int = 0
    artifact_files: list[str] = field(default_factory=list)


def _release_sdist(path: Path) -> bool:
    return path.name.endswith(".tar.gz") and path.name.startswith("ontral_boundary_mcp-")


def process(path: Path, pat: re.Pattern[bytes], scrub: bool, report: Report) -> None:
    data = path.read_bytes()
    if path.name.endswith(ARTIFACT_SUFFIXES) or _release_sdist(path):
        inner = 0
        if _release_sdist(path):
            with tarfile.open(path) as tar:
                for m in tar.getmembers():
                    if m.isfile():
                        handle = tar.extractfile(m)
                        inner += len(pat.findall(handle.read() if handle else b""))
        report.artifact_hits += inner
        if inner:
            report.artifact_files.append(path.name)
        return
    if path.name.endswith(".tar.gz"):
        members: list[tuple[str, bytes]] = []
        hits = 0
        with tarfile.open(path) as tar:
            for m in tar.getmembers():
                if m.isfile():
                    handle = tar.extractfile(m)
                    body = handle.read() if handle else b""
                    hits += len(pat.findall(body))
                    members.append((m.name, pat.sub(b"<HOME>", body) if scrub else body))
        if hits and scrub:
            buffer = io.BytesIO()
            with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
                for name, body in members:
                    info = tarfile.TarInfo(name)
                    info.size = len(body)
                    tar.addfile(info, io.BytesIO(body))
            path.write_bytes(buffer.getvalue())
    elif path.name.endswith(".gz"):
        body = gzip.decompress(data)
        hits = len(pat.findall(body))
        if hits and scrub:
            path.write_bytes(gzip.compress(pat.sub(b"<HOME>", body)))
    else:
        hits = len(pat.findall(data))
        if hits and scrub:
            path.write_bytes(pat.sub(b"<HOME>", data))
    if hits:
        report.hits += hits
        report.files.append(path.name)


def main(argv: list[str] | None = None) -> int:
    """Scan (or scrub) and print a count summary; exit 1 when any non-artifact occurrence remains."""
    parser = argparse.ArgumentParser(description="Count or scrub the local home path in evidence.")
    parser.add_argument("--scrub", action="store_true")
    parser.add_argument("--account", required=True)
    parser.add_argument("paths", nargs="+", type=Path)
    args = parser.parse_args(argv)
    pat = pattern(args.account)
    report = Report()
    for root in args.paths:
        files = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.is_file())
        for path in files:
            if ".git" in path.parts or ".venv" in path.parts:
                continue
            process(path, pat, args.scrub, report)
    summary = {
        "hits": report.hits,
        "files": len(report.files),
        "artifact_hits": report.artifact_hits,
        "artifact_files": report.artifact_files,
        "file_names": sorted(set(report.files))[:60],
    }
    sys.stdout.write(json.dumps(summary, indent=1) + "\n")
    return 1 if report.hits else 0


if __name__ == "__main__":
    raise SystemExit(main())
