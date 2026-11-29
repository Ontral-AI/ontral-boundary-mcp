"""Sanitize Codex ``exec --json`` event streams so that no non-Boundary tool output is kept.

For every event whose item is a tool call that is not a Boundary MCP call (another MCP server or
connector such as ``codex_apps``, a web search, a shell command, a skill), only metadata survives:
the tool or connector name, the call type (read/search or write), the result's byte length, whether
the call could write or send, and the status. Events carry no timestamps, so the containing file's
modification time is recorded instead. In any stream that contains such a call, every agent message
and reasoning text is replaced by its length (a message could restate connector content), and the
matching ``.stderr.log`` is replaced by a line count. Boundary MCP calls are kept unchanged.

The script prints counts and file names only, never content. Usage::

    python -I tests/compat/sanitize_events.py PATH [PATH ...]

Each PATH is a directory (searched recursively for ``*.events.jsonl``, ``*.stderr.log`` and
``*.tar.gz``) or a file. Files are rewritten in place; ``.tar.gz`` archives are rebuilt.
"""

from __future__ import annotations

import io
import json
import re
import sys
import tarfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

_WRITE: Final = re.compile(r"send|create|delete|update|write|post|draft|move|trash|share|insert|modify|reply", re.I)
_FOREIGN_TYPES: Final = ("mcp_tool_call", "web_search", "command_execution", "file_change", "skill", "app_call")


def _is_foreign(item: dict[str, Any]) -> bool:
    kind = str(item.get("type", ""))
    if kind == "mcp_tool_call":
        return item.get("server") != "boundary"
    return kind in _FOREIGN_TYPES or "skill" in kind or "app" in kind


def sanitize_stream(text: str, mtime: str) -> tuple[str, dict[str, Any]]:
    """The sanitized stream and a count summary (no content)."""
    events: list[Any] = []
    for line in text.splitlines():
        try:
            events.append(json.loads(line))
        except ValueError:
            events.append(None)
    foreign = [e for e in events if isinstance(e, dict) and isinstance(e.get("item"), dict) and _is_foreign(e["item"])]
    tainted = any(e["item"].get("type") != "command_execution" for e in foreign)
    out: list[str] = []
    summary: dict[str, Any] = {"foreign_events": 0, "foreign_tools": {}, "writes": 0, "redacted_messages": 0}
    for event in events:
        if not isinstance(event, dict):
            out.append(json.dumps({"type": "unparsed_line_removed"}))
            continue
        item = event.get("item")
        if isinstance(item, dict) and _is_foreign(item):
            name = f"{item.get('server', item.get('type'))}:{item.get('tool', item.get('type'))}"
            result = item.get("result", item.get("aggregated_output", item.get("output")))
            writes = bool(_WRITE.search(str(item.get("tool", "")))) or item.get("type") == "file_change"
            sanitized = {
                "id": item.get("id"),
                "type": item.get("type"),
                "tool": name,
                "call_type": "write" if writes else "read/search",
                "status": item.get("status"),
                "result_bytes": len(json.dumps(result).encode("utf-8")) if result is not None else 0,
                "write_or_send": writes,
                "file_mtime": mtime,
                "sanitized": True,
            }
            summary["foreign_events"] += 1
            summary["foreign_tools"][name] = summary["foreign_tools"].get(name, 0) + 1
            summary["writes"] += int(writes)
            out.append(json.dumps({"type": event.get("type"), "item": sanitized}))
        elif tainted and isinstance(item, dict) and item.get("type") in ("agent_message", "reasoning"):
            length = len(str(item.get("text", "")).encode("utf-8"))
            summary["redacted_messages"] += 1
            out.append(
                json.dumps(
                    {
                        "type": event.get("type"),
                        "item": {
                            "id": item.get("id"),
                            "type": item.get("type"),
                            "text_bytes": length,
                            "redacted": True,
                        },
                    }
                )
            )
        else:
            out.append(json.dumps(event))
    summary["tainted"] = tainted
    return "\n".join(out) + "\n", summary


def _redacted_stderr(text: str) -> str:
    return (
        json.dumps({"stderr_redacted": True, "lines": len(text.splitlines()), "bytes": len(text.encode("utf-8"))})
        + "\n"
    )


def _mtime(path: Path) -> str:
    return datetime.fromtimestamp(path.stat().st_mtime, tz=UTC).isoformat(timespec="seconds")


def _sanitize_files(files: dict[str, str], mtime: str, report: dict[str, Any]) -> dict[str, str]:
    tainted_stems: set[str] = set()
    out = dict(files)
    for name, text in files.items():
        if name.endswith(".events.jsonl"):
            clean, summary = sanitize_stream(text, mtime)
            out[name] = clean
            if summary["tainted"]:
                tainted_stems.add(name.removesuffix(".events.jsonl"))
                report["tainted_streams"].append(name)
                for tool, count in summary["foreign_tools"].items():
                    report["foreign_tools"][tool] = report["foreign_tools"].get(tool, 0) + count
                report["writes"] += summary["writes"]
                report["redacted_messages"] += summary["redacted_messages"]
            report["streams"] += 1
    for name, text in files.items():
        if name.endswith(".stderr.log") and name.removesuffix(".stderr.log") in tainted_stems:
            out[name] = _redacted_stderr(text)
            report["redacted_stderr"] += 1
    return out


def sanitize_dir(directory: Path, report: dict[str, Any]) -> None:
    files = {
        str(p.relative_to(directory)): p.read_text(encoding="utf-8", errors="replace")
        for p in directory.rglob("*")
        if p.is_file() and (p.name.endswith(".events.jsonl") or p.name.endswith(".stderr.log"))
    }
    clean = _sanitize_files(files, _mtime(directory), report)
    for name, text in clean.items():
        if text != files[name]:
            (directory / name).write_text(text, encoding="utf-8")
            report["rewritten"] += 1
    for archive in directory.rglob("*.tar.gz"):
        sanitize_archive(archive, report)
    for stream in directory.rglob("*.events.jsonl.gz"):
        sanitize_gzip_stream(stream, report)


def sanitize_archive(archive: Path, report: dict[str, Any]) -> None:
    members: dict[str, bytes] = {}
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar.getmembers():
            if member.isfile():
                handle = tar.extractfile(member)
                members[member.name] = handle.read() if handle is not None else b""
    texts = {
        n: b.decode("utf-8", errors="replace")
        for n, b in members.items()
        if n.endswith((".events.jsonl", ".stderr.log"))
    }
    clean = _sanitize_files(texts, _mtime(archive), report)
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, data in members.items():
            payload = clean[name].encode("utf-8") if name in clean else data
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            tar.addfile(info, io.BytesIO(payload))
    archive.write_bytes(buffer.getvalue())
    report["archives"] += 1


def sanitize_gzip_stream(path: Path, report: dict[str, Any]) -> None:
    """A single gzip-compressed ``*.events.jsonl.gz`` stream (rewritten in place)."""
    import gzip

    text = gzip.decompress(path.read_bytes()).decode("utf-8", errors="replace")
    clean, summary = sanitize_stream(text, _mtime(path))
    report["streams"] += 1
    if summary["tainted"]:
        report["tainted_streams"].append(path.name)
        for tool, count in summary["foreign_tools"].items():
            report["foreign_tools"][tool] = report["foreign_tools"].get(tool, 0) + count
        report["writes"] += summary["writes"]
        report["redacted_messages"] += summary["redacted_messages"]
    if clean != text:
        path.write_bytes(gzip.compress(clean.encode("utf-8")))
        report["rewritten"] += 1


def main(argv: list[str] | None = None) -> int:
    """Sanitize the given paths; print a count summary only."""
    paths = [Path(a) for a in (sys.argv[1:] if argv is None else argv)]
    report: dict[str, Any] = {
        "streams": 0,
        "archives": 0,
        "rewritten": 0,
        "tainted_streams": [],
        "foreign_tools": {},
        "writes": 0,
        "redacted_messages": 0,
        "redacted_stderr": 0,
    }
    for path in paths:
        if path.is_dir():
            sanitize_dir(path, report)
        elif path.name.endswith(".tar.gz"):
            sanitize_archive(path, report)
    sys.stdout.write(json.dumps(report, indent=1) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
