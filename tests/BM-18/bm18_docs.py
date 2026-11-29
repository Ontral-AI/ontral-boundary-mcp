"""Documentation checks for BM-18: documented commands exist, and claims follow recorded results.

* :func:`command_problems` (REL-DOCS-001) extracts every ``boundary ...`` invocation from fenced
  code blocks and inline code spans, walks it through the real ``boundary`` parser, and runs
  ``--help`` for its subcommand in-process (argparse exits before any engine is composed, so no
  state is written). Every ``--option`` the docs show must appear in that help text.
* :func:`claim_problems` (REL-DOCS-002) finds statements that a named MCP host or a transport works,
  and requires a link to the compatibility table or a recorded result, plus a recorded PASS for
  that host. ``docs/CLIENT_COMPATIBILITY.md`` rows are checked field by field against the records
  in ``tests/compat/results/``.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import re
import shlex
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from ontral_boundary.cli.main import build_parser, run

REPO: Final = Path(__file__).resolve().parents[2]
RESULTS_DIR: Final = REPO / "tests" / "compat" / "results"
COMPAT_DOC: Final = "docs/CLIENT_COMPATIBILITY.md"

DOC_FILES: Final = (
    "README.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "CHANGELOG.md",
    "CODE_OF_CONDUCT.md",
    "docs/QUICKSTART.md",
    "docs/MCP_SETUP.md",
    "docs/ARCHITECTURE.md",
    "docs/THREAT_MODEL.md",
    "docs/CLIENT_COMPATIBILITY.md",
    "docs/modules/BM-18.md",
)

_FENCE: Final = re.compile(r"^\s*(```|~~~)")
_CODE_LINE: Final = re.compile(r"^\s*(?:\$\s+)?(boundary\s+[^\s#|].*?)\s*$")
_INLINE: Final = re.compile(r"`(boundary\s+[a-z-][^`]*)`")


@dataclass(frozen=True)
class Invocation:
    """One documented command line and where it was found."""

    file: str
    line: int
    text: str


def doc_paths(repo: Path = REPO) -> list[Path]:
    """The documents BM-18 owns and checks, plus the issue templates."""
    paths = [repo / name for name in DOC_FILES if (repo / name).is_file()]
    templates = repo / ".github" / "ISSUE_TEMPLATE"
    if templates.is_dir():
        paths += sorted(p for p in templates.iterdir() if p.suffix in (".md", ".yml", ".yaml"))
    return paths


def invocations(path: Path, label: str | None = None) -> Iterator[Invocation]:
    """``boundary ...`` command lines in fenced code and inline code spans of one document."""
    name = label or path.name
    in_fence = False
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if _FENCE.match(line):
            in_fence = not in_fence
            continue
        if in_fence:
            match = _CODE_LINE.match(line)
            if match:
                yield Invocation(name, number, match.group(1))
            continue
        for match in _INLINE.finditer(line):
            yield Invocation(name, number, match.group(1))


def _subparsers(parser: argparse.ArgumentParser) -> dict[str, argparse.ArgumentParser]:
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return dict(action.choices)
    return {}


def _options(parser: argparse.ArgumentParser) -> set[str]:
    return {opt for action in parser._actions for opt in action.option_strings}


def resolve(tokens: list[str]) -> tuple[list[str], argparse.ArgumentParser, str | None]:
    """Walk ``tokens`` (without the leading ``boundary``) to the deepest subcommand.

    Returns the subcommand path, its parser and an error message (``None`` when the path is valid).
    """
    parser = build_parser()
    path: list[str] = []
    for token in tokens:
        if token.startswith("-"):
            break
        choices = _subparsers(parser)
        if not choices:
            break
        if token not in choices:
            return path, parser, f"unknown command {' '.join([*path, token])!r}"
        parser = choices[token]
        path.append(token)
    if _subparsers(parser):
        return path, parser, f"incomplete command {' '.join(path)!r}: a subcommand is required"
    if not path:
        return path, parser, "no subcommand"
    return path, parser, None


def help_text(path: list[str]) -> tuple[int, str]:
    """``boundary <path> --help`` run in-process: exit code and output."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = run([*path, "--help"])
    return code, out.getvalue()


def check_invocation(inv: Invocation) -> list[str]:
    """Problems with one documented command line (empty when it exists and its options are real)."""
    where = f"{inv.file}:{inv.line}: {inv.text}"
    try:
        tokens = shlex.split(inv.text.replace("\\", "/"))
    except ValueError as exc:
        return [f"{where}: unparseable ({exc})"]
    if not tokens or tokens[0] != "boundary":
        return [f"{where}: not a boundary command"]
    if tokens[1:] in (["--version"], ["--help"]):
        return []
    path, parser, error = resolve(tokens[1:])
    if error:
        return [f"{where}: {error}"]
    code, text = help_text(path)
    if code != 0:
        return [f"{where}: `boundary {' '.join(path)} --help` exited {code}"]
    problems: list[str] = []
    known = _options(parser)
    for token in tokens[1 + len(path) :]:
        if not token.startswith("--"):
            continue
        option = token.split("=", 1)[0]
        if option not in known or option not in text:
            problems.append(f"{where}: option {option} is not in `boundary {' '.join(path)} --help`")
    return problems


def command_problems(paths: Iterable[Path], repo: Path = REPO) -> tuple[int, list[str]]:
    """``(number of invocations checked, problems)`` for every document in ``paths``."""
    count = 0
    problems: list[str] = []
    for path in paths:
        label = path.relative_to(repo).as_posix() if path.is_relative_to(repo) else path.name
        for inv in invocations(path, label):
            count += 1
            problems += check_invocation(inv)
    return count, problems


# --------------------------------------------------------------------------------------------
# REL-DOCS-002: claims
# --------------------------------------------------------------------------------------------
HOSTS: Final = {
    "Claude Code": "Claude Code",
    "Claude Desktop": "Claude Desktop",
    "Codex": "Codex CLI",
    "Cursor": "Cursor",
    "VS Code": "VS Code",
    "Visual Studio Code": "VS Code",
    "Windsurf": "Windsurf",
    "Zed": "Zed",
    "Cline": "Cline",
    "Goose": "Goose",
    "Gemini CLI": "Gemini CLI",
    "Copilot": "GitHub Copilot",
    "ChatGPT": "ChatGPT",
    "MCP Inspector": "MCP Inspector",
}
_CLAIM: Final = re.compile(
    r"\b(works?|working|tested|supported|supports|compatible|verified|passes|passed|runs with|use it with)\b", re.I
)
_NEGATED: Final = re.compile(r"NOT TESTED|NOT_RUN|NOT RUN|FAILED|BLOCKED|untested|not tested|no recorded", re.I)
_LINKED: Final = re.compile(r"CLIENT_COMPATIBILITY\.md|tests/compat/results/")
_TRANSPORT: Final = re.compile(r"Streamable HTTP|--http\b", re.I)
_SAFE: Final = re.compile(r"\bsafe(ly|ty)?\b", re.I)
_SAFE_OK: Final = re.compile(r"\b(never|not|no|nor|without|isn't|doesn't|cannot)\b|safe-claims|unsafe", re.I)
HOST_CONFIG_LINES: Final = {
    "Claude Code": re.compile(r"\bclaude mcp add\b"),
    "Codex CLI": re.compile(r"\bcodex (mcp|exec)\b|\[mcp_servers"),
}


def load_records(results_dir: Path = RESULTS_DIR) -> list[dict[str, Any]]:
    """Recorded host results (``tests/compat/results/*.json``)."""
    records: list[dict[str, Any]] = []
    if results_dir.is_dir():
        for path in sorted(results_dir.glob("*.json")):
            data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
            data["_file"] = path.name
            records.append(data)
    return records


def passing_hosts(records: list[dict[str, Any]]) -> set[str]:
    return {str(r["host"]) for r in records if r.get("result") == "PASS"}


def _hosts_in(line: str) -> set[str]:
    return {canonical for name, canonical in HOSTS.items() if re.search(rf"\b{re.escape(name)}\b", line)}


def claim_problems(paths: Iterable[Path], records: list[dict[str, Any]], remote_ready: bool = False) -> list[str]:
    """Host, transport, host-config and "safe" claims that recorded evidence does not support."""
    ok_hosts = passing_hosts(records)
    problems: list[str] = []
    for path in paths:
        if path.name == "CLIENT_COMPATIBILITY.md":
            continue  # checked row by row in compat_table_problems
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            where = f"{path.name}:{number}"
            negated = bool(_NEGATED.search(line))
            if _CLAIM.search(line) and not negated:
                for host in sorted(_hosts_in(line)):
                    if host not in ok_hosts:
                        problems.append(f"{where}: claims {host} works without a recorded PASS result: {line.strip()}")
                    elif not _LINKED.search(line):
                        problems.append(f"{where}: {host} claim does not link the recorded result: {line.strip()}")
                if _TRANSPORT.search(line) and not remote_ready:
                    problems.append(f"{where}: transport claim before REMOTE_MODE_READY: {line.strip()}")
            for host, pattern in HOST_CONFIG_LINES.items():
                if pattern.search(line) and host not in ok_hosts and not negated:
                    problems.append(f"{where}: {host} configuration shown without a recorded PASS: {line.strip()}")
            if _SAFE.search(line) and not _SAFE_OK.search(line):
                problems.append(f"{where}: says 'safe' without negation: {line.strip()}")
    return problems


COMPAT_COLUMNS: Final = (
    "host",
    "host version",
    "transport",
    "protocol revision negotiated",
    "tools",
    "structured results",
    "resources",
    "prompts",
    "elicitation approval",
    "tasks",
    "tested on",
    "evidence",
)


def compat_rows(text: str) -> tuple[list[str], list[list[str]]]:
    """Header and rows of the first Markdown table in the compatibility document."""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip().startswith("|")]
    if len(lines) < 2:
        return [], []
    cells = [[c.strip() for c in ln.strip("|").split("|")] for ln in lines]
    return [c.lower() for c in cells[0]], [row for row in cells[2:] if len(row) == len(cells[0])]


def compat_table_problems(text: str, records: list[dict[str, Any]]) -> list[str]:
    """Every row is NOT TESTED / NOT RUN, or matches a recorded result field by field."""
    header, rows = compat_rows(text)
    problems: list[str] = []
    if tuple(header) != COMPAT_COLUMNS:
        problems.append(f"compatibility table columns are {header}, expected {list(COMPAT_COLUMNS)}")
        return problems
    by_file = {r["_file"]: r for r in records}
    listed_files: set[str] = set()
    for row in rows:
        fields = dict(zip(COMPAT_COLUMNS, row, strict=True))
        link = re.search(r"tests/compat/results/([A-Za-z0-9_.-]+\.json)", fields["evidence"])
        if link is None:
            if not _NEGATED.search(" ".join(row)):
                problems.append(f"row {fields['host']!r} has no recorded result and is not marked NOT TESTED")
            continue
        record = by_file.get(link.group(1))
        if record is None:
            problems.append(f"row {fields['host']!r} links a missing record {link.group(1)}")
            continue
        listed_files.add(link.group(1))
        expected = {
            "host": record["host"],
            "host version": record["host_version"],
            "transport": record["transport"],
            "protocol revision negotiated": record["protocol_revision"],
            "tested on": record["date"],
        }
        for column, value in expected.items():
            if fields[column] != str(value):
                problems.append(f"row {fields['host']!r}: {column} is {fields[column]!r}, record says {value!r}")
        for column, value in (record.get("columns") or {}).items():
            if column in fields and fields[column] != str(value):
                problems.append(f"row {fields['host']!r}: {column} is {fields[column]!r}, record says {value!r}")
    for name, record in by_file.items():
        if record.get("result") in ("PASS", "DEGRADED", "FAIL") and name not in listed_files:
            problems.append(f"recorded result {name} has no row in {COMPAT_DOC}")
    return problems
