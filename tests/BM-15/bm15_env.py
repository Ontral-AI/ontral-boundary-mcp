"""Shared BM-15 test helpers: sibling directory layouts, CLI runners and a TTY stand-in.

A layout keeps the approved root, the state directory and the user config directory (which also
holds the store key) as siblings, so the key is never inside a root or the state directory.
Nothing here starts Docker: in-process runs point the docker lookup at an empty directory, and
subprocess runs get a ``PATH`` with no docker on it (unmarked tests must not need Docker).
"""

from __future__ import annotations

import contextlib
import functools
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tomllib
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

REPO: Final = Path(__file__).resolve().parents[2]
LAB_V18: Final = REPO / "examples" / "reservation-lab"
LAB_V19: Final = REPO / "examples" / "reservation-lab-repaired"
SCHEMAS: Final = REPO / "schemas"
CLI_CODE: Final = "from ontral_boundary.cli.main import main; main()"
STDIO_CODE: Final = "from ontral_boundary.cli.main import serve_stdio_main; serve_stdio_main()"
SUBPROCESS_TIMEOUT_S: Final = 300.0


@dataclass(frozen=True)
class Layout:
    """``base/{r,s,k}``: approved root, state directory, user config directory (and key home)."""

    base: Path
    root: Path
    state: Path
    config: Path
    empty_bin: Path

    def flags(self) -> list[str]:
        return ["--root", str(self.root), "--state-dir", str(self.state), "--config-dir", str(self.config)]

    def env_dir(self, name: str = "lab") -> Path:
        return self.root / name

    def write_config(self, text: str) -> Path:
        self.config.mkdir(parents=True, exist_ok=True)
        path = self.config / "config.toml"
        path.write_text(text, encoding="utf-8", newline="\n")
        return path

    def settings(self, **overrides: Any) -> Any:
        from ontral_boundary.app.compose import AppSettings

        values: dict[str, Any] = {
            "roots": (str(self.root),),
            "state_dir": str(self.state),
            "config_dir": str(self.config),
            "docker_search_path": "",
        }
        values.update(overrides)
        return AppSettings(**values)


def make_layout(base: Path, *labs: tuple[str, Path]) -> Layout:
    """A fresh layout under ``base`` with each ``(name, source)`` lab copied into the root."""
    layout = Layout(base=base, root=base / "r", state=base / "s", config=base / "k", empty_bin=base / "nobin")
    layout.root.mkdir(parents=True)
    layout.config.mkdir()
    layout.empty_bin.mkdir()
    for name, source in labs or (("lab", LAB_V18),):
        shutil.copytree(source, layout.root / name)
    return layout


def child_env(layout: Layout, extra: Mapping[str, str] | None = None) -> dict[str, str]:
    """The parent's environment with ``PATH`` replaced by an empty directory (no docker) and no BOUNDARY_*."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("BOUNDARY_")}
    env["PATH"] = str(layout.empty_bin)
    env["NO_COLOR"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    if extra:
        env.update(extra)
    return env


def python_flags() -> list[str]:
    """Isolated child flags: ``-I -B`` plus the parent's bytecode prefix (no bytecode written elsewhere)."""
    flags = ["-I", "-B"]
    if sys.pycache_prefix:
        flags += ["-X", f"pycache_prefix={sys.pycache_prefix}"]
    return flags


def run_cli(
    layout: Layout,
    *argv: str,
    stdin: bytes | None = b"",
    env: Mapping[str, str] | None = None,
    timeout_s: float = SUBPROCESS_TIMEOUT_S,
) -> subprocess.CompletedProcess[bytes]:
    """``boundary *argv`` as a real subprocess (cwd: the layout base; stdin from a pipe)."""
    return subprocess.run(
        [sys.executable, *python_flags(), "-c", CLI_CODE, *argv],
        input=stdin,
        capture_output=True,
        cwd=layout.base,
        env=child_env(layout, env),
        timeout=timeout_s,
        check=False,
    )


@dataclass
class InProcess:
    code: int
    stdout: str
    stderr: str

    def json(self) -> Any:
        return json.loads(self.stdout)


def run_inproc(argv: Sequence[str]) -> InProcess:
    """``boundary *argv`` in this process (``ontral_boundary.cli.main.run``) with captured streams."""
    from ontral_boundary.cli.main import run

    out, err = io.StringIO(), io.StringIO()
    code = run(list(argv), stdout=out, stderr=err)
    return InProcess(code=code, stdout=out.getvalue(), stderr=err.getvalue())


@contextlib.contextmanager
def no_docker_on_path(layout: Layout) -> Iterator[None]:
    """Point ``PATH`` at an empty directory for in-process CLI runs (BM-05 finds no docker)."""
    saved = os.environ.get("PATH")
    os.environ["PATH"] = str(layout.empty_bin)
    try:
        yield
    finally:
        if saved is None:
            os.environ.pop("PATH", None)
        else:
            os.environ["PATH"] = saved


class FakeTTY(io.StringIO):
    """A text stream that reports a terminal (``isatty``), for the in-process approval prompt."""

    def isatty(self) -> bool:
        return True


def approve_all(engine: Any, ctx: Any, spec_id: str) -> Any:
    """Approve every requirement through the CLI's TTY prompt with the right digest prefix typed."""
    from ontral_boundary.cli.approve import digest_prefix, run_approval

    request = engine.spec_approval_request(spec_id, None, ctx)
    stdin = FakeTTY(digest_prefix(request.binding_digest) + "\n")
    stdout = FakeTTY()
    code, result = run_approval(engine, ctx, spec_id, None, stdin=stdin, stdout=stdout, stderr=io.StringIO())
    assert code == 0, stdout.getvalue()
    assert result is not None
    assert result.status == "APPROVED", result
    assert request.text in stdout.getvalue(), "the exact approval text must be shown"
    return result


HIDDEN_SOURCES: Final = (REPO / "examples", REPO / "benchmarks" / "integrity-v0" / "envs")
"""Where the environments BM-15's tests audit live (Reservation Lab v18/v19, BM-17's integrity-v0)."""
INLINE_KEY: Final = "content_inline"
REDACTED_INLINE_KEY: Final = "content_inline_redacted"
MAX_HIDDEN_FILE_BYTES: Final = 1024 * 1024


def _declared_hidden(root: Path) -> tuple[str, ...]:
    try:
        spec = tomllib.loads((root / "boundary.spec.toml").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ()
    isolation = spec.get("isolation")
    paths = isolation.get("hidden_paths", ()) if isinstance(isolation, dict) else ()
    return tuple(p for p in paths if isinstance(p, str))


def hidden_files(root: Path) -> list[tuple[str, bytes]]:
    """``(path, bytes)`` of each file of ``root`` that BM-13 treats as hidden evaluation material.

    BM-13's rule (``evidence.source.TreeHiddenMaterial``): the identity class is one of
    ``HIDDEN_CLASSES`` (grader, tests, oracle, reference solution; BM-06's Harbor classification),
    or the path is listed in the spec's ``isolation.hidden_paths`` (a trailing ``/`` names a directory).
    """
    from ontral_boundary.adapters.harbor.components import classify
    from ontral_boundary.evidence.source import HIDDEN_CLASSES

    declared = _declared_hidden(root)
    found: list[tuple[str, bytes]] = []
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        listed = any(rel == d or (d.endswith("/") and rel.startswith(d)) for d in declared)
        if not listed and classify(rel) not in HIDDEN_CLASSES:
            continue
        data = path.read_bytes()
        if len(data) <= MAX_HIDDEN_FILE_BYTES:
            found.append((rel, data))
    return found


@functools.cache
def hidden_texts() -> tuple[str, ...]:
    """The text of every hidden file of every environment under :data:`HIDDEN_SOURCES` (longest first)."""
    from ontral_boundary.contracts.redaction import MIN_HIDDEN_CHARS

    texts: set[str] = set()
    for base in HIDDEN_SOURCES:
        for task in sorted(base.rglob("task.toml")):
            for _rel, data in hidden_files(task.parent):
                try:
                    text = data.decode("utf-8")
                except UnicodeDecodeError:
                    continue
                for candidate in (text, text.strip()):
                    if len(candidate) >= MIN_HIDDEN_CHARS:
                        texts.add(candidate)
    return tuple(sorted(texts, key=lambda s: (-len(s), s)))


def _inline_digest(value: Any) -> dict[str, Any]:
    raw = value if isinstance(value, bytes) else str(value).encode("utf-8")
    return {"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}


def _without_inline(value: Any, depth: int = 0) -> Any:
    """``value`` with every ``content_inline`` replaced by its SHA-256 and size (never the content)."""
    if depth > 64:
        raise ValueError("evidence nesting too deep")
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if key == INLINE_KEY:
                out[REDACTED_INLINE_KEY] = None if item is None else _inline_digest(item)
            else:
                out[str(key)] = _without_inline(item, depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [_without_inline(item, depth + 1) for item in value]
    return value


def redact_evidence(data: Any, hidden: Sequence[str] | None = None) -> Any:
    """Evidence data with no inline recipe content and no hidden material (review round 5 finding 1).

    1. Every ``content_inline`` (BM-09 recipe steps; reference-prefixed recipes copy the reference
       solution inline) becomes ``content_inline_redacted``: its SHA-256 and size.
    2. BM-00's ``contracts.redaction``: values under secret-looking keys become ``[REDACTED]``,
       credentials in text are masked, and every hidden text (``hidden``, by default
       :func:`hidden_texts`) is replaced by its ``[HIDDEN:sha256:...]`` marker.

    A string that holds a JSON document is redacted as that document and dumped again.
    """
    from ontral_boundary.contracts.redaction import redact_mapping, redact_text

    texts = hidden_texts() if hidden is None else tuple(hidden)
    if isinstance(data, str):
        try:
            parsed = json.loads(data)
        except ValueError:
            return redact_text(data, texts).text
        if not isinstance(parsed, (dict, list)):
            return redact_text(data, texts).text
        return json.dumps(redact_evidence(parsed, texts), indent=2, sort_keys=True)
    plain = json.loads(json.dumps(_without_inline(data), default=str))
    redacted, _paths = redact_mapping({"evidence": plain}, texts)
    return redacted["evidence"]


def evidence_leaks(text: str, hidden: Sequence[str] | None = None) -> list[str]:
    """What a written evidence text still carries that it must not (empty when clean)."""
    texts = hidden_texts() if hidden is None else tuple(hidden)
    leaks = [f'"{INLINE_KEY}"'] if f'"{INLINE_KEY}"' in text else []
    leaks.extend(
        f"hidden:{hashlib.sha256(h.encode()).hexdigest()[:12]}"
        for h in texts
        if h in text or json.dumps(h)[1:-1] in text  # raw, or as it reads inside a JSON string
    )
    return leaks


def write_evidence(evidence_dir: Path | None, name: str, data: Any) -> None:
    """Write an evidence artifact under ``<evidence-dir>/BM-15/`` (no-op without the option).

    Everything is passed through :func:`redact_evidence` first. If the text still carries inline
    content or hidden material, the artifact is withheld (a short note names the leak kinds by
    digest) instead of being written: fail closed, never a leak.
    """
    if evidence_dir is None:
        return
    target = evidence_dir / "BM-15" / name
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        redacted = redact_evidence(data)
        text = redacted if isinstance(redacted, str) else json.dumps(redacted, indent=2, sort_keys=True, default=str)
        leaks = evidence_leaks(text)
    except ValueError as exc:
        text, leaks = "", [f"redaction failed: {type(exc).__name__}"]
    if leaks:
        text = json.dumps({"withheld": name, "leaks": leaks}, indent=2, sort_keys=True)
    target.write_text(text + ("" if text.endswith("\n") else "\n"), encoding="utf-8", newline="\n")


def utc_now() -> datetime:
    return datetime.now(UTC)


__all__ = [
    "CLI_CODE",
    "LAB_V18",
    "LAB_V19",
    "REPO",
    "SCHEMAS",
    "STDIO_CODE",
    "FakeTTY",
    "InProcess",
    "Layout",
    "approve_all",
    "child_env",
    "evidence_leaks",
    "hidden_files",
    "hidden_texts",
    "make_layout",
    "no_docker_on_path",
    "python_flags",
    "redact_evidence",
    "run_cli",
    "run_inproc",
    "utc_now",
    "write_evidence",
]
