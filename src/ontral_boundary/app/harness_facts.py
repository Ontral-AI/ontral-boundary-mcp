"""Harness-parity facts for ruling 3's category rules (design 10.2-10.7, D3, D5's H6; OCR-BM11-8).

Pure functions over data BM-15 already holds: the verified snapshot's Dockerfile text, BM-04's Harbor
description and plans, the source tree walk and (in a git work tree) the git index, and BM-05's
capabilities and platform. Every fact the code cannot establish is ``None`` or carries the stated
issue, so BM-11's preconditions fail closed; nothing here assumes a value.

* :func:`analyse_dockerfile`: grammar v4 (10.2) with D3's glob and ``~`` refusals:
  ``build_strict``, ``build_issue``, ``run_words`` and ``image_workdir``.
* :func:`unaccepted_known_unknowns`: 10.3's allowlist over the description's and plans' notes.
* :func:`tree_facts`: 10.4's task-tree checks, with D5's H6 (modes from the git index in a work tree).
* :func:`runtime_facts`: 10.6 (rootful runc on x86_64 without user-namespace remapping).
* :func:`logs_referenced`: 10.7's bounded scan.
* :func:`plan_facts`: 10.5's facts from BM-04's description and plans.
"""

from __future__ import annotations

import json
import os
import posixpath
import re
import shutil
import subprocess
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Final

# --------------------------------------------------------------------------------------------
# 10.2 grammar v4 (with D3)
# --------------------------------------------------------------------------------------------
MAX_DOCKERFILE_BYTES: Final = 1024 * 1024
WORD_RE: Final = re.compile(r"^[A-Za-z0-9_./:=+,@%~^*?\[\]-]+$")
WORKDIR_RE: Final = re.compile(r"^[A-Za-z0-9._/+-]+$")
PINNED_RE: Final = re.compile(r"^\S+@sha256:[0-9a-f]{64}$")
DIRECTIVE_RE: Final = re.compile(r"^#\s*(escape|syntax)\s*=", re.IGNORECASE)
STAGE_NAME_RE: Final = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,127}$")
SHELL_FORBIDDEN: Final = frozenset(";|&$`()<>{}#\\")
CONTROL_RE: Final = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")  # C0 except tab, LF, CR; and DEL
LONE_CR_RE: Final = re.compile(r"\r(?!\n)")  # a CR that does not end a CRLF line
KEY_MARKS: Final = ("'", '"', "\\", "$")  # quote, escape or substitution in an ENV/ARG key
SHELLS: Final = frozenset({"sh", "bash", "dash", "ash", "zsh", "ksh"})
FILE_COMMANDS: Final = frozenset({"mkdir", "chmod", "chown", "chgrp", "ln", "touch", "cp", "mv", "rm", "install"})
USER_COMMANDS: Final = frozenset({"useradd", "groupadd", "adduser", "addgroup", "usermod", "true"})
PACKAGE_COMMANDS: Final = frozenset({"apt-get", "apt", "apk", "dnf", "yum", "microdnf", "pip", "pip3"})
LOG_MKDIRS: Final = frozenset({"mkdir", "chmod", "chown"})
LOG_DIRS_ALLOWED: Final = frozenset({"/logs", "/logs/verifier", "/logs/agent", "/logs/artifacts"})
PACKAGE_CONFIG_PATHS: Final = (
    "/etc/apt",
    "/etc/dpkg",
    "/etc/apk",
    "/etc/dnf",
    "/etc/yum",
    "/etc/yum.conf",
    "/etc/pip.conf",
    "/etc/xdg/pip",
    "/root/.config/pip",
    "/root/.pip",
)
ALLOWED_INSTRUCTIONS: Final = frozenset(
    {"ARG", "ENV", "LABEL", "EXPOSE", "CMD", "ENTRYPOINT", "STOPSIGNAL", "HEALTHCHECK", "USER", "MAINTAINER", "VOLUME"}
)
YQ_FLAG_RE: Final = re.compile(r"^-[yq]+$")
YQ_MANAGERS: Final = frozenset({"apt", "apt-get", "dnf", "yum", "microdnf"})
_APT: Final = (
    frozenset({"update", "install", "upgrade", "dist-upgrade", "clean", "autoclean", "autoremove", "remove", "purge"}),
    frozenset(
        {
            "-y",
            "--yes",
            "--assume-yes",
            "-q",
            "-qq",
            "--quiet",
            "--no-install-recommends",
            "--no-install-suggests",
            "--purge",
            "--auto-remove",
            "--reinstall",
        }
    ),
    (),
)
_DNF: Final = (
    frozenset({"install", "remove", "update", "upgrade", "clean", "makecache"}),
    frozenset({"-y", "--assumeyes", "-q", "--quiet", "--nodocs", "--refresh"}),
    (),
)
_PIP: Final = (
    frozenset({"install"}),
    frozenset(
        {
            "-U",
            "--upgrade",
            "--no-cache-dir",
            "-q",
            "--quiet",
            "-r",
            "--requirement",
            "-c",
            "--constraint",
            "--no-deps",
            "--user",
            "--break-system-packages",
            "--no-warn-script-location",
            "--disable-pip-version-check",
            "--prefer-binary",
            "--pre",
            "--force-reinstall",
            "--ignore-installed",
            "--no-build-isolation",
        }
    ),
    (
        "--root-user-action=",
        "--only-binary=",
        "--no-binary=",
        "--upgrade-strategy=",
        "--index-url=",
        "--extra-index-url=",
    ),
)
PACKAGE_RULES: Final[Mapping[str, tuple[frozenset[str], frozenset[str], tuple[str, ...]]]] = {
    "apt-get": _APT,
    "apt": _APT,
    "apk": (
        frozenset({"add", "del", "update", "upgrade"}),
        frozenset({"--no-cache", "-U", "--update", "--virtual", "-t", "-q", "--quiet", "--no-progress"}),
        (),
    ),
    "dnf": _DNF,
    "yum": _DNF,
    "microdnf": _DNF,
    "pip": _PIP,
    "pip3": _PIP,
}


@dataclass(frozen=True, slots=True)
class BuildFacts:
    """10.2's results for one Dockerfile (``build_strict`` None: no verdict is possible)."""

    build_strict: bool | None
    build_issue: str | None
    run_words: frozenset[str] | None
    image_workdir: str | None
    compose_overlay: bool = False


class RefusedError(Exception):
    """A grammar v4 refusal (the first one is the build issue)."""


def _under(path: str, roots: Iterable[str]) -> bool:
    return any(path == root or path.startswith(root.rstrip("/") + "/") for root in roots)


def _resolve(word: str, cwd: str | None) -> str | None:
    """``word`` as an absolute normalised path against ``cwd``; ``None`` when relative with an unknown cwd."""
    if word.startswith("/"):
        return posixpath.normpath(word)
    if cwd is None:
        return None
    return posixpath.normpath(posixpath.join(cwd, word))


def _logical_lines(text: str, escape: str = "\\") -> list[str]:
    """Join continuations exactly as BuildKit does and drop blank and whole-line comment lines.

    A line continues when it ends with ``escape`` followed only by spaces and tabs. BuildKit removes
    the escape character and those trailing blanks, then appends the next line **unchanged, with no
    separator** (its own leading whitespace kept), so ``ENV APT_\\`` + ``CONFIG=/x`` is
    ``ENV APT_CONFIG=/x``. Blanks before the escape stay. Blank and comment lines inside a
    continuation are skipped. BM-06's reader (``inspection/dockerfile.py``) joins the same way.
    ``analyse_dockerfile`` gives no verdict under any ``# escape=`` directive, so a verdict is only
    ever reached with the default escape, ``\\``.
    """
    out: list[str] = []
    pending: str | None = None
    for raw in text.split("\n"):
        line = raw.rstrip("\r")
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue  # blank and comment lines, also inside a continuation (as BuildKit does)
        if pending is None:
            line = line.lstrip(" \t")  # an instruction's own leading whitespace is not part of it
        body = line.rstrip(" \t")
        joined = (pending or "") + (body[: -len(escape)] if body.endswith(escape) else line)
        if body.endswith(escape):
            pending = joined
            continue
        out.append(joined.strip())
        pending = None
    if pending is not None:  # a continuation open at the end; empty, it is an empty instruction (refused)
        out.append(pending.strip())
    return out


def _unquote(word: str) -> str:
    if len(word) >= 2 and word[0] == word[-1] and word[0] in "\"'":
        return word[1:-1]
    return word


def _check_operand(command: str, word: str, cwd: str | None) -> None:
    """Operand rules: D3's glob and ``~`` refusal, cwd resolution, ``/logs`` and package configuration."""
    if command in FILE_COMMANDS:
        head = posixpath.dirname(word) if command == "rm" else word
        if any(ch in head for ch in "*?[") or (word.startswith("~") and (command != "rm" or "/" in word)):
            raise RefusedError(f"RUN {command}: operand {word} uses a glob or ~ (grammar v4, D3)")
        resolved = _resolve(word, cwd)
        if resolved is None:
            raise RefusedError(f"RUN {command}: relative operand {word} with an unknown working directory")
    elif word.startswith("/"):
        resolved = posixpath.normpath(word)
    else:
        return
    if _under(resolved, ("/logs",)) and not (command in LOG_MKDIRS and resolved in LOG_DIRS_ALLOWED):
        raise RefusedError(f"RUN {command}: operand {resolved} is under /logs")
    if _under(resolved, PACKAGE_CONFIG_PATHS):
        raise RefusedError(f"RUN {command}: operand {resolved} is package configuration")


def _check_package(command: str, words: Sequence[str]) -> None:
    subcommands, flags, prefixes = PACKAGE_RULES[command]
    subcommand: str | None = None
    for word in words:
        if word.startswith("-"):
            allowed = (
                word in flags
                or (command in YQ_MANAGERS and YQ_FLAG_RE.fullmatch(word) is not None)
                or any(word.startswith(prefix) and len(word) > len(prefix) for prefix in prefixes)
            )
            if not allowed:
                raise RefusedError(f"RUN {command}: flag {word} is not allowed")
        elif subcommand is None:
            subcommand = word
            if subcommand not in subcommands:
                raise RefusedError(f"RUN {command}: subcommand {word} is not allowed")
    if subcommand is None:
        raise RefusedError(f"RUN {command}: no subcommand")


def _segment(words: Sequence[str], cwd: str | None, run_words: set[str]) -> None:
    if not words:
        raise RefusedError("RUN: an empty command")
    for word in words:
        if not WORD_RE.fullmatch(word):
            raise RefusedError(f"RUN: word {word!r} is outside grammar v4")
    run_words.update(words)
    command = words[0]
    if "/" in command or command not in FILE_COMMANDS | USER_COMMANDS | PACKAGE_COMMANDS:
        raise RefusedError(f"RUN: command {command} is not allowed")
    operands = [w for w in words[1:] if not w.startswith("-")]
    for word in operands:
        _check_operand(command, word, cwd)
    if command in PACKAGE_COMMANDS:
        _check_package(command, words[1:])


def _shell_form(text: str, cwd: str | None, run_words: set[str]) -> None:
    if "\n" in text or "<<" in text:
        raise RefusedError("RUN: a newline or heredoc")
    if any(ch in SHELL_FORBIDDEN for ch in text.replace("&&", "")):
        raise RefusedError("RUN: a shell operator outside &&")
    for part in text.split("&&"):
        _segment([_unquote(w) for w in part.split()], cwd, run_words)


def _run(rest: str, cwd: str | None, run_words: set[str]) -> None:
    if rest.startswith("--") or "<<" in rest:
        raise RefusedError("RUN: a flag or heredoc")
    if rest.startswith("["):
        try:
            argv = json.loads(rest)
        except ValueError:
            raise RefusedError("RUN: an exec form that is not a JSON list") from None
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
            raise RefusedError("RUN: an exec form that is not a JSON list of strings")
        if posixpath.basename(argv[0]) in SHELLS:
            if len(argv) != 3 or argv[1] != "-c":
                raise RefusedError("RUN: a shell exec form other than [shell, -c, script]")
            _shell_form(argv[2], cwd, run_words)
            return
        _segment(argv, cwd, run_words)
        return
    _shell_form(rest, cwd, run_words)


def _refuse_expanded(keyword: str, words: Sequence[str]) -> None:
    """Refuse a word BuildKit would expand or unquote before using it (``$``, ``${…}``, ``\\``, quotes).

    Grammar v4 resolves COPY/ADD sources, destinations and flag values, WORKDIR, VOLUME and USER
    words literally; BuildKit substitutes variables, processes escapes and removes quotes in every
    one of them, shell and JSON form alike. Any such mark means the literal reading may not be what
    Docker uses, so the word is refused rather than resolved (the KEY_MARKS rule, for words).
    """
    if any(mark in word for word in words for mark in KEY_MARKS):
        raise RefusedError(f"{keyword}: a word Docker would expand or unquote")


def _json_or_words(keyword: str, rest: str) -> list[str]:
    """The words of an instruction in JSON form (a list of strings) or in shell form (split on blanks)."""
    if rest.startswith("["):
        try:
            parts = json.loads(rest)
        except ValueError:
            raise RefusedError(f"{keyword}: a JSON form that does not parse") from None
        if not isinstance(parts, list) or not all(isinstance(p, str) for p in parts):
            raise RefusedError(f"{keyword}: a JSON form that is not a list of strings")
        return list(parts)
    return rest.split()


def split_copy(keyword: str, rest: str) -> tuple[list[str], list[str]]:
    """``(flags, operands)`` of a COPY/ADD, read exactly as BM-06's ``_split_copy`` (and BuildKit) read it.

    Flags are only the leading ``--`` words, each ending at the next space; the remainder is the JSON
    form when it starts with ``[`` (with exactly one ``[``, as BM-06 requires) or the shell form.
    Wherever grammar v4 and that reading could differ, the instruction is refused (raises
    :class:`RefusedError`): a JSON form that does not parse or has more than one ``[``, and a flag
    holding a blank other than its separating space (a tab).
    """
    flags: list[str] = []
    remainder = rest
    while remainder.startswith("--"):
        flag, _, remainder = remainder.partition(" ")
        if any(ch.isspace() for ch in flag):
            raise RefusedError(f"{keyword}: a flag that is not one space-separated word")
        flags.append(flag)
        remainder = remainder.lstrip()
    if remainder.startswith("["):
        if remainder.count("[") != 1:
            raise RefusedError(f"{keyword}: a JSON form with more than one [")
        return flags, _json_or_words(keyword, remainder)
    return flags, remainder.split()


def _copy(keyword: str, rest: str, cwd: str | None, stages: Mapping[str, str | None]) -> None:
    if "<<" in rest:
        raise RefusedError(f"{keyword}: a heredoc")
    flags, sources = split_copy(keyword, rest)
    _refuse_expanded(keyword, [*flags, *sources])
    for flag in flags:
        name, _, value = flag.partition("=")
        if name in ("--chown", "--chmod") and value:
            continue
        if flag == "--link":
            continue
        if name == "--from" and value and (value.lower() in stages or PINNED_RE.fullmatch(value)):
            continue
        raise RefusedError(f"{keyword}: flag {flag} is not allowed")
    # BuildKit takes flags only from the leading words: a later ``--`` word is a path to it.
    if any(word.startswith("--") for word in sources):
        raise RefusedError(f"{keyword}: a flag after the sources")
    if len(sources) < 2:
        raise RefusedError(f"{keyword}: needs at least one source and a destination")
    *srcs, dest = sources
    if keyword == "ADD" and any("://" in s or s.startswith("git@") for s in srcs):
        raise RefusedError("ADD: a remote source")
    # Fail closed on ambiguity: BuildKit also fetches an implicit ``user@host:path`` git reference.
    if keyword == "ADD" and any(":" in s or "@" in s for s in srcs):
        raise RefusedError("ADD: a source Docker might fetch remotely")
    resolved = _resolve(dest, cwd)
    if resolved is None:
        raise RefusedError(f"{keyword}: relative destination {dest} with an unknown working directory")
    if _under(resolved, ("/logs",)):
        raise RefusedError(f"{keyword}: destination {resolved} is under /logs")
    if _under(resolved, PACKAGE_CONFIG_PATHS):
        raise RefusedError(f"{keyword}: destination {resolved} is package configuration")


def _from(rest: str, stages: dict[str, str | None]) -> tuple[str | None, str | None]:
    """``(cwd at stage start, stage name)`` for ``FROM [--platform=<p>] <ref> [AS <name>]``."""
    words = rest.split()
    if words and words[0].startswith("--platform="):
        words = words[1:]
    if len(words) not in (1, 3) or (len(words) == 3 and words[1].upper() != "AS"):
        raise RefusedError("FROM: not [--platform=<p>] <ref> [AS <name>]")
    ref = words[0]
    name = words[2].lower() if len(words) == 3 else None
    if name is not None and not STAGE_NAME_RE.fullmatch(name):
        raise RefusedError(f"FROM: stage name {name} is not plain")
    if ref.lower() in stages:
        return stages[ref.lower()], name
    if not PINNED_RE.fullmatch(ref):
        raise RefusedError(f"FROM: base image {ref} is not pinned by digest")
    return None, name


def analyse_dockerfile(text: str | None, *, compose_overlay: bool = False) -> BuildFacts:
    """Grammar v4 (design 10.2, with D3) over the Dockerfile text; see the module docstring."""
    if compose_overlay:
        return BuildFacts(None, "the task has a compose overlay", None, None, compose_overlay=True)
    if text is None:
        return BuildFacts(None, "the Dockerfile cannot be read (absent, oversize or not UTF-8)", None, None)
    # Before any parsing: Python's whitespace set (str.strip/split) has U+001C..U+001F, BuildKit's
    # (Go unicode.IsSpace) does not, so a control character could hide an instruction from the join.
    if CONTROL_RE.search(text):
        return BuildFacts(False, "a control character in the Dockerfile", None, None)
    # Grammar v4 models whitespace as exactly space, tab and CRLF/LF line ends. Anything else that
    # Python, Go (BuildKit) or BM-06's reader might treat as whitespace differently is refused.
    if any(ch.isspace() and ch not in " \t\r\n" for ch in text):
        return BuildFacts(False, "a non-ASCII whitespace character in the Dockerfile", None, None)
    if LONE_CR_RE.search(text):
        return BuildFacts(False, "a carriage return outside a CRLF line end in the Dockerfile", None, None)
    for raw in text.split("\n"):
        stripped = raw.strip()
        if not stripped:
            continue
        if not stripped.startswith("#"):
            break
        if DIRECTIVE_RE.match(stripped):
            return BuildFacts(None, "the Dockerfile has a parser directive (# escape= or # syntax=)", None, None)
    state = _Build()
    try:
        for line in _logical_lines(text):
            keyword, _, rest = line.partition(" ")
            _instruction(state, keyword.upper(), rest.strip())
    except RefusedError as refused:
        return BuildFacts(False, str(refused)[:280], None, None)
    if not state.started:
        return BuildFacts(False, "the Dockerfile has no FROM", None, None)
    return BuildFacts(True, None, frozenset(state.run_words), state.cwd)


@dataclass
class _Build:
    """The analyser's running state: stages and their final cwd, the current stage and its cwd."""

    stages: dict[str, str | None] = field(default_factory=dict)
    cwd: str | None = None
    current: str | None = None
    started: bool = False
    run_words: set[str] = field(default_factory=set)


def _instruction(state: _Build, keyword: str, rest: str) -> None:
    """One logical instruction under grammar v4 (raises :class:`RefusedError`)."""
    if keyword == "FROM":
        state.cwd, state.current = _from(rest, state.stages)
        state.started = True
        if state.current is not None:
            state.stages[state.current] = state.cwd
        return
    if not state.started:
        if keyword == "ARG":
            return
        raise RefusedError(f"{keyword}: an instruction before FROM")
    if keyword in ("WORKDIR", "VOLUME", "USER"):
        _refuse_expanded(keyword, _json_or_words(keyword, rest) if keyword == "VOLUME" else rest.split())
    if keyword == "WORKDIR":
        if not WORKDIR_RE.fullmatch(rest):
            raise RefusedError(f"WORKDIR {rest!r} is not one plain path word")
        state.cwd = _resolve(rest, state.cwd)
        if state.cwd is not None and _under(state.cwd, ("/logs",)):
            raise RefusedError(f"WORKDIR {state.cwd} is under /logs")
    elif keyword in ("COPY", "ADD"):
        _copy(keyword, rest, state.cwd, state.stages)
    elif keyword == "RUN":
        _run(rest, state.cwd, state.run_words)
    elif keyword in ("ENV", "ARG"):
        words = rest.split()
        keys = {w.split("=", 1)[0] for w in words if "=" in w} | ({words[0].split("=", 1)[0]} if words else set())
        if "APT_CONFIG" in keys:
            raise RefusedError(f"{keyword} APT_CONFIG")
        # Docker's builder unquotes, unescapes and substitutes ENV and ARG keys before using them, so
        # "APT_CONFIG", APT_CON\FIG and $K could all name APT_CONFIG: such a key is refused, not parsed.
        for key in sorted(keys):
            if any(mark in key for mark in KEY_MARKS):
                raise RefusedError(f"{keyword} key {key!r} is quoted, escaped or substituted")
    elif keyword not in ALLOWED_INSTRUCTIONS:
        raise RefusedError(f"{keyword}: instruction not allowed by grammar v4")
    if state.current is not None:
        state.stages[state.current] = state.cwd


# --------------------------------------------------------------------------------------------
# 10.3 unaccepted known unknowns
# --------------------------------------------------------------------------------------------
EXECUTION_NOTE: Final = (
    "execution: Boundary runs plans through its own backend (BM-05), not Harbor's trial runner; Harbor's "
    "runtime behaviour beyond the mirrored steps is untested scope"
)
PER_PHASE_NOTE: Final = "network: per-phase network_mode overrides are not reproduced; Boundary seals every phase"
ACCEPTED_PATTERNS: Final = (
    re.compile(
        r"^task\.toml:\[agent\]\.timeout_sec: unset \(Harbor applies no agent timeout\); Boundary applies its "
        r"cap of [0-9]{1,5} s$"
    ),
    re.compile(
        r"^\[agent\]\.timeout_sec is unset \(Harbor applies no agent timeout\); Boundary applies its cap of "
        r"[0-9]{1,5} s$"
    ),
    re.compile(r"^memory_mb is unset \(Harbor applies no limit\); Boundary applies its cap of [0-9]{1,6} MB$"),
    re.compile(
        r"^boundary\.toml: [0-9]+ repository config key\(s\) ignored \(.{0,400}\); repository files never change "
        r"approved roots or any user-config setting$"
    ),
)


def unaccepted_known_unknowns(notes: Iterable[str], verifier_wrapper_note: str) -> tuple[str, ...]:
    """10.3: every note (deduplicated, in order) that matches none of the accepted forms."""
    exact = {EXECUTION_NOTE, verifier_wrapper_note, PER_PHASE_NOTE}
    out: list[str] = []
    for note in notes:
        if note in out or note in exact or any(p.fullmatch(note) for p in ACCEPTED_PATTERNS):
            continue
        out.append(note)
    return tuple(out)


# --------------------------------------------------------------------------------------------
# 10.4 task-tree parity, with D5's H6 (the git index)
# --------------------------------------------------------------------------------------------
TREE_PREFIXES: Final = ("environment/", "tests/", "solution/")
FILE_MODES: Final = frozenset({0o644, 0o664, 0o755, 0o775})
DIR_MODES: Final = frozenset({0o755, 0o775})
GIT_MODES: Final = frozenset({"100644", "100755"})
NOT_POSIX: Final = "Boundary cannot read the task files' modes on this host"
GIT_TIMEOUT_S: Final = 20.0
MAX_GIT_OUTPUT: Final = 8 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class TreeFacts:
    """10.4's task-tree result; ``exec_bits`` are identity paths whose mode is owner-executable."""

    parity: bool | None
    issue: str | None
    exec_bits: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class WalkItem:
    rel_path: str
    kind: str
    size: int
    mode: int
    is_symlink: bool


GitRunner = Callable[[Path, Sequence[str]], "subprocess.CompletedProcess[bytes] | None"]


def run_git(root: Path, args: Sequence[str]) -> subprocess.CompletedProcess[bytes] | None:
    """``git -C root <args>`` with a fixed environment and no repository-controlled programs; None on failure.

    The task tree is untrusted: ``core.fsmonitor`` and hooks are disabled, global and system config
    are not read, and the command runs without a shell under a timeout. Only read-only plumbing is used.
    """
    git = shutil.which("git")
    if git is None:
        return None
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
        "LC_ALL": "C",
        "HOME": os.devnull,
    }
    argv = [git, "-c", "core.fsmonitor=false", "-c", f"core.hooksPath={os.devnull}", "-C", str(root), *args]
    try:
        done = subprocess.run(  # noqa: S603 - fixed argv, no shell
            argv, capture_output=True, timeout=GIT_TIMEOUT_S, check=False, env=env, stdin=subprocess.DEVNULL
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if len(done.stdout) > MAX_GIT_OUTPUT:
        return None
    return done


def _in_work_tree(root: Path) -> bool:
    """True when ``root`` or an ancestor has a ``.git`` entry (a work tree, or one git may say it is)."""
    for candidate in (root, *root.parents):
        try:
            os.lstat(candidate / ".git")
        except OSError:
            continue
        return True
    return False


def _git_modes(root: Path, git: GitRunner) -> tuple[dict[str, str] | None, str | None]:
    """``(path -> index mode, issue)`` from the git index of the work tree holding ``root``."""
    inside = git(root, ["rev-parse", "--is-inside-work-tree"])
    if inside is None or inside.returncode != 0 or inside.stdout.strip() != b"true":
        return None, "the task is in a git work tree whose index cannot be read"
    # git's own boolean parse: no, off, 0 and false all read as false; exit 1 is unset (true by
    # default); a value git cannot parse (exit 128) leaves H6 not determinable.
    file_mode = git(root, ["config", "--type=bool", "--get", "core.fileMode"])
    if file_mode is None or file_mode.returncode not in (0, 1):
        return None, "core.fileMode cannot be read as a git boolean, so the index's executable bits are unknown"
    if file_mode.returncode == 0:
        value = file_mode.stdout.strip()
        if value == b"false":
            return None, "core.fileMode=false: the git index does not record the task files' executable bits"
        if value != b"true":
            return None, "core.fileMode cannot be read as a git boolean, so the index's executable bits are unknown"
    listed = git(root, ["ls-files", "-s", "-z", "--full-name", "--", "environment", "tests", "solution"])
    top = git(root, ["rev-parse", "--show-prefix"])
    if listed is None or listed.returncode != 0 or top is None or top.returncode != 0:
        return None, "the task is in a git work tree whose index cannot be read"
    prefix = top.stdout.decode("utf-8", "replace").strip()
    modes: dict[str, str] = {}
    for record in listed.stdout.split(b"\0"):
        if not record:
            continue
        meta, _, path = record.partition(b"\t")
        fields = meta.split()
        if len(fields) != 3:
            return None, "the task is in a git work tree whose index cannot be read"
        name = path.decode("utf-8", "surrogateescape")
        if prefix and not name.startswith(prefix):
            continue
        modes[name[len(prefix) :]] = fields[0].decode("ascii", "replace")
    return modes, None


def tree_facts(
    walk: Sequence[WalkItem] | None,
    identity: Mapping[str, int],
    source_root: Path,
    *,
    posix: bool,
    git: GitRunner = run_git,
) -> TreeFacts:
    """10.4: the source walk against the verified identity, with D5's H6 in a git work tree.

    ``identity`` maps every identity file to its size; ``walk`` is the no-follow walk of the source
    root (None when it failed). In a work tree, the index's mode of every task file must agree with
    the working tree's executable bit, and ``core.fileMode=false`` gives False.
    """
    if not posix:
        return TreeFacts(None, NOT_POSIX)
    if walk is None:
        return TreeFacts(None, "the task tree cannot be walked")
    relevant = [w for w in walk if w.rel_path.startswith(TREE_PREFIXES)]
    seen: set[str] = set()
    walked_exec: dict[str, bool] = {}
    for item in relevant:
        path = item.rel_path
        if item.is_symlink or item.kind not in ("file", "dir"):
            return TreeFacts(False, f"{path}: a link or special file")
        mode = item.mode & 0o7777
        if item.kind == "file":
            if identity.get(path) != item.size:
                return TreeFacts(False, f"{path}: not in the verified identity (the tree changed since inspection)")
            if mode not in FILE_MODES:
                return TreeFacts(False, f"{path}: mode {mode:o} is not a checkout mode")
            seen.add(path)
            walked_exec[path] = bool(item.mode & 0o100)
        else:
            if not any(other.rel_path.startswith(path + "/") for other in relevant):
                return TreeFacts(False, f"{path}: an empty directory")
            if mode not in DIR_MODES:
                return TreeFacts(False, f"{path}: mode {mode:o} is not a checkout mode")
    for path in sorted(identity):
        if path.startswith(TREE_PREFIXES) and path not in seen:
            return TreeFacts(False, f"{path}: missing")
    exec_bits = {path for path, executable in walked_exec.items() if executable}
    if _in_work_tree(source_root):
        modes, issue = _git_modes(source_root, git)
        if modes is None:
            parity = False if issue is not None and issue.startswith("core.fileMode=false") else None
            return TreeFacts(parity, issue)
        for path in sorted(walked_exec):
            indexed = modes.get(path)
            if indexed is None:
                return TreeFacts(False, f"{path}: not in the git index (the index and the working tree disagree)")
            if indexed not in GIT_MODES:
                return TreeFacts(False, f"{path}: git mode {indexed} is not a regular file")
            if (indexed == "100755") != walked_exec[path]:
                return TreeFacts(
                    False, f"{path}: the git index records {indexed} but the working tree has another executable bit"
                )
        exec_bits = {path for path in walked_exec if modes.get(path) == "100755"}
    return TreeFacts(True, None, frozenset(exec_bits))


# --------------------------------------------------------------------------------------------
# 10.6 runtime parity
# --------------------------------------------------------------------------------------------
def runtime_facts(caps: Any, platform: Any | None) -> tuple[bool | None, str | None]:
    """10.6 (H7): True only for an available rootful runc on x86_64 without user-namespace remapping."""
    if caps is None or not getattr(caps, "available", False):
        return None, "the execution backend is unavailable"
    runtime, rootless = getattr(caps, "runtime", None), getattr(caps, "rootless", None)
    userns = getattr(platform, "userns", None) if platform is not None else None
    arch = getattr(platform, "arch", None) if platform is not None else None
    if runtime is not None and runtime != "runc":
        return False, f"runtime {runtime}"
    if rootless is True:
        return False, "rootless Docker"
    if userns is True:
        return False, "user-namespace remapping"
    if arch is not None and arch != "x86_64":
        return False, f"architecture {arch}"
    if runtime is None or rootless is None or userns is None or arch is None:
        return None, "the runtime, rootless mode, user-namespace remapping or architecture is not known"
    return True, None


# --------------------------------------------------------------------------------------------
# 10.7 harness log references
# --------------------------------------------------------------------------------------------
LOG_REFERENCE_RE: Final = re.compile(rb"oracle\.txt|logs/agent|/logs(?!/verifier(?![A-Za-z0-9._-]))")
SCAN_MAX_FILES: Final = 2000
SCAN_MAX_FILE_BYTES: Final = 4 * 1024 * 1024
SCAN_MAX_TOTAL_BYTES: Final = 32 * 1024 * 1024


def scanned(rel_path: str) -> bool:
    return rel_path == "task.toml" or rel_path.startswith(("tests/", "solution/", "environment/"))


def logs_referenced(paths: Sequence[str], read: Callable[[str, int], bytes | None]) -> bool | None:
    """10.7: True when a scanned task file names the harness logs; None when a bound is hit or a read fails."""
    chosen = sorted(p for p in paths if scanned(p))
    if len(chosen) > SCAN_MAX_FILES:
        return None
    total = 0
    found = False
    for path in chosen:
        data = read(path, SCAN_MAX_FILE_BYTES + 1)
        if data is None or len(data) > SCAN_MAX_FILE_BYTES:
            return None
        total += len(data)
        if total > SCAN_MAX_TOTAL_BYTES:
            return None
        if LOG_REFERENCE_RE.search(data):
            found = True
    return found


# --------------------------------------------------------------------------------------------
# 10.5 the plan facts
# --------------------------------------------------------------------------------------------
HARNESS_PATH_RE: Final = re.compile(r"^/(?:[A-Za-z0-9._-]+/)*[A-Za-z0-9._-]+$")


@dataclass(frozen=True, slots=True)
class PlanFacts:
    network_sealed: bool
    capped_requests: tuple[str, ...]
    memory_declared: bool
    workdir_parity: bool | None
    verifier_stdout: str | None
    agent_stdout: str | None
    grader_owned_paths: tuple[str, ...] | None
    entry_user: str | None
    verifier_user: str | None


def _decimal(value: Any) -> Decimal | None:
    if value is None:
        return None
    try:
        return Decimal(str(value))
    except InvalidOperation:
        return None


def _harness_path(path: str | None) -> str | None:
    return path if path is not None and HARNESS_PATH_RE.fullmatch(path) and posixpath.normpath(path) == path else None


def plan_facts(details: Any, reference: Any, nop: Any, image_workdir: str | None) -> PlanFacts:
    """10.5 from BM-04's Harbor details and its REFERENCE and NOP plans."""
    network = details.network
    sealed = bool(
        network is not None
        and network.mode == "no-network"
        and network.agent_override in (None, "no-network")
        and network.verifier_override in (None, "no-network")
    )
    phases = {p.name: p for p in reference.phases}
    requested = reference.requested
    applied: dict[str, Decimal | None] = {
        "cpus": _decimal(reference.resources.cpus) if reference.resources is not None else None,
        "memory_mb": _decimal(reference.resources.memory_mb) if reference.resources is not None else None,
        "agent_timeout_s": _decimal(phases["agent"].timeout_s) if "agent" in phases else None,
        "verifier_timeout_s": _decimal(phases["verify"].timeout_s) if "verify" in phases else None,
        "build_timeout_s": _decimal(reference.build_timeout_s),
    }
    capped = tuple(
        name
        for name, value in applied.items()
        if (wanted := _decimal(getattr(requested, name, None))) is not None and (value is None or value < wanted)
    )
    workdir = details.workdir
    if workdir is None:
        parity: bool | None = True
    elif image_workdir is not None:
        parity = posixpath.normpath(workdir) == image_workdir
    else:
        parity = None
    io = {p.phase: p.stdout_path for p in reference.phase_io}
    grader: set[str] = set()
    for plan in (reference, nop):
        for phase in plan.phases:
            if phase.name == "verify" or phase.name.startswith("verify."):
                grader.update(posixpath.dirname(posixpath.normpath(p)) for p in phase.copy_out)
                grader.update(posixpath.normpath(c.dest) for c in phase.copy_in)
    owned = tuple(sorted(grader)) if grader and grader <= {"/logs/verifier", "/tests"} else None
    return PlanFacts(
        network_sealed=sealed,
        capped_requests=capped,
        memory_declared=getattr(requested, "memory_mb", None) is not None,
        workdir_parity=parity,
        verifier_stdout=_harness_path(io.get("verify")),
        agent_stdout=_harness_path(io.get("agent")),
        grader_owned_paths=owned,
        entry_user=phases["agent"].user if "agent" in phases else None,
        verifier_user=phases["verify"].user if "verify" in phases else None,
    )


__all__ = [
    "BuildFacts",
    "PlanFacts",
    "TreeFacts",
    "WalkItem",
    "analyse_dockerfile",
    "logs_referenced",
    "plan_facts",
    "run_git",
    "runtime_facts",
    "tree_facts",
    "unaccepted_known_unknowns",
]
