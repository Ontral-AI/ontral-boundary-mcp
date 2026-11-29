"""Bounded, line-based Dockerfile reader: a tokenizer, never a build and never an interpreter.

It records ``FROM`` (base images and stage references), ``ARG`` (literal defaults only),
``COPY`` and ``ADD`` (sources, destination, ``--from``), ``WORKDIR``, ``USER``, ``VOLUME`` and
``EXPOSE``. Everything else, including ``RUN``, is skipped.

Rules that keep it bounded and inert:

- the file is read through BM-01's ``read_bytes`` with a cap of :data:`MAX_DOCKERFILE_BYTES`;
- a logical instruction (continuation lines joined) keeps at most :data:`MAX_INSTRUCTION_CHARS`
  characters; a longer one is truncated and flagged with its line number and full length;
- at most :data:`MAX_INSTRUCTIONS` instructions are examined;
- heredoc bodies (``<<EOF`` ... ``EOF``, ``<<-EOF``, quoted delimiters) are skipped as data, never
  expanded; an unterminated heredoc is flagged;
- variables are never taken from the host environment. A ``FROM`` is resolved per build that
  uses the Dockerfile (:class:`~.build_inputs.BuildInputs`, OCR-BM12-9): ``$NAME`` / ``${NAME}``
  becomes the literal value that build passes for a global ``ARG NAME``, or, when the build
  provably passes none, the ARG's literal default. Anything else leaves the effective base
  *unresolved*, never pinned, with a note: arguments the build passes but inspection cannot
  establish, an argument without a literal default or not declared before the first FROM, a
  builder-set argument (:data:`~.build_inputs.PREDEFINED_ARGS`), ``${NAME:-x}`` and other operator
  forms, or a result that is not a valid image reference. Every FROM that uses a build argument is
  noted, resolved or not, and keeps ``from_build_arg``, because another build can pass another
  value. When no established build uses the Dockerfile at all, or the build's configuration is
  not fully available (E-A9), every FROM is unresolved, except a stage reference;
- ``pinned_by_digest`` holds only for a resolved reference that is a valid image reference
  ending in ``@sha256:<64 hex>`` (:func:`digest_pinned`).

A leading UTF-8 byte-order mark is removed and CRLF line endings are accepted. The absolute
paths that instructions other than COPY/ADD (and heredoc bodies) mention are collected as
``referenced_paths``: the observation rules use them to tell files the image itself uses from
files only the grader reads.

Every note is a short statement for the manifest's known unknowns. Names taken from the file are
credential-masked, then escaped and clipped (``_mask.shown``), because notes, image references,
aliases, users and ports are output only. The fields that are matched against the tree and
the grader (COPY/ADD sources and destinations, ``--from``, VOLUME paths, ``referenced_paths``)
keep their real text, escaped but never clipped below the instruction cap. Masking them here
would stop a secret-named path from matching; the caller masks them when it returns them.
"""

from __future__ import annotations

import json
import re
import shlex
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Annotated, Final, Literal

from pydantic import BaseModel, ConfigDict, Field

from ontral_boundary.adapters.base import display
from ontral_boundary.contracts.errors import BoundaryError
from ontral_boundary.workspace.readers import read_bytes
from ontral_boundary.workspace.safepath import SafePath

from ._mask import shown
from .build_inputs import PREDEFINED_ARGS, BuildInputs

MAX_DOCKERFILE_BYTES: Final = 4 * 1024 * 1024
MAX_INSTRUCTION_CHARS: Final = 8192
MAX_INSTRUCTIONS: Final = 4096
MAX_ITEMS: Final = 64
MAX_NOTES: Final = 64
MAX_HEREDOCS_PER_INSTRUCTION: Final = 8
MAX_REFERENCES: Final = 512

MAX_REFERENCE_CHARS: Final = 512
_SHA256_RE: Final = re.compile(r"sha256:[0-9a-f]{64}")
_TAG_RE: Final = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
_COMPONENT_RE: Final = re.compile(r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*")
_LABEL: Final = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
_DOMAIN_RE: Final = re.compile(rf"(?:{_LABEL}(?:\.{_LABEL})*|\[[0-9A-Fa-f:]+\])(?::[0-9]+)?")
_VAR_RE: Final = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)([^}]*)\}|([A-Za-z_][A-Za-z0-9_]*))")
_HEREDOC_RE: Final = re.compile(r"<<(-?)([\"']?)([A-Za-z_][A-Za-z0-9_]*)\2")
_DIRECTIVE_RE: Final = re.compile(r"^#\s*([A-Za-z][A-Za-z0-9_-]*)\s*=\s*(.*?)\s*$")
_HEREDOC_KEYWORDS: Final = frozenset({"RUN", "COPY", "ADD"})
_REMOTE_PREFIXES: Final = ("http://", "https://", "git@", "git://", "ssh://")
ABS_PATH_RE: Final = re.compile(r"(?<![A-Za-z0-9_.$:/~-])(/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+/?)")
"""An absolute container path of at least two segments, not part of a URL or a longer token."""
BOM: Final = "\ufeff"

Text = Annotated[str, Field(max_length=512)]
Raw = Annotated[str, Field(max_length=MAX_INSTRUCTION_CHARS)]
"""Unmasked file text that is matched against paths (masked by the caller on output)."""
Resolution = Literal["literal", "arg_default", "build_arg", "unresolved"]


def _reference_ok(ref: str, *, digest_required: bool) -> bool:
    """True when ``ref`` is a valid image reference (``[domain/]name[:tag][@sha256:<hex>]``)."""
    if not ref or len(ref) > MAX_REFERENCE_CHARS:
        return False
    name, at, digest = ref.partition("@")
    if at and not _SHA256_RE.fullmatch(digest):
        return False
    if digest_required and not at:
        return False
    head, slash, last = name.rpartition("/")
    last_name, colon, tag = last.partition(":")
    if colon and not _TAG_RE.fullmatch(tag):
        return False
    parts = [*head.split("/"), last_name] if slash else [last_name]
    first = parts[0]
    if len(parts) > 1 and ("." in first or ":" in first or first == "localhost" or first != first.lower()):
        if not _DOMAIN_RE.fullmatch(first):
            return False
        parts = parts[1:]
    return all(_COMPONENT_RE.fullmatch(part) for part in parts)


def digest_pinned(ref: str) -> bool:
    """True only when ``ref`` is a valid image reference pinned by ``@sha256:<64 hex>``."""
    return _reference_ok(ref, digest_required=True)


class _Record(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)


class FromRef(_Record):
    """One effective base of a ``FROM`` line, for one or more builds of the Dockerfile.

    ``ref`` is the effective reference, or the literal text when unresolved. ``from_build_arg``
    is true when the line uses a build argument at all. ``resolution`` says how the reference
    was established: ``literal`` text, the ARG's ``arg_default``, a value a build passes
    (``build_arg``), or ``unresolved``. A line whose builds resolve it differently has one entry
    per distinct effective base.
    """

    line: int
    ref: Text
    resolved: bool
    stage_ref: bool = False
    alias: Text | None = None
    pinned_by_digest: bool = False
    from_build_arg: bool = False
    resolution: Resolution | None = None


@dataclass(frozen=True, slots=True)
class _Outcome:
    text: str
    resolved: bool
    resolution: Resolution
    names: tuple[str, ...]
    reason: str | None = None


class CopyRef(_Record):
    """One ``COPY`` / ``ADD`` from the build context (``from_stage`` set when it copies from elsewhere)."""

    line: int
    instruction: Literal["COPY", "ADD"]
    stage: int
    sources: tuple[Raw, ...] = Field(default=(), max_length=MAX_ITEMS)
    dest: Raw
    from_stage: Raw | None = None
    heredoc: bool = False
    remote_sources: tuple[Raw, ...] = Field(default=(), max_length=MAX_ITEMS)
    unresolved: bool = False


class TruncatedLine(_Record):
    line: int
    instruction: Annotated[str, Field(max_length=32)]
    original_chars: int


class DockerfileFacts(_Record):
    """What the reader found in one Dockerfile (``path`` is task-relative)."""

    path: Raw
    parsed: bool
    base_images: tuple[FromRef, ...] = Field(default=(), max_length=MAX_ITEMS)
    copies: tuple[CopyRef, ...] = Field(default=(), max_length=4 * MAX_ITEMS)
    volumes: tuple[Raw, ...] = Field(default=(), max_length=MAX_ITEMS)
    exposed: tuple[Text, ...] = Field(default=(), max_length=MAX_ITEMS)
    users: tuple[Text, ...] = Field(default=(), max_length=MAX_ITEMS)
    truncated_lines: tuple[TruncatedLine, ...] = Field(default=(), max_length=MAX_ITEMS)
    referenced_paths: tuple[Raw, ...] = Field(default=(), max_length=MAX_REFERENCES)
    heredocs: int = 0
    instructions: int = 0
    notes: tuple[Annotated[str, Field(max_length=280)], ...] = Field(default=(), max_length=MAX_NOTES + 1)


class _Notes:
    def __init__(self, path: str) -> None:
        self.path = path
        self.shown_path = shown(path, 120)  # a long name never pushes the statement out of the note
        self.items: list[str] = []
        self.dropped = 0

    def add(self, line: int | None, text: str) -> None:
        where = f"{self.shown_path}:{line}" if line else self.shown_path
        item = f"{where}: {text}"
        item = item if len(item) <= 280 else item[:277] + "..."
        if item in self.items:
            return
        if len(self.items) >= MAX_NOTES:
            self.dropped += 1
            return
        self.items.append(item)

    def result(self) -> tuple[str, ...]:
        if self.dropped:
            return (*self.items, f"{self.shown_path}: {self.dropped} more Dockerfile notes were omitted")
        return tuple(self.items)


class _Stage:
    def __init__(self, index: int, alias: str | None) -> None:
        self.index = index
        self.alias = alias
        self.workdir = "/"


class _Parser:
    """One pass over the lines; state is local to one Dockerfile."""

    def __init__(self, path: str, builds: Sequence[BuildInputs]) -> None:
        self.path = path
        self.builds = tuple(builds) or (BuildInputs.no_build_information(),)
        self.notes = _Notes(path)
        self.escape = "\\"
        self.global_args: dict[str, str | None] = {}
        self.stages: list[_Stage] = []
        self.aliases: set[str] = set()
        self.base_images: list[FromRef] = []
        self.copies: list[CopyRef] = []
        self.volumes: list[str] = []
        self.exposed: list[str] = []
        self.users: list[str] = []
        self.truncated: list[TruncatedLine] = []
        self.heredocs = 0
        self.references: set[str] = set()
        self.references_dropped = False
        self.instructions = 0
        self.stopped = False

    # ------------------------------------------------------------------ line handling
    def run(self, text: str) -> None:
        lines = text.split("\n")
        directives_open = True
        buffer: list[str] = []
        kept = 0
        original = 0
        start = 0
        pending: list[tuple[str, bool]] = []  # heredoc delimiters still open: (word, strip_tabs)
        for index, raw in enumerate(lines, start=1):
            line = raw[:-1] if raw.endswith("\r") else raw
            if pending:
                word, strip_tabs = pending[0]
                if (line.lstrip("\t") if strip_tabs else line) == word:
                    pending.pop(0)
                else:
                    self._refs(line[:MAX_INSTRUCTION_CHARS])
                continue
            stripped = line.strip()
            if not buffer:
                if directives_open:
                    match = _DIRECTIVE_RE.match(stripped)
                    if match:
                        self._directive(index, match.group(1).lower(), match.group(2))
                        continue
                    directives_open = False
                if not stripped or stripped.startswith("#"):
                    continue
                start = index
            elif not stripped or stripped.startswith("#"):
                continue  # blank and comment lines inside a continuation are dropped, as Docker does
            continues = line.rstrip().endswith(self.escape)
            piece = line.rstrip()[:-1] if continues else line
            original += len(piece)
            if kept < MAX_INSTRUCTION_CHARS:
                part = piece[: MAX_INSTRUCTION_CHARS - kept]
                buffer.append(part)
                kept += len(part)
            if continues:
                continue
            pending = self._finish("".join(buffer), start, original)
            buffer, kept, original = [], 0, 0
            if self.stopped:
                return
        if buffer:
            self._finish("".join(buffer), start, original)
        if pending:
            self.notes.add(None, f"heredoc {shown(pending[0][0], 40)} is not terminated; the rest of the file is data")

    def _directive(self, line: int, name: str, value: str) -> None:
        if name == "escape" and value in ("\\", "`"):
            self.escape = value
        elif name == "syntax":
            self.notes.add(line, f"syntax directive {shown(value, 80)}: read with the standard Dockerfile grammar")

    def _finish(self, logical: str, line: int, original: int) -> list[tuple[str, bool]]:
        """Process one complete instruction; return the heredoc delimiters it opens."""
        self.instructions += 1
        if self.instructions > MAX_INSTRUCTIONS:
            self.notes.add(line, f"more than {MAX_INSTRUCTIONS} instructions; the rest was not examined")
            self.stopped = True
            return []
        parts = logical.strip().split(None, 1)
        keyword = parts[0].upper() if parts else ""
        args = parts[1] if len(parts) > 1 else ""
        if original > MAX_INSTRUCTION_CHARS:
            if len(self.truncated) < MAX_ITEMS:
                self.truncated.append(TruncatedLine(line=line, instruction=shown(keyword, 32), original_chars=original))
            self.notes.add(
                line,
                f"{shown(keyword, 16)} instruction of {original} characters truncated to "
                f"{MAX_INSTRUCTION_CHARS} for inspection; text past the cap is not examined",
            )
        args = args.strip()
        heredocs: list[tuple[str, bool]] = []
        if keyword in _HEREDOC_KEYWORDS:
            for match in _HEREDOC_RE.finditer(args):
                if len(heredocs) >= MAX_HEREDOCS_PER_INSTRUCTION:
                    break
                heredocs.append((match.group(3), match.group(1) == "-"))
            self.heredocs += len(heredocs)
        handlers = {
            "ARG": self._kw_arg,
            "FROM": self._kw_from,
            "COPY": self._kw_copy,
            "ADD": self._kw_add,
            "WORKDIR": self._kw_workdir,
            "USER": self._kw_user,
            "VOLUME": self._kw_volume,
            "EXPOSE": self._kw_expose,
        }
        handler = handlers.get(keyword)
        if handler is not None:
            handler(line, args, bool(heredocs))
        if keyword not in ("COPY", "ADD"):
            self._refs(args)
        return heredocs

    def _refs(self, text: str) -> None:
        """Remember the absolute paths ``text`` mentions (bounded; never expanded)."""
        for match in ABS_PATH_RE.finditer(text):
            if len(self.references) >= MAX_REFERENCES:
                self.references_dropped = True
                return
            self.references.add(match.group(1))

    # ------------------------------------------------------------------ instructions
    def _kw_arg(self, line: int, args: str, _heredoc: bool) -> None:
        try:
            tokens = shlex.split(args, posix=True)
        except ValueError:
            self.notes.add(line, "ARG could not be tokenized; its defaults are unknown")
            return
        for token in tokens[:MAX_ITEMS]:
            name, has_default, value = token.partition("=")
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
                continue
            if self.stages:
                continue  # stage-scoped ARGs do not affect FROM lines
            self.global_args[name] = value if has_default and "$" not in value else None

    def _substitute(self, name: str, inputs: BuildInputs, problems: list[str]) -> tuple[str | None, bool]:
        """``(value, passed)`` for build argument ``name`` in a FROM, or ``(None, _)`` after a problem."""
        label = shown(name, 64)
        if name in PREDEFINED_ARGS:
            problems.append(f"{label} is set by the builder (platform or proxy), not by the task")
        elif name not in self.global_args:
            problems.append(f"{label} is not declared by an ARG before the first FROM")
        elif not inputs.args_known:
            problems.append(inputs.reason or "the build arguments the build passes are not established")
        elif name in inputs.args:
            passed = inputs.args[name]
            if passed.value is None:
                problems.append(passed.reason or f"the value passed for {label} is not available")
            elif "$" in passed.value:
                problems.append(f"the value passed for {label} contains '$', which is not expanded again")
            else:
                return passed.value, True
        elif self.global_args[name] is None:
            problems.append(f"{label} has no literal default and the build passes no value")
        else:
            return self.global_args[name], False
        return None, False

    def _resolve(self, raw: str, inputs: BuildInputs, aliases: set[str]) -> _Outcome:
        """The effective base of ``FROM raw`` for one build (see the module docstring)."""
        names = tuple(dict.fromkeys(m.group(1) or m.group(3) for m in _VAR_RE.finditer(raw)))
        if "$" not in raw:
            if inputs.build_known or raw.lower() in aliases or raw.lower() == "scratch":
                return _Outcome(raw, True, "literal", ())
            return _Outcome(raw, False, "unresolved", (), inputs.reason)
        if not inputs.build_known:
            return _Outcome(raw, False, "unresolved", names, inputs.reason)
        problems: list[str] = []
        passed_any = False

        def repl(match: re.Match[str]) -> str:
            nonlocal passed_any
            name = match.group(1) or match.group(3)
            if match.group(1) and match.group(2):
                problems.append(f"${{{shown(name, 64)}...}} uses an operator form, which is not resolved statically")
                return match.group(0)
            value, passed = self._substitute(name, inputs, problems)
            if value is None:
                return match.group(0)
            passed_any = passed_any or passed
            return value

        text = _VAR_RE.sub(repl, raw)
        if not problems and "$" in text:
            problems.append("it uses a '$' form that is not a plain build argument")
        if not problems and text.lower() not in aliases and not _reference_ok(text, digest_required=False):
            problems.append("it does not expand to a valid image reference")
        if problems:
            return _Outcome(raw, False, "unresolved", names, "; ".join(dict.fromkeys(problems)))
        return _Outcome(text, True, "build_arg" if passed_any else "arg_default", names)

    def _note_from(self, line: int, raw: str, outcome: _Outcome, inputs: BuildInputs) -> None:
        image = shown(raw, 80)
        names = shown(", ".join(outcome.names), 80)
        who = f"service {inputs.service}" if inputs.service else "the described build"
        if outcome.resolution == "unresolved" and outcome.names:
            self.notes.add(
                line,
                f"base image {image} uses build argument(s) {names} and is unresolved: {outcome.reason}; it is "
                "not known to be pinned, and a rebuild may use a different image",
            )
        elif outcome.resolution == "unresolved":
            self.notes.add(line, f"base image {image} is unresolved: {outcome.reason}")
        elif outcome.resolution == "arg_default":
            self.notes.add(
                line,
                f"base image {image} comes from build argument(s) {names}: {who} passes no value, so the "
                "Dockerfile default applies; a build that passes one would use a different image",
            )
        elif outcome.resolution == "build_arg":
            self.notes.add(
                line,
                f"base image {image} comes from build argument(s) {names}: {who} passes a literal value; a build "
                "that passes another would use a different image",
            )

    def _kw_from(self, line: int, args: str, _heredoc: bool) -> None:
        tokens = [t for t in args.split() if not t.startswith("--")]
        if not tokens:
            self.notes.add(line, "FROM without an image")
            return
        raw = tokens[0]
        alias = tokens[2] if len(tokens) >= 3 and tokens[1].upper() == "AS" else None
        stage = _Stage(len(self.stages), alias.lower() if alias else None)
        self.stages.append(stage)
        if any(t.startswith("--platform") and "$" in t for t in args.split()):
            self.notes.add(line, "FROM --platform uses a build argument; the platform is not resolved")
        earlier = set(self.aliases)
        if alias:
            self.aliases.add(alias.lower())
        seen: set[tuple[str, Resolution]] = set()
        for inputs in self.builds:
            outcome = self._resolve(raw, inputs, earlier)
            if (outcome.text, outcome.resolution) in seen:
                continue
            seen.add((outcome.text, outcome.resolution))
            self._note_from(line, raw, outcome, inputs)
            if outcome.resolved and outcome.text.lower() == "scratch":
                continue
            if len(self.base_images) >= MAX_ITEMS:
                self.notes.add(line, f"more than {MAX_ITEMS} FROM lines; the rest were not recorded")
                return
            self.base_images.append(
                FromRef(
                    line=line,
                    ref=shown(outcome.text, 256),
                    resolved=outcome.resolved,
                    stage_ref=outcome.resolved and outcome.text.lower() in earlier,
                    alias=shown(alias, 128) if alias else None,
                    pinned_by_digest=outcome.resolved and digest_pinned(outcome.text),
                    from_build_arg=bool(outcome.names),
                    resolution=outcome.resolution,
                )
            )

    def _split_copy(self, line: int, args: str) -> tuple[list[str], list[str]] | None:
        """``(flags, operands)`` of a COPY/ADD in shell or JSON form, or ``None`` if unreadable."""
        flags: list[str] = []
        rest = args
        while rest.startswith("--"):
            flag, _, rest = rest.partition(" ")
            flags.append(flag)
            rest = rest.lstrip()
        if rest.startswith("[") and rest.count("[") == 1:
            try:
                parsed = json.loads(rest)
            except ValueError:
                parsed = None
            if isinstance(parsed, list) and all(isinstance(p, str) for p in parsed):
                return flags, list(parsed)
            self.notes.add(line, "COPY/ADD JSON form could not be read")
            return None
        return flags, rest.split()

    def _copy(self, keyword: Literal["COPY", "ADD"], line: int, args: str, heredoc: bool) -> None:
        if not self.stages:
            self.notes.add(line, f"{keyword} before any FROM is ignored")
            return
        split = self._split_copy(line, args)
        if split is None:
            return
        flags, operands = split
        if len(operands) < 2 and not heredoc:
            self.notes.add(line, f"{keyword} without a source and destination")
            return
        stage = self.stages[-1]
        from_stage = next((f.partition("=")[2] for f in flags if f.startswith("--from=")), None)
        dest = operands[-1] if operands else ""
        sources = [s for s in operands[:-1] if not s.startswith("<<")]
        remote = [s for s in sources if s.startswith(_REMOTE_PREFIXES) or "://" in s]
        local = [s for s in sources if s not in remote]
        unresolved = any("$" in item for item in [*local, dest])
        if unresolved:
            self.notes.add(line, f"{keyword} paths use variables; they were not expanded")
        if len(self.copies) >= 4 * MAX_ITEMS:
            self.notes.add(line, f"more than {4 * MAX_ITEMS} COPY/ADD lines; the rest were not recorded")
            return
        if not dest.startswith("/") and not unresolved:
            base = stage.workdir.rstrip("/")
            dest = f"{base}/{dest}" if dest not in (".", "./") else (base or "/") + "/"
        self.copies.append(
            CopyRef(
                line=line,
                instruction=keyword,
                stage=stage.index,
                sources=tuple(display(s, MAX_INSTRUCTION_CHARS) for s in local[:MAX_ITEMS]),
                dest=display(dest, MAX_INSTRUCTION_CHARS),
                from_stage=display(from_stage, MAX_INSTRUCTION_CHARS) if from_stage is not None else None,
                heredoc=heredoc,
                remote_sources=tuple(display(s, MAX_INSTRUCTION_CHARS) for s in remote[:MAX_ITEMS]),
                unresolved=unresolved,
            )
        )

    def _kw_copy(self, line: int, args: str, heredoc: bool) -> None:
        self._copy("COPY", line, args, heredoc)

    def _kw_add(self, line: int, args: str, heredoc: bool) -> None:
        self._copy("ADD", line, args, heredoc)

    def _kw_workdir(self, line: int, args: str, _heredoc: bool) -> None:
        if not self.stages or not args:
            return
        stage = self.stages[-1]
        if "$" in args:
            self.notes.add(line, "WORKDIR uses a variable; later relative COPY destinations are approximate")
            return
        stage.workdir = args if args.startswith("/") else f"{stage.workdir.rstrip('/')}/{args}"

    def _kw_user(self, line: int, args: str, _heredoc: bool) -> None:
        if args and len(self.users) < MAX_ITEMS:
            self.users.append(shown(args.split(maxsplit=1)[0], 128))

    def _kw_volume(self, line: int, args: str, _heredoc: bool) -> None:
        items: list[str]
        if args.startswith("[") and args.count("[") == 1:
            try:
                parsed = json.loads(args)
            except ValueError:
                parsed = None
            items = [p for p in parsed if isinstance(p, str)] if isinstance(parsed, list) else []
        else:
            items = args.split()
        for item in items:
            if len(self.volumes) < MAX_ITEMS:
                self.volumes.append(display(item, MAX_INSTRUCTION_CHARS))

    def _kw_expose(self, line: int, args: str, _heredoc: bool) -> None:
        for item in args.split():
            if len(self.exposed) < MAX_ITEMS:
                self.exposed.append(shown(item, 64))

    def facts(self) -> DockerfileFacts:
        if self.references_dropped:
            self.notes.add(None, f"more than {MAX_REFERENCES} referenced paths; the rest were not recorded")
        return DockerfileFacts(
            path=self.path,
            parsed=True,
            base_images=tuple(self.base_images),
            copies=tuple(self.copies),
            volumes=tuple(self.volumes),
            exposed=tuple(self.exposed),
            users=tuple(self.users),
            truncated_lines=tuple(self.truncated),
            referenced_paths=tuple(sorted(self.references)),
            heredocs=self.heredocs,
            instructions=min(self.instructions, MAX_INSTRUCTIONS),
            notes=self.notes.result(),
        )


def parse_dockerfile(text: str, path: str, builds: Sequence[BuildInputs] = ()) -> DockerfileFacts:
    """Tokenize Dockerfile ``text`` (``path`` is the task-relative name used in notes).

    ``builds`` are the inputs of every build that uses the Dockerfile; none means
    :meth:`BuildInputs.no_build_information` (an ARG default is never assumed to apply).
    """
    parser = _Parser(display(path, MAX_INSTRUCTION_CHARS), builds)
    parser.run(text[1:] if text.startswith(BOM) else text)
    return parser.facts()


def read_dockerfile(root: SafePath, rel_path: str, builds: Sequence[BuildInputs] = ()) -> DockerfileFacts:
    """Read ``rel_path`` below ``root`` through BM-01 (capped) and tokenize it for ``builds``.

    A file that cannot be read (too large, a link, denylisted, missing) is not an error for the
    inspection: the result has ``parsed=False`` and a note naming the BM-01 error code.
    """
    name = display(rel_path, MAX_INSTRUCTION_CHARS)
    try:
        data = read_bytes(root.join(rel_path), MAX_DOCKERFILE_BYTES)
    except BoundaryError as exc:
        reason = f"not read for inspection ({exc.code.value}"
        reason += f", cap {MAX_DOCKERFILE_BYTES} bytes)" if exc.code.value == "INPUT_TOO_LARGE" else ")"
        note = f"{shown(rel_path, 160)}: {reason}; base images unresolved"
        return DockerfileFacts(path=name, parsed=False, notes=(note,))
    return parse_dockerfile(data.decode("utf-8", errors="replace"), rel_path, builds)


__all__ = [
    "ABS_PATH_RE",
    "BOM",
    "MAX_DOCKERFILE_BYTES",
    "MAX_INSTRUCTIONS",
    "MAX_INSTRUCTION_CHARS",
    "MAX_REFERENCE_CHARS",
    "CopyRef",
    "DockerfileFacts",
    "FromRef",
    "Resolution",
    "TruncatedLine",
    "digest_pinned",
    "parse_dockerfile",
    "read_dockerfile",
]
