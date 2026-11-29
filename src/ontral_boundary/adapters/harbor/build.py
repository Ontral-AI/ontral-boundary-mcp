"""Static description of each service's compose build section (OCR-BM12-9, brief amendment E-A1).

:func:`service_build` turns one service of the task overlay (merged over Harbor's base definition
of ``main``) into a :class:`~.description.ServiceBuild`: context, Dockerfile and target with a
kind, and the build arguments with their classification (:class:`~.description.BuildArg`).

Everything comes from the YAML text alone. The host environment is never read, ``.env``
contents are never read, no value is resolved and nothing is executed. This module records no
restricted feature, defect, note or log event: ``compose._build`` keeps doing that exactly as
before, so restricted-feature, hidden-oracle, task-detection and reward behaviour are unchanged.

Exact strings (argument values, templates, defaults) go only into the in-memory fields of
``BuildArg``; every serialized string is masked over its full text first, then cut, or withheld.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Final, Literal

from ..base import WITHHELD, masked, masked_clip, masked_display
from . import baseline as hb
from .description import (
    MAX_BUILD_ARG_CHARS,
    MAX_BUILD_ARGS,
    ArgKind,
    BuildArg,
    BuildOrigin,
    ContextKind,
    DockerfileKind,
    ServiceBuild,
    TargetKind,
)

REMOTE: Final = re.compile(r"^([a-z][a-z0-9+.-]*://|git@|github\.com/)", re.I)
"""A remote build context (URL, ``git@`` or ``github.com/``): outside the snapshot."""
DRIVE: Final = re.compile(r"^[A-Za-z]:[\\/]")
"""A Windows drive-absolute path."""
MAX_NAME_CHARS: Final = 128
MAX_PATH_CHARS: Final = 1024
MAX_REASONS: Final = 64
_NAME: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_PLAIN_INT: Final = re.compile(r"-?(0|[1-9][0-9]*)")
_DOLLAR: Final = re.compile(r"\$(?!\$)")
KNOWN_BUILD_KEYS: Final = frozenset(
    {
        "context",
        "dockerfile",
        "dockerfile_inline",
        "args",
        "ssh",
        "cache_from",
        "cache_to",
        "additional_contexts",
        "extra_hosts",
        "isolation",
        "privileged",
        "labels",
        "no_cache",
        "pull",
        "network",
        "shm_size",
        "target",
        "secrets",
        "tags",
        "ulimits",
        "platforms",
        "entitlements",
        "provenance",
        "sbom",
    }
)
"""The Compose specification's build keys; any other key (``x-*`` aside) is not analysed."""
PROJECT_ENV_FILES: Final = (".env", f"{hb.ENVIRONMENT_DIR}/.env")
"""Where a Compose project ``.env`` can sit for a Harbor task (only presence is checked)."""
_COMPOSE_NAMES: Final = (
    "compose.yaml",
    "compose.yml",
    "docker-compose.yaml",
    "docker-compose.yml",
    "compose.override.yaml",
    "compose.override.yml",
    "docker-compose.override.yaml",
    "docker-compose.override.yml",
)
OTHER_COMPOSE_FILES: Final = tuple(
    rel for base in ("", f"{hb.ENVIRONMENT_DIR}/") for name in _COMPOSE_NAMES if (rel := base + name) != hb.COMPOSE_FILE
)
"""Compose file names other than the task overlay, at the task root or in ``environment/``."""

NumberText = Callable[[str], str | None]
"""Maps an argument name to the YAML source text of its numeric value, or ``None`` if unknown."""


@dataclass(frozen=True, slots=True)
class Parsed:
    """One Compose value string classified from its text (never resolved)."""

    kind: Literal["literal", "interpolated", "unsupported"]
    text: str | None = None
    """``literal``: the exact string Compose passes (``$$`` already unescaped)."""
    references: tuple[str, ...] = ()
    has_default: bool = False
    default_when_empty: bool = False
    default: str | None = None
    """``interpolated`` with ``has_default``: the value with every variable unset."""
    problem: str | None = None
    """``unsupported``: why."""


def _bad(problem: str) -> Parsed:
    return Parsed("unsupported", problem=problem)


def parse_value(text: str) -> Parsed:
    """Classify ``text`` the way Compose interpolation reads it, from the text alone.

    ``$$`` is a literal ``$``. ``$V`` and ``${V}`` reference ``V``; ``${V:-d}``/``${V-d}`` add a
    literal default (``:-`` also applies to an empty variable); ``${V:?e}``/``${V?e}`` require
    ``V``. ``${V:+x}``/``${V+x}``, a default or error text that itself interpolates or holds a
    brace, an unclosed ``${``, an invalid name, an unknown operator and a ``$`` that starts no
    variable are unsupported: Compose versions differ on them or reject them.
    """
    rendered: list[str] = []
    refs: list[str] = []
    all_default = True
    all_when_empty = True
    i, n = 0, len(text)
    while i < n:
        char = text[i]
        if char != "$":
            rendered.append(char)
            i += 1
            continue
        nxt = text[i + 1 : i + 2]
        if nxt == "$":
            rendered.append("$")
            i += 2
            continue
        if nxt == "{":
            close = text.find("}", i + 2)
            if close < 0:
                return _bad("an unclosed ${ (malformed interpolation)")
            body = text[i + 2 : close]
            match = _NAME.match(body)
            if match is None:
                return _bad("a ${...} without a valid variable name (malformed interpolation)")
            rest = body[match.end() :]
            refs.append(match.group())
            if not rest:
                all_default = False
            elif rest.startswith((":+", "+")):
                return _bad("the ${V:+x} or ${V+x} form is not analysed")
            elif rest.startswith((":-", "-", ":?", "?")):
                op_len = 2 if rest[0] == ":" else 1
                op, operand = rest[:op_len], rest[op_len:]
                if "{" in operand or _DOLLAR.search(operand.replace("$$", "")) is not None:
                    return _bad("a default or error text that itself interpolates (nested interpolation)")
                if op in (":-", "-"):
                    rendered.append(operand.replace("$$", "$"))
                    all_when_empty = all_when_empty and op == ":-"
                else:
                    all_default = False
            else:
                return _bad("a ${...} with an operator Compose does not define (malformed interpolation)")
            i = close + 1
            continue
        match = _NAME.match(text, i + 1)
        if match is None:
            return _bad("a $ that starts no variable (Compose writes a literal $ as $$)")
        refs.append(match.group())
        all_default = False
        i = match.end()
    if not refs:
        return Parsed("literal", text="".join(rendered))
    return Parsed(
        "interpolated",
        references=tuple(dict.fromkeys(refs)),
        has_default=all_default,
        default_when_empty=all_default and all_when_empty,
        default="".join(rendered) if all_default else None,
    )


def has_interpolation(value: str) -> bool:
    """True when ``value`` has a ``$`` that is not part of a ``$$`` escape."""
    return _DOLLAR.search(value.replace("$$", "")) is not None


class _Reasons:
    """Ordered, de-duplicated, masked ``not_fully_available`` reasons (at most 64)."""

    def __init__(self, initial: Iterable[str] = ()) -> None:
        self.items: list[str] = []
        for reason in initial:
            self.add(reason)

    def add(self, reason: str) -> None:
        text = masked_clip(reason)
        if text not in self.items and len(self.items) < MAX_REASONS:
            self.items.append(text)


def _shown(text: str, limit: int) -> str | None:
    """``text`` when it can be serialized exactly (not credential-shaped, within ``limit``)."""
    if not text or len(text) > limit or masked(text) != text:
        return None
    return text


def _task_path(text: str, base: str) -> tuple[str | None, Literal["literal", "outside_task"]]:
    """``text`` resolved against ``base`` as a task-relative POSIX path (``compose._path_inside_task``)."""
    posix = text.replace("\\", "/")
    if posix.startswith(("/", "~")) or DRIVE.match(text):
        return None, "outside_task"
    rel = posixpath.normpath(posixpath.join(base, posix))
    if rel == ".." or rel.startswith("../"):
        return None, "outside_task"
    return rel, "literal"


def project_env_reasons(present: Iterable[str]) -> tuple[str, ...]:
    """Reasons for each project ``.env`` file present (its contents are never read)."""
    return tuple(
        f"{rel}: a Compose project .env file is present; Boundary never reads it, and it can set build "
        "values (interpolated variables, COMPOSE_FILE, COMPOSE_PROFILES)"
        for rel in present
    )


def other_compose_file_reasons(present: Iterable[str]) -> tuple[str, ...]:
    """Reasons for each other compose file present (E-A1 item 5: additional or unknown compose files).

    Harbor passes its compose files explicitly, so these are normally not loaded, but a project
    ``.env`` (``COMPOSE_FILE``) or another tool can load them; Boundary cannot tell.
    """
    return tuple(
        f"{rel}: another compose file is present; Boundary analyses only {hb.COMPOSE_FILE} and cannot "
        "tell whether it is loaded"
        for rel in present
    )


def base_build(reasons: Iterable[str] = ()) -> ServiceBuild:
    """``main`` as Harbor's base definition builds it: ``environment/`` with its ``Dockerfile``."""
    return ServiceBuild(
        service=hb.MAIN_SERVICE,
        origin="harbor_base",
        status="described",
        context=hb.ENVIRONMENT_DIR,
        context_kind="default",
        dockerfile=hb.DOCKERFILE,
        dockerfile_kind="default",
        target_kind="none",
        args_complete=True,
        not_fully_available=tuple(_Reasons(reasons).items),
    )


def service_build(
    name: str,
    cfg: Mapping[str, Any],
    *,
    reasons: Iterable[str] = (),
    number_text: NumberText | None = None,
) -> ServiceBuild | None:
    """The :class:`ServiceBuild` of one topology service, or ``None`` when it does not build.

    ``cfg`` is the service's overlay mapping (empty for a ``main`` the overlay does not name).
    ``reasons`` are compose- or task-level ``not_fully_available`` reasons shared by every build.
    ``number_text`` gives the YAML text of numeric argument values (numbers are unsupported
    without it). Never raises for document content.
    """
    build = cfg.get("build")
    is_main = name == hb.MAIN_SERVICE
    if build is None and not is_main:
        return None
    key = f"services.{masked_display(name, 60)}"
    why = _Reasons(reasons)
    _service_reasons(why, key, cfg)
    service = _shown(name, MAX_NAME_CHARS)
    if service is None:
        why.add(f"{key}: the service name is withheld (credential-shaped or too long); its build is not analysed")
    if build is None:
        return base_build(why.items)  # only main gets here, and "main" is always shown
    origin: BuildOrigin = "harbor_base+task_overlay" if is_main else "task_overlay"
    if isinstance(build, str):
        build = {"context": build}
    if not isinstance(build, dict):
        why.add(f"{key}.build: neither a context path nor a mapping; not analysed")
        return _unknown(service, origin, why)
    _build_key_reasons(why, key, build)
    context, context_kind = _context(why, key, build)
    dockerfile, dockerfile_kind = _dockerfile(why, key, build, context, context_kind)
    target, target_kind = _target(why, key, build)
    raw_args = build.get("args")
    if raw_args is not None and not isinstance(raw_args, (dict, list)):
        why.add(f"{key}.build.args: neither a list nor a mapping; not analysed")
        return _unknown(service, origin, why, context=(context, context_kind), dockerfile=(dockerfile, dockerfile_kind))
    args, complete = _args(why, key, raw_args, number_text or (lambda _name: None))
    return ServiceBuild(
        service=service if service is not None else WITHHELD,
        origin=origin,
        status="described" if service is not None else "unknown",
        context=context,
        context_kind=context_kind,
        dockerfile=dockerfile,
        dockerfile_kind=dockerfile_kind,
        target=target,
        target_kind=target_kind,
        args=args,
        args_complete=complete and service is not None,
        not_fully_available=tuple(why.items),
    )


def _unknown(
    service: str | None,
    origin: BuildOrigin,
    why: _Reasons,
    *,
    context: tuple[str | None, ContextKind] = (None, "invalid"),
    dockerfile: tuple[str | None, DockerfileKind] = (None, "invalid"),
) -> ServiceBuild:
    return ServiceBuild(
        service=service if service is not None else WITHHELD,
        origin=origin,
        status="unknown",
        context=context[0],
        context_kind=context[1],
        dockerfile=dockerfile[0],
        dockerfile_kind=dockerfile[1],
        target_kind="invalid",
        args_complete=False,
        not_fully_available=tuple(why.items),
    )


def _service_reasons(why: _Reasons, key: str, cfg: Mapping[str, Any]) -> None:
    if "extends" in cfg:
        why.add(f"{key}.extends: the extended definition is not merged, so its build values are not known")
    if "env_file" in cfg:
        why.add(f"{key}.env_file: env files are not read by Boundary")
    if "profiles" in cfg:
        why.add(f"{key}.profiles: whether the service is built depends on the active Compose profiles")


def _build_key_reasons(why: _Reasons, key: str, build: Mapping[Any, Any]) -> None:
    for item in build:
        text = item if isinstance(item, str) else f"<{type(item).__name__} key>"
        if isinstance(item, str) and item.startswith("x-"):
            continue
        if not isinstance(item, str) or item not in KNOWN_BUILD_KEYS:
            why.add(f"{key}.build.{masked_display(text, 40)}: a build key Boundary does not analyse")
        if has_interpolation(text):
            why.add(f"{key}.build.{masked_display(text, 40)}: an interpolated build key")
    if build.get("additional_contexts"):
        why.add(f"{key}.build.additional_contexts: a named build context can replace a FROM image")


def _context(why: _Reasons, key: str, build: Mapping[str, Any]) -> tuple[str | None, ContextKind]:
    if "context" not in build:
        # Harbor's base context for main; Compose's "." (from environment/) for other services.
        return hb.ENVIRONMENT_DIR, "default"
    value = build["context"]
    if not isinstance(value, str) or not value:
        return None, "invalid"
    if REMOTE.match(value):
        return None, "remote"
    if has_interpolation(value):
        why.add(f"{key}.build.context: interpolated; Boundary never resolves host variables")
        return None, "interpolated"
    rel, kind = _task_path(value.replace("$$", "$"), hb.ENVIRONMENT_DIR)
    return _exact_path(why, f"{key}.build.context", rel), kind


def _dockerfile(
    why: _Reasons, key: str, build: Mapping[str, Any], context: str | None, context_kind: ContextKind
) -> tuple[str | None, DockerfileKind]:
    has_file = build.get("dockerfile") is not None
    has_inline = build.get("dockerfile_inline") is not None
    if has_file and has_inline:
        return None, "invalid"
    if has_inline:
        return None, "inline"
    usable = context if context_kind in ("default", "literal") else None
    if not has_file:
        if usable is None:
            return None, "default"
        return (posixpath.join(usable, "Dockerfile") if usable != "." else "Dockerfile"), "default"
    value = build["dockerfile"]
    if not isinstance(value, str) or not value:
        return None, "invalid"
    if has_interpolation(value):
        why.add(f"{key}.build.dockerfile: interpolated; Boundary never resolves host variables")
        return None, "interpolated"
    if usable is None:
        return None, "literal"
    rel, kind = _task_path(value.replace("$$", "$"), usable)
    return _exact_path(why, f"{key}.build.dockerfile", rel), kind


def _target(why: _Reasons, key: str, build: Mapping[str, Any]) -> tuple[str | None, TargetKind]:
    value = build.get("target")
    if value is None:
        return None, "none"
    if not isinstance(value, str) or not value:
        return None, "invalid"
    if has_interpolation(value):
        why.add(f"{key}.build.target: interpolated; Boundary never resolves host variables")
        return None, "interpolated"
    text = value.replace("$$", "$")
    shown = _shown(text, MAX_NAME_CHARS)
    if shown is None:
        why.add(f"{key}.build.target: withheld (credential-shaped or longer than {MAX_NAME_CHARS} characters)")
    return shown, "literal"


def _exact_path(why: _Reasons, where: str, rel: str | None) -> str | None:
    if rel is None:
        return None
    shown = _shown(rel, MAX_PATH_CHARS)
    if shown is None:
        why.add(f"{where}: withheld (credential-shaped or longer than {MAX_PATH_CHARS} characters)")
    return shown


@dataclass(slots=True)
class _Entry:
    name: str
    value: Any
    numeric_text: str | None
    repeated: bool = False


def _args(why: _Reasons, key: str, raw: Any, number_text: NumberText) -> tuple[tuple[BuildArg, ...], bool]:
    """Arguments in Compose order (the last of a repeated name counts) and ``args_complete``."""
    complete = True
    entries: dict[str, _Entry] = {}

    def put(name: str, value: Any, numeric_text: str | None) -> None:
        if name in entries:
            entries[name].value, entries[name].numeric_text, entries[name].repeated = value, numeric_text, True
        else:
            entries[name] = _Entry(name, value, numeric_text)

    if isinstance(raw, dict):
        for item, value in raw.items():
            if not isinstance(item, str):
                complete = False
                why.add(f"{key}.build.args: an argument name is not a string")
                continue
            numeric = number_text(item) if isinstance(value, (int, float)) and not isinstance(value, bool) else None
            put(item, value, numeric)
    elif isinstance(raw, list):
        for index, item in enumerate(raw):
            if not isinstance(item, str):
                complete = False
                why.add(f"{key}.build.args[{index}]: neither NAME nor NAME=value")
                continue
            name, sep, value = item.partition("=")
            put(name, value if sep else None, None)
    if len(entries) > MAX_BUILD_ARGS:
        complete = False
        why.add(f"{key}.build.args: more than {MAX_BUILD_ARGS} arguments; the rest are not listed")
    args: list[BuildArg] = []
    for entry in list(entries.values())[:MAX_BUILD_ARGS]:
        arg, exact = _arg(entry)
        if not exact:
            complete = False
            why.add(f"{key}.build.args: an argument name is withheld (credential-shaped, empty or too long)")
        if has_interpolation(entry.name):
            why.add(f"{key}.build.args.{masked_display(entry.name, 40)}: an interpolated build key")
        args.append(arg)
    return tuple(args), complete


def _arg(entry: _Entry) -> tuple[BuildArg, bool]:
    """The record of one argument, and whether its name could be recorded exactly."""
    name = _shown(entry.name, MAX_NAME_CHARS)
    repeated = "set more than once; the last value counts" if entry.repeated else None
    if name is None:
        shown = masked_clip(entry.name, MAX_NAME_CHARS) if entry.name else WITHHELD
        note = "the argument name is withheld (credential-shaped, empty or too long)"
        return BuildArg(name=shown, kind="unsupported", origin="task_overlay", note=_join(note, repeated)), False
    kind, fields = _classify(entry)
    note = fields.pop("note", None)
    return BuildArg(name=name, kind=kind, origin="task_overlay", note=_join(note, repeated), **fields), True


def _classify(entry: _Entry) -> tuple[ArgKind, dict[str, Any]]:
    value = entry.value
    if value is None:
        return "from_environment", {"references": (_ref(entry.name),)}
    if isinstance(value, bool):
        return "unsupported", {"note": "a boolean is not a build-argument string (quote it)"}
    if isinstance(value, int) and not isinstance(value, bool):
        text = entry.numeric_text
        if text is not None and len(text) > MAX_BUILD_ARG_CHARS:
            return "unsupported", {"note": f"the value is longer than {MAX_BUILD_ARG_CHARS} characters"}
        if text is not None and _PLAIN_INT.fullmatch(text) and text == str(value):
            return "literal", {"value": text}
        return "unsupported", {
            "note": "a number not written in plain decimal: the string Compose passes is not certain"
        }
    if isinstance(value, float):
        return "unsupported", {"note": "a floating-point number: the string Compose passes is not certain (quote it)"}
    if not isinstance(value, str):
        return "unsupported", {"note": "not a string, number or empty value (lists, maps and dates are not analysed)"}
    if len(value) > MAX_BUILD_ARG_CHARS:
        return "unsupported", {"note": f"the value is longer than {MAX_BUILD_ARG_CHARS} characters"}
    parsed = parse_value(value)
    if parsed.kind == "literal":
        return "literal", {"value": parsed.text}
    if parsed.kind == "unsupported":
        return "unsupported", {"note": parsed.problem}
    return "interpolated", {
        "references": tuple(_ref(r) for r in parsed.references[:64]),
        "has_default": parsed.has_default,
        "default_when_empty": parsed.default_when_empty,
        "template": value,
        "default": parsed.default,
    }


def _ref(name: str) -> str:
    return masked_clip(name, MAX_NAME_CHARS)


def _join(*notes: str | None) -> str | None:
    text = "; ".join(n for n in notes if n)
    return masked_clip(text) if text else None


__all__ = [
    "DRIVE",
    "KNOWN_BUILD_KEYS",
    "OTHER_COMPOSE_FILES",
    "PROJECT_ENV_FILES",
    "REMOTE",
    "NumberText",
    "Parsed",
    "base_build",
    "has_interpolation",
    "other_compose_file_reasons",
    "parse_value",
    "project_env_reasons",
    "service_build",
]
