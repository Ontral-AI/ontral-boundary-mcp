"""Boundary's capability-probe protocol and the shell's command-not-found report (owner ruling 3).

TASK_UNSOLVABLE is confirmable only with a recorded deterministic cause (arch 09 "Category rules",
U1 and 5U), never on repeated reference failure alone. This module is the one shared definition of
that cause and of how it is observed:

* **Recording (BM-09).** When a reference entry exits 127 and its captured standard error ends with the
  shell's report that ``<name>`` was not found at the entry script (:func:`nominate`), and Boundary's
  capability probe in that run shows ``<name>`` absent (:func:`probe_answer`), BM-09 appends exactly
  one :func:`capability_probe_step` to the finding's recipe. Nothing else records a cause.
* **Reading (BM-11).** :func:`recorded_cause` returns the name only for a recipe with exactly one
  canonical probe step. BM-11 then re-establishes the cause inside every fresh reproduction: the probe
  answers ``no``, the entry exits 127, and :func:`nominate` on the tail of the harness's agent log
  names the same script, an attributable line and the same name.

Probe answers are decided only by the digest of the exact bytes the probe prints, so environment
output can never be read as an answer. Every function here is pure; none raises for environment data
(only :func:`capability_probe_argv` and :func:`capability_probe_step` raise ``ValueError`` for an
argument that is not a valid executable name or path, which is a caller error).
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Final

from .enums import Phase, RecipeStepKind
from .records import RecipeBody, RecipeStep

PROBE_YES: Final = b"boundary-probe:yes"
"""What a Boundary probe prints, exactly, for "yes"."""
PROBE_NO: Final = b"boundary-probe:no"
"""What a Boundary probe prints, exactly, for "no"."""
PROBE_YES_DIGEST: Final = "sha256:" + hashlib.sha256(PROBE_YES).hexdigest()
"""``sha256:97b75bab70db92abcc0a6c0de8a860d27afd73319d5ff5ac04f41f041d669d41``."""
PROBE_NO_DIGEST: Final = "sha256:" + hashlib.sha256(PROBE_NO).hexdigest()
"""``sha256:b378973cabe485e72df53e3624f559bbb566ddc28bac14f4c009cd5f4b5f29ff``."""

CAPABILITY_PROBE_SCRIPT: Final = (
    'if case "$1" in /*) [ -f "$1" ] && [ -x "$1" ];; *) command -v "$1" >/dev/null 2>&1;; '
    "esac; then printf %s boundary-probe:yes; else printf %s boundary-probe:no; fi"
)
"""The probe body. ``$1`` is the word probed: an absolute path is "a regular executable file", a name is
"resolvable by ``command -v``" in the probing shell's environment. It prints only :data:`PROBE_YES` or
:data:`PROBE_NO`. The word travels as a positional argument, never inside the script text."""
CAPABILITY_PROBE_ARG0: Final = "bnd-capability"
"""``$0`` of the probe shell."""
CAPABILITY_PROBE_TIMEOUT_S: Final = 30
"""The recorded probe step's timeout."""

EXECUTABLE_NAME_RE: Final = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._+-]{0,63}$")
"""An executable name resolved through PATH (always used with ``fullmatch``)."""
EXECUTABLE_PATH_RE: Final = re.compile(r"^/(?:[A-Za-z0-9._+-]+/)*[A-Za-z0-9._+-]+$")
"""An absolute executable path (always used with ``fullmatch``; at most 1024 characters, and no ``.`` or
``..`` component, see :func:`is_executable_path`)."""
EXECUTABLE_PATH_MAX: Final = 1024
OUTPUT_TAIL_MAX_BYTES: Final = 64 * 1024
""":func:`nominate` refuses longer input; BM-11 reads at most this much of the agent log's tail."""
REFUSED_CAUSE_NAMES: Final = frozenset({"sh"})
"""Names never recorded as a cause: Boundary's probes run through ``sh``."""

_LINE_NO: Final = r"[1-9][0-9]{0,8}"
_SCRIPT: Final = r"/(?:[A-Za-z0-9._+-]+/)*[A-Za-z0-9._+-]+"
_NAME: Final = r"[A-Za-z0-9_][A-Za-z0-9._+-]{0,63}"
BASH_NOT_FOUND_RE: Final = re.compile(rf"^({_SCRIPT}): line ({_LINE_NO}): ({_NAME}): command not found$")
"""bash's report: ``<script>: line <n>: <name>: command not found``."""
DASH_NOT_FOUND_RE: Final = re.compile(rf"^({_SCRIPT}): ({_LINE_NO}): ({_NAME}): not found$")
"""dash's (and busybox ash's) report: ``<script>: <n>: <name>: not found``."""


def is_executable_name(word: str) -> bool:
    """True for a name :data:`EXECUTABLE_NAME_RE` fully matches."""
    return EXECUTABLE_NAME_RE.fullmatch(word) is not None


def is_executable_path(word: str) -> bool:
    """True for an absolute path :data:`EXECUTABLE_PATH_RE` fully matches, at most 1024 characters,
    with no ``.`` or ``..`` component."""
    if len(word) > EXECUTABLE_PATH_MAX or EXECUTABLE_PATH_RE.fullmatch(word) is None:
        return False
    return all(part not in (".", "..") for part in word.split("/")[1:])


def capability_probe_argv(word: str) -> tuple[str, ...]:
    """``("sh", "-c", CAPABILITY_PROBE_SCRIPT, "bnd-capability", word)`` for a name or absolute path.

    BM-11 runs it through ``harness_probe`` (``bash -c`` with the phase's user and environment).
    Raises ``ValueError`` unless ``word`` is an executable name or path.
    """
    if not (is_executable_name(word) or is_executable_path(word)):
        raise ValueError("a capability probe takes an executable name or an absolute executable path")
    return ("sh", "-c", CAPABILITY_PROBE_SCRIPT, CAPABILITY_PROBE_ARG0, word)


def capability_probe_step(name: str, *, service: str | None = None) -> RecipeStep:
    """The one recipe step that records ``MISSING_EXECUTABLE <name>`` (run 1, agent phase, exec, 30 s).

    Raises ``ValueError`` unless ``name`` is an executable name other than ``sh``.
    """
    if not is_executable_name(name) or name in REFUSED_CAUSE_NAMES:
        raise ValueError("a recorded cause names an executable (not a path, and never sh)")
    return RecipeStep(
        run=1,
        phase=Phase.AGENT,
        kind=RecipeStepKind.EXEC,
        service=service,
        argv=capability_probe_argv(name),
        timeout_s=CAPABILITY_PROBE_TIMEOUT_S,
    )


def is_capability_probe(step: RecipeStep) -> bool:
    """True for any step that runs Boundary's probe script, well-formed or not."""
    return step.argv[:4] == ("sh", "-c", CAPABILITY_PROBE_SCRIPT, CAPABILITY_PROBE_ARG0)


def capability_probe_subject(step: RecipeStep) -> str | None:
    """The name a probe step records, or None unless ``step`` is exactly a :func:`capability_probe_step`."""
    if not is_capability_probe(step) or len(step.argv) != 5:
        return None
    name = step.argv[4]
    if not is_executable_name(name) or name in REFUSED_CAUSE_NAMES:
        return None
    return name if step == capability_probe_step(name, service=step.service) else None


def recorded_cause(recipe: RecipeBody | None) -> str | None:
    """The executable a TASK_UNSOLVABLE recipe records as its cause (U1), or None.

    None unless the recipe has exactly one step that runs the probe script and that step is exactly a
    :func:`capability_probe_step` for a valid name other than ``sh``. Two probes, a malformed probe, an
    invalid name or no probe at all is None: repeated reference failure alone records no cause.
    """
    if recipe is None:
        return None
    probes = [step for step in recipe.steps if is_capability_probe(step)]
    if len(probes) != 1:
        return None
    return capability_probe_subject(probes[0])


def probe_answer(
    exit_code: int | None, stdout_digest: str, *, timed_out: bool = False, truncated: bool = False
) -> bool | None:
    """True for :data:`PROBE_YES`, False for :data:`PROBE_NO`, None for anything else.

    A probe that did not exit 0, timed out or was truncated has no answer, whatever it printed.
    """
    if timed_out or truncated or exit_code != 0:
        return None
    if stdout_digest == PROBE_YES_DIGEST:
        return True
    if stdout_digest == PROBE_NO_DIGEST:
        return False
    return None


@dataclass(frozen=True, slots=True)
class CommandNotFound:
    """A shell's report that ``name`` was not found while running line ``line`` of ``script``."""

    script: str
    line: int
    name: str


def nominate(output: bytes) -> CommandNotFound | None:
    """The command-not-found report on the last non-empty line of ``output``, or None.

    ``output`` is at most :data:`OUTPUT_TAIL_MAX_BYTES` (longer input is None); it may be a tail that
    starts inside a multibyte character, so only the last non-empty ``\\n``-separated segment is
    decoded, as strict UTF-8. That segment must contain no ``\\r`` and fully match the bash or the dash
    form, with an absolute script path (no ``.`` or ``..`` component), a line number from 1 and an
    executable name other than ``sh``. Anything after the report, a CR, a relative script or a
    metacharacter is None (fail closed). BM-09 calls it on an exec's standard error; BM-11 on the tail
    of the harness's agent log.
    """
    if len(output) > OUTPUT_TAIL_MAX_BYTES:
        return None
    segments = [segment for segment in output.split(b"\n") if segment]
    if not segments:
        return None
    raw = segments[-1]
    if b"\r" in raw:
        return None
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None
    match = BASH_NOT_FOUND_RE.fullmatch(text) or DASH_NOT_FOUND_RE.fullmatch(text)
    if match is None:
        return None
    script, line, name = match.group(1), int(match.group(2)), match.group(3)
    if not is_executable_path(script) or name in REFUSED_CAUSE_NAMES:
        return None
    return CommandNotFound(script=script, line=line, name=name)


__all__ = [
    "BASH_NOT_FOUND_RE",
    "CAPABILITY_PROBE_ARG0",
    "CAPABILITY_PROBE_SCRIPT",
    "CAPABILITY_PROBE_TIMEOUT_S",
    "DASH_NOT_FOUND_RE",
    "EXECUTABLE_NAME_RE",
    "EXECUTABLE_PATH_MAX",
    "EXECUTABLE_PATH_RE",
    "OUTPUT_TAIL_MAX_BYTES",
    "PROBE_NO",
    "PROBE_NO_DIGEST",
    "PROBE_YES",
    "PROBE_YES_DIGEST",
    "REFUSED_CAUSE_NAMES",
    "CommandNotFound",
    "capability_probe_argv",
    "capability_probe_step",
    "capability_probe_subject",
    "is_capability_probe",
    "is_executable_name",
    "is_executable_path",
    "nominate",
    "probe_answer",
    "recorded_cause",
]
