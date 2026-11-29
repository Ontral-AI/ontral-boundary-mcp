"""The oracle exit-code and JSON-output protocol (frozen BM-07 interface).

An executable oracle runs in the sandbox's verification phase. Its result is read as follows:

1. It timed out: UNKNOWN, reason ``timeout``. Nothing it printed is trusted.
2. It has no exit code (killed or cancelled): UNKNOWN, reason ``no exit code``.
3. Its stdout is exactly one JSON object (surrounding whitespace allowed) of at most 64 KiB, with
   ``outcome`` one of ``SATISFIED``, ``VIOLATED``, ``UNKNOWN`` and an optional ``evidence``
   object and no other key: the JSON outcome wins over the exit code ("valid JSON precedence").
4. Otherwise the exit code is authoritative: 0 SATISFIED, 1 VIOLATED, any other UNKNOWN with
   reason ``exit <code>``. Oversized or malformed JSON is ignored, and the reason says so.

The parse is bounded: at most 64 KiB is decoded, duplicate keys, ``NaN``/``Infinity`` and
excessive nesting make the details malformed, and decoding never raises. A crash or a timeout is
never VIOLATED.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Final, Literal

from ontral_boundary.contracts.canonical import canonical_json
from ontral_boundary.contracts.enums import IndependentOutcome

MAX_DETAILS_BYTES: Final = 64 * 1024
JSON_OUTCOMES: Final = frozenset(
    {IndependentOutcome.SATISFIED, IndependentOutcome.VIOLATED, IndependentOutcome.UNKNOWN}
)
EXIT_OUTCOMES: Final = {0: IndependentOutcome.SATISFIED, 1: IndependentOutcome.VIOLATED}
TIMEOUT_REASON: Final = "timeout"
NO_EXIT_REASON: Final = "no exit code"
OVERSIZED_NOTE: Final = (
    "JSON details exceed the 64 KiB cap or the captured output was truncated; details truncated and ignored; "
    "exit code used"
)
MALFORMED_NOTE: Final = "malformed JSON details ignored; exit code used"
UNAVAILABLE_NOTE: Final = "stdout not available; exit code used"

Source = Literal["json", "exit_code", "timeout", "no_exit"]


class MalformedJsonError(ValueError):
    """Bytes that are not one well-formed, bounded JSON value."""


def _reject_constant(name: str) -> Any:
    raise MalformedJsonError(f"non-finite constant {name}")


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise MalformedJsonError("duplicate key")
        out[key] = value
    return out


def load_bounded_json(data: bytes, max_bytes: int) -> Any:
    """Decode ``data`` as one strict JSON value, or raise :class:`MalformedJsonError`.

    Refuses more than ``max_bytes``, invalid UTF-8, duplicate keys, ``NaN``/``Infinity`` and
    nesting deep enough to exhaust the parser's recursion. Never evaluates anything.
    """
    if len(data) > max_bytes:
        raise MalformedJsonError("too large")
    try:
        text = data.decode("utf-8")
        return json.loads(text, object_pairs_hook=_unique_pairs, parse_constant=_reject_constant)
    except MalformedJsonError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise MalformedJsonError(type(exc).__name__) from None


@dataclass(frozen=True, slots=True)
class ProtocolResult:
    """How one oracle execution maps to an independent outcome.

    ``details`` are the bytes to store by digest: the canonical JSON object when the JSON was valid,
    the first 64 KiB of an oversized output (``details_truncated``), else ``None``.
    """

    outcome: IndependentOutcome
    reason: str
    source: Source
    details: bytes | None = None
    details_truncated: bool = False


def _details(stdout: bytes | None, stdout_truncated: bool) -> tuple[dict[str, Any] | None, str | None, bytes | None]:
    """The valid JSON object, a note about ignored details, and the bytes to keep as details."""
    if stdout is None:
        return None, UNAVAILABLE_NOTE, None
    text = stdout.strip()
    if not text.startswith(b"{"):
        return None, None, None
    if stdout_truncated or len(text) > MAX_DETAILS_BYTES:
        return None, OVERSIZED_NOTE, text[:MAX_DETAILS_BYTES]
    try:
        value = load_bounded_json(text, MAX_DETAILS_BYTES)
    except MalformedJsonError:
        return None, MALFORMED_NOTE, None
    if not isinstance(value, dict) or not set(value) <= {"outcome", "evidence"}:
        return None, MALFORMED_NOTE, None
    if value.get("outcome") not in {o.value for o in JSON_OUTCOMES}:
        return None, MALFORMED_NOTE, None
    if "evidence" in value and not isinstance(value["evidence"], dict):
        return None, MALFORMED_NOTE, None
    try:
        details = canonical_json(value)
    except (TypeError, ValueError):  # floats or out-of-range numbers: keep the bytes as written
        details = text
    return value, None, details


def interpret(
    *, exit_code: int | None, timed_out: bool, stdout: bytes | None, stdout_truncated: bool = False
) -> ProtocolResult:
    """Map one oracle execution to SATISFIED, VIOLATED or UNKNOWN (see the module docstring).

    ``stdout`` is ``None`` when the captured output is not available (the exit code then decides);
    ``stdout_truncated`` is the backend's capture flag (truncated output is never parsed). Never raises.
    """
    if timed_out:
        return ProtocolResult(IndependentOutcome.UNKNOWN, TIMEOUT_REASON, "timeout")
    if exit_code is None:
        return ProtocolResult(IndependentOutcome.UNKNOWN, NO_EXIT_REASON, "no_exit")
    value, note, details = _details(stdout, stdout_truncated)
    if value is not None:
        outcome = IndependentOutcome(value["outcome"])
        return ProtocolResult(outcome, f"oracle JSON outcome {outcome.value} (exit {exit_code})", "json", details)
    outcome = EXIT_OUTCOMES.get(exit_code, IndependentOutcome.UNKNOWN)
    reason = f"exit {exit_code}" if note is None else f"exit {exit_code}; {note}"
    return ProtocolResult(outcome, reason, "exit_code", details, details_truncated=details is not None)


__all__ = [
    "EXIT_OUTCOMES",
    "JSON_OUTCOMES",
    "MALFORMED_NOTE",
    "MAX_DETAILS_BYTES",
    "NO_EXIT_REASON",
    "OVERSIZED_NOTE",
    "TIMEOUT_REASON",
    "UNAVAILABLE_NOTE",
    "MalformedJsonError",
    "ProtocolResult",
    "interpret",
    "load_bounded_json",
]
