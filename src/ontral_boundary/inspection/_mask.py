"""Credential masking for environment-derived text (shared rule 16), through BM-00's public API.

Environment text (instruction excerpts, file names, compose names, notes about them) can hold
secrets. BM-06 passes every such string through BM-00's ``mask_credentials`` before it is
persisted or returned; Boundary-generated identifiers and digests are left as they are.

Clipping comes after masking everywhere (:func:`shown`): a secret cut first would leave a partial
token that no detector recognises later.

Masking never lengthens a string past its original length: a short secret replaced by
``[REDACTED]`` could otherwise overflow a contract length limit that the original met. Cutting
the tail of a masked string keeps no secret, because the secret's span was already replaced.
"""

from __future__ import annotations

from typing import Any, Final

from ontral_boundary.adapters.base import display
from ontral_boundary.contracts.redaction import REDACTED, mask_credentials

_KEEP: Final = frozenset(
    {
        "schema_version",
        "environment_id",
        "digest",
        "instruction_digest",
        "rule",
        "level",
        "hint_category",
        "adapter",
        "adapter_version",
        "format_version",
        "component_class",
        "pinned_by_digest",
        "untrusted",
    }
)
"""Fields that hold Boundary-generated values, never environment text."""


def masked(text: str) -> str:
    """``text`` with credential-looking substrings replaced by ``[REDACTED]`` (never longer)."""
    if not text:
        return text
    out = mask_credentials(text).text
    return out if len(out) <= len(text) else out[: len(text)]


def shown(text: str, limit: int = 200) -> str:
    """``text`` masked first, then escaped and clipped to ``limit`` characters (BM-04 ``display``)."""
    return display(masked(text), limit)


def mask_json(value: Any, key: str | None = None) -> Any:
    """A copy of JSON-ready ``value`` with every string value masked (keys are kept)."""
    if isinstance(value, str):
        return value if key in _KEEP else masked(value)
    if isinstance(value, list | tuple):
        return [mask_json(item, key) for item in value]
    if isinstance(value, dict):
        return {k: mask_json(v, k) for k, v in value.items()}
    return value


def markers(value: Any) -> int:
    """How many ``[REDACTED]`` markers the strings of JSON-ready ``value`` contain."""
    if isinstance(value, str):
        return value.count(REDACTED)
    if isinstance(value, list | tuple):
        return sum(markers(item) for item in value)
    if isinstance(value, dict):
        return sum(markers(v) for v in value.values())
    return 0


__all__ = ["markers", "mask_json", "masked", "shown"]
