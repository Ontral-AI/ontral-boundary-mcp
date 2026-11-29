"""Structured WARNING/INFO events for BM-01, and display masking and escaping for untrusted names.

Every event is logged on the ``ontral_boundary.workspace`` logger as one JSON line
(``{"event", "module", "fields"}``) with ``ensure_ascii``, so a hostile file name can never
start a new log line or carry a terminal escape sequence. The same data is attached to the
record as ``boundary_event`` and ``boundary_fields`` for structured handlers.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Final

from ontral_boundary.contracts.redaction import mask_credentials

LOGGER: Final = logging.getLogger("ontral_boundary.workspace")
MODULE: Final = "BM-01"

_BACKSLASH: Final = chr(0x5C)
# C0 and C1 controls, DEL, the Unicode line and paragraph separators, the bidirectional
# embedding/override/isolate controls that can reorder what a reader sees, and the backslash
# itself (so an escaped name cannot be confused with a real escape sequence).
_UNSAFE_RE: Final = re.compile(
    r"[\x00-\x1f\x7f-\x9f\N{LINE SEPARATOR}\N{PARAGRAPH SEPARATOR}"
    r"\N{LEFT-TO-RIGHT EMBEDDING}-\N{RIGHT-TO-LEFT OVERRIDE}"
    r"\N{LEFT-TO-RIGHT ISOLATE}-\N{POP DIRECTIONAL ISOLATE}\x5c]"
)
MAX_DISPLAY_CHARS: Final = 240
MAX_MASKED_SOURCE: Final = 32_768
"""Longest text :func:`display` masks and shows (Windows long paths reach 32,767); longer is withheld."""


def _escape(match: re.Match[str]) -> str:
    char = match.group()
    return _BACKSLASH * 2 if char == _BACKSLASH else f"{_BACKSLASH}u{ord(char):04x}"


def display(text: str, limit: int = MAX_DISPLAY_CHARS) -> str:
    """``text`` credential-masked, with backslashes, control and bidi characters escaped, cut to ``limit``.

    Every BM-01 error detail and log event shows paths and names through this function only.
    The **full** text is masked with BM-00 ``mask_credentials`` first (Phase D A9), then
    escaped, then cut, so a cut can never leave part of a credential-shaped name behind. A text
    longer than ``MAX_MASKED_SOURCE`` characters (no real path is) is withheld instead: complete
    masking of it is not attempted here, so nothing of it is shown. Callers keep the exact value
    for resolution, snapshots, digests and matching; only this rendering is masked.

    Other Unicode is kept, so ordinary non-ASCII names stay readable. The result never contains
    a newline, an escape character or a lone surrogate (undecodable POSIX name bytes, which
    Python carries as lone surrogates, are written as backslash escapes).
    """
    if len(text) > MAX_MASKED_SOURCE:
        return f"[WITHHELD {len(text)} characters]"
    cleaned = _UNSAFE_RE.sub(_escape, mask_credentials(text).text)
    cleaned = cleaned.encode("utf-8", "backslashreplace").decode("utf-8")
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 3] + "..."


def emit(level: int, event: str, **fields: object) -> None:
    """Log ``event`` with ``fields`` as one ASCII-only JSON line."""
    payload = {"event": event, "module": MODULE, "fields": fields}
    message = json.dumps(payload, ensure_ascii=True, sort_keys=True, default=str)
    LOGGER.log(level, message, extra={"boundary_event": event, "boundary_fields": dict(fields)})
