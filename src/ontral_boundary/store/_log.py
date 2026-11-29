"""Structured store events: one ASCII-only JSON line per event on ``ontral_boundary.store``.

Events name records by ID only. They never carry record contents, key bytes, key paths'
contents or environment-variable values. Every value is a small scalar; strings are cut to
``MAX_FIELD_CHARS`` and ``ensure_ascii`` keeps control characters out of the log line.
"""

from __future__ import annotations

import json
import logging
from typing import Final

LOGGER: Final = logging.getLogger("ontral_boundary.store")
MODULE: Final = "BM-02"
MAX_FIELD_CHARS: Final = 300

FieldValue = str | int | bool | None


def _bounded(value: FieldValue) -> FieldValue:
    if isinstance(value, str) and len(value) > MAX_FIELD_CHARS:
        return value[: MAX_FIELD_CHARS - 3] + "..."
    return value


def emit(level: int, event: str, **fields: FieldValue) -> None:
    """Log ``event`` with scalar ``fields`` as one ASCII JSON line (``{"event","module","fields"}``)."""
    bounded = {key: _bounded(value) for key, value in fields.items()}
    payload = {"event": event, "module": MODULE, "fields": bounded}
    message = json.dumps(payload, ensure_ascii=True, sort_keys=True)
    LOGGER.log(level, message, extra={"boundary_event": event, "boundary_fields": bounded})
