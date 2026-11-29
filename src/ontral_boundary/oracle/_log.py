"""Structured BM-07 events: one ASCII-only JSON line per event on ``ontral_boundary.oracle``.

Events carry run IDs, requirement IDs, outcomes, mechanisms, reward values, durations and digests
only. They never carry oracle output, environment values, credentials or file contents.
"""

from __future__ import annotations

import json
import logging
from typing import Final

LOGGER: Final = logging.getLogger("ontral_boundary.oracle")
MODULE: Final = "BM-07"
MAX_FIELD_CHARS: Final = 600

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
