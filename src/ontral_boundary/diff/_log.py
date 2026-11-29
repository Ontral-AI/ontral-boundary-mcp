"""BM-12 events: one ASCII-only JSON line each on the ``ontral_boundary.diff`` logger."""

from __future__ import annotations

import json
import logging
from typing import Final

LOGGER: Final = logging.getLogger("ontral_boundary.diff")


def emit(level: int, event: str, **fields: object) -> None:
    """Log ``event`` with ``fields`` (IDs, kinds and counts only; never paths or file contents).

    The same data is attached to the record as ``boundary_event`` and ``boundary_fields``.
    """
    payload = {"event": event, "module": "BM-12", "fields": fields}
    LOGGER.log(
        level,
        json.dumps(payload, ensure_ascii=True, sort_keys=True, default=str),
        extra={"boundary_event": event, "boundary_fields": dict(fields)},
    )
