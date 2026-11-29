"""Display forms of environment-derived strings: mask the full text first, then clip.

Internal identity (change detection, dependency resolution, ``environment_id``) always uses the
exact paths and digests. Every string that leaves BM-12 (``changed``, ``unclassified_changes``,
reasons, limitations, the persisted ``BoundaryDiff``, error details) goes through
:func:`shown`, which applies BM-00 ``mask_credentials`` to the **complete** text before any
clipping, so a credential that straddles a clip boundary is never emitted partially.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Final

from ontral_boundary.contracts.redaction import mask_credentials

ELLIPSIS: Final = "..."
_CONTROL: Final = dict.fromkeys((*range(0, 32), 127), "?")


def clip(text: str, limit: int) -> str:
    """``text`` cut to at most ``limit`` characters (with ``...``); only for already-masked text."""
    if len(text) <= limit:
        return text
    if limit <= len(ELLIPSIS):
        return text[:limit]
    return text[: limit - len(ELLIPSIS)] + ELLIPSIS


@dataclass(slots=True)
class Shown:
    """Counts what masking changed while a diff's output is built (never the masked values)."""

    masked: int = 0
    masked_paths: set[str] = field(default_factory=set)
    _paths: dict[str, str] = field(default_factory=dict)

    def text(self, raw: str, limit: int) -> str:
        """``raw`` masked in full, control characters replaced, then clipped to ``limit``."""
        result = mask_credentials(raw)
        if result.count:
            self.masked += 1
        return clip(result.text.translate(_CONTROL), limit)

    def path(self, raw: str, limit: int = 1024) -> str:
        """A display path: like :meth:`text`, and remembered (by exact path) when it was masked.

        The full masked form is computed once per exact path; clipping applies afterwards.
        """
        full = self._paths.get(raw)
        if full is None:
            result = mask_credentials(raw)
            if result.count:
                self.masked_paths.add(raw)
            full = self._paths[raw] = result.text.translate(_CONTROL)
        return clip(full, limit)


def shown(raw: str, limit: int) -> str:
    """One-off display form of ``raw`` (mask the full text, then clip)."""
    return Shown().text(raw, limit)


__all__ = ["Shown", "clip", "shown"]
