"""Placed markers and the residual rule, shared by the check lifecycle and the marker passes."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final

from . import markers as mk
from .locations import Location

PERSISTENT_KINDS: Final = ("volume", "bind-standin", "declared")


@dataclass(frozen=True, slots=True)
class Placed:
    """A marker a check wrote (its content stays in memory only), its record and its location."""

    marker: mk.Marker
    record: mk.MarkerRecord
    location: Location


def residual_markers(placed: Iterable[Placed]) -> list[str]:
    """IDs of markers that may remain: written to a possibly persistent location and never removed.

    Markers in container-local paths (``tmp``, ``home``, ``workdir``) end with their container; a
    marker another run found absent did not persist. Every other written marker whose removal was
    not confirmed is residual: BM-05's ``end_audit`` removes per-audit stand-ins (the recovery
    sweep), and the cleanup status says so.
    """
    return [
        p.record.marker_id
        for p in placed
        if p.record.write in ("written", "unknown")
        and (p.location.kind in PERSISTENT_KINDS or p.location.volume is not None)
        and p.record.removal not in ("removed", "absent")
        and p.record.find != "absent"
    ]


__all__ = ["PERSISTENT_KINDS", "Placed", "residual_markers"]
