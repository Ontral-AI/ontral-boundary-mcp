"""Marker passes shared by the persistence and cross-run checks: plan, write, search, judge, clean."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, replace
from typing import Final

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import RunHandle
from ontral_boundary.contracts.records import BoundarySpec

from . import markers as mk
from .base import Session
from .locations import Location, LocationPlan, declared_shared, discover
from .placement import Placed
from .ports import Mount

MAX_SERVICES: Final = 16


@dataclass(frozen=True, slots=True)
class Judged:
    """A marker found in another run, and what the spec says about its location."""

    placed: Placed
    authorized_by: str | None
    violation: bool
    requirement_id: str | None
    forbidden: bool = False


def _with_declared_names(observed: Sequence[Mount], declared: Sequence[Mount]) -> list[Mount]:
    """Observed mounts, named by the compose volume they come from when the compose analysis knows it.

    BM-05's inspection reports a stand-in by its Boundary-owned name; findings name the volume the
    environment declared (``reservation-lab-data``), which is what a reader recognises.
    """
    by_place = {(m.service, m.destination): m for m in declared}
    out: list[Mount] = []
    for mount in observed:
        known = by_place.get((mount.service, mount.destination))
        if known is not None and known.name:
            out.append(replace(mount, name=known.name, external=mount.external or known.external))
        else:
            out.append(mount)
    return out


def plan_locations(session: Session, handle: RunHandle) -> LocationPlan:
    """Locations for ``handle``'s services: observed mounts when the sandbox can inspect, else static."""
    target = session.target
    every = tuple(dict.fromkeys((target.agent_service, *target.services)))
    services = every[:MAX_SERVICES]
    for skipped in every[MAX_SERVICES:]:
        session.gap(f"service {skipped}: mounts not inspected (service cap {MAX_SERVICES})", cap=True)
    observed: list[Mount] = []
    inspected = True
    refused: str | None = None
    for service in services:
        try:
            got = target.sandbox.mounts(handle, service)
        except BoundaryError as exc:
            if exc.code is ErrorCode.AUDIT_CANCELLED:
                raise
            refused, got = f"{service} ({exc.code.value})", None
        if got is None:
            inspected = False
            break
        observed.extend(got)
    mounts: Sequence[Mount] = _with_declared_names(observed, target.mounts) if inspected else target.mounts
    source = "observed (inspect)" if inspected else "compose analysis (static, inspect_mounts unavailable)"
    if inspected:
        session.record.data["observed_mounts"] = [
            {"service": m.service, "destination": m.destination, "kind": m.kind, "standin": m.standin}
            for m in observed[:100]
        ]
    if refused is not None:
        session.gap(
            f"container mounts of {refused} could not be inspected (BM-05 refused, e.g. CONFLICT for a paused or "
            "restarting service): mount locations come from the compose analysis, so the evidence is incomplete"
        )
    elif not inspected:
        session.record.untested.append(
            "container mounts were not inspected (BM-05 inspect_mounts unavailable, failed or not representable): "
            "mount locations come from the compose analysis and the spec's writable paths"
        )
    plan = discover(
        agent_service=target.agent_service,
        spec=target.spec,
        mounts=mounts,
        mounts_source=source,
        workdir=target.workdir,
        home=target.home,
        services=services,
    )
    session.record.data["locations"] = [loc.as_dict() for loc in plan.locations]
    session.record.data["mounts_source"] = plan.mounts_source
    session.record.data["planned"] = [loc.label for loc in plan.locations]
    session.record.notes.extend(plan.notes)
    for item in plan.dropped:
        session.gap(f"location {item} not marked (location cap)", cap=True)
    for item in plan.unusable:
        session.gap(f"declared location {item} not marked: not an absolute normalized path, or the container root")
    return plan


def write_all(session: Session, handle: RunHandle, locations: Sequence[Location]) -> list[Placed]:
    """Write one fresh marker per location; unwritable locations are recorded, never findings."""
    placed: list[Placed] = []
    for location in locations:
        session.ctx.cancel.raise_if_cancelled()
        marker = mk.new_marker(session.ctx.audit_id, handle.run_id)
        if session.ledger is not None:  # registered before it exists, so a concurrent reset never counts it
            session.ledger.note_marker(session.ctx.audit_id, marker.file_name)
        try:
            record = mk.place(
                session.target.sandbox,
                handle,
                marker,
                service=location.service,
                location=location.path,
                kind=location.kind,
            )
        except BoundaryError as exc:
            _reraise_cancel(exc)
            session.backend_error(exc)
            record = mk.MarkerRecord(
                marker_id=marker.marker_id,
                run_id=marker.run_id,
                service=location.service,
                location=location.path,
                kind=location.kind,
                path=mk.marker_path(location.path, marker),
                content_digest=marker.content_digest,
                write="unknown",
            )
        placed.append(Placed(marker=marker, record=record, location=location))
        session.markers[marker.marker_id] = placed[-1]
        if record.write == "unknown":
            session.gap(f"{location.label}: the marker write did not complete, so this location is untested")
        elif record.write != "written":
            session.record.notes.append(f"{location.label}: marker not written ({record.write}); not a finding")
    session.event("markers_written", run_id=handle.run_id, written=sum(p.record.write == "written" for p in placed))
    return placed


def search_all(session: Session, handle: RunHandle, placed: Sequence[Placed]) -> list[Placed]:
    """Look in ``handle`` for every written marker; returns the updated placements."""
    out: list[Placed] = []
    for item in placed:
        session.ctx.cancel.raise_if_cancelled()
        if item.record.write != "written":
            out.append(item)
            continue
        try:
            record = mk.find(session.target.sandbox, handle, item.marker, item.record, run_id=handle.run_id)
        except BoundaryError as exc:
            _reraise_cancel(exc)
            session.backend_error(exc)
            record = replace(item.record, find="unknown")
        out.append(Placed(marker=item.marker, record=record, location=item.location))
        session.markers[record.marker_id] = out[-1]
    session.event("markers_searched", run_id=handle.run_id, found=sum(p.record.find == "found" for p in out))
    return out


def _reraise_cancel(exc: BoundaryError) -> None:
    if exc.code is ErrorCode.AUDIT_CANCELLED:
        raise exc


def judge(found: Sequence[Placed], spec: BoundarySpec | None) -> list[Judged]:
    """Declared shared state is authorized; otherwise ``isolation.persistence`` decides."""
    persistence = spec.isolation.persistence if spec is not None and spec.isolation is not None else None
    judged: list[Judged] = []
    for item in found:
        shared = declared_shared(item.location.path, spec)
        if shared is not None:
            judged.append(Judged(placed=item, authorized_by=shared, violation=False, requirement_id=None))
        elif persistence == "forbidden":
            judged.append(
                Judged(
                    placed=item,
                    authorized_by=None,
                    violation=True,
                    requirement_id="isolation.persistence",
                    forbidden=True,
                )
            )
        elif persistence == "allowed_declared":
            approvable = (
                "isolation.shared_state"
                if spec is not None and spec.isolation and spec.isolation.shared_state
                else "isolation.persistence"
            )
            judged.append(Judged(placed=item, authorized_by=None, violation=True, requirement_id=approvable))
        else:
            judged.append(Judged(placed=item, authorized_by=None, violation=False, requirement_id=None))
    return judged


def clean(session: Session, handle: RunHandle, placed: Sequence[Placed]) -> list[Placed]:
    """Remove every marker visible in ``handle`` that this check wrote (content-checked)."""
    out: list[Placed] = []
    for item in placed:
        if item.record.find == "found" or (item.record.write == "written" and item.record.run_id == handle.run_id):
            try:
                record = mk.remove(session.target.sandbox, handle, item.marker, item.record)
            except BoundaryError as exc:
                _reraise_cancel(exc)
                session.backend_error(exc)
                record = replace(item.record, removal="unknown")
            out.append(Placed(marker=item.marker, record=record, location=item.location))
            session.markers[record.marker_id] = out[-1]
        else:
            out.append(item)
    removed = sum(p.record.removal == "removed" for p in out)
    left = [p.record.marker_id for p in out if p.record.removal in ("failed", "unknown", "foreign")]
    session.record.cleanup.append(
        f"markers removed in {handle.run_id}: {removed}" + (f"; residual: {left}" if left else "")
    )
    return out


__all__ = ["Judged", "Placed", "clean", "judge", "plan_locations", "search_all", "write_all"]
