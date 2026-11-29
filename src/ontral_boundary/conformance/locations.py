"""Writable-location discovery: mounts, spec writable paths, standard temp and home, the workdir.

Sources, in precedence order for one ``(service, path)``:

1. container mounts (observed through the sandbox when the backend can inspect them, otherwise the
   statically analysed compose mounts the target carries): ``volume`` for a project volume,
   ``bind-standin`` for a declared-external volume or bind that Boundary runs on a stand-in;
2. the spec's ``isolation.writable_paths`` (``declared``);
3. ``/tmp`` and ``/var/tmp`` (``tmp``), the default user's home (``home``, ``/root`` unless the
   target names one) and the image working directory when known (``workdir``).

Paths come from the spec and the compose file, so they are untrusted text: only absolute,
normalized POSIX paths without control characters or ``..`` are used, at most
:data:`MAX_LOCATIONS` of them; everything dropped is listed in the plan's notes. ``tmpfs`` and
read-only mounts are listed as not persistent or not writable and get no marker.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Final

from ontral_boundary.contracts.records import BoundarySpec

from .ports import LocationKind, Mount

MAX_LOCATIONS: Final = 32
MAX_PATH_CHARS: Final = 1024
STANDARD_TMP: Final = ("/tmp", "/var/tmp")  # noqa: S108 - container paths that are marked, never used on the host
DEFAULT_HOME: Final = "/root"
_CONTROL_RE: Final = re.compile(r"[\x00-\x1f\x7f]")


@dataclass(frozen=True, slots=True)
class Location:
    """``{service, path, kind}`` plus the volume behind it when known."""

    service: str
    path: str
    kind: LocationKind
    volume: str | None = None

    @property
    def key(self) -> str:
        """Root-cause key: the volume when one backs the path, else ``service:path``."""
        return f"volume:{self.volume}" if self.volume else f"path:{self.service}:{self.path}"

    @property
    def label(self) -> str:
        where = f"{self.service}:{self.path}"
        return f"{where} (volume {self.volume})" if self.volume else where

    def as_dict(self) -> dict[str, str | None]:
        return {"service": self.service, "path": self.path, "kind": self.kind, "volume": self.volume}


@dataclass(frozen=True, slots=True)
class LocationPlan:
    """The locations a check marks, and what it left out (and why)."""

    locations: tuple[Location, ...]
    mounts_source: str
    notes: tuple[str, ...] = ()
    dropped: tuple[str, ...] = ()
    unusable: tuple[str, ...] = ()


def clean_path(path: str) -> str | None:
    """``path`` as a normalized absolute POSIX path, or ``None`` when it is unusable."""
    if not path or len(path) > MAX_PATH_CHARS or _CONTROL_RE.search(path) or "\\" in path:
        return None
    if not path.startswith("/"):
        return None
    if any(part == ".." for part in path.split("/")):
        return None
    normalized = posixpath.normpath(path)
    if normalized.startswith("//"):
        normalized = "/" + normalized.lstrip("/")
    return normalized


def within(path: str, prefix: str) -> bool:
    """True when ``path`` equals ``prefix`` or lies below it (component-wise)."""
    if prefix == "/":
        return True
    return path == prefix or path.startswith(prefix.rstrip("/") + "/")


def declared_shared(path: str, spec: BoundarySpec | None) -> str | None:
    """The ``isolation.shared_state`` entry that covers ``path``, if any (declared, authorized sharing)."""
    if spec is None or spec.isolation is None:
        return None
    for entry in spec.isolation.shared_state[:100]:
        clean = clean_path(entry)
        if clean is not None and within(path, clean):
            return clean
    return None


def _bounded(items: list[str], limit: int = 50) -> tuple[str, ...]:
    """At most ``limit`` items; when more exist, the last one says how many were not named (never a silent cut)."""
    if len(items) <= limit:
        return tuple(items)
    return (*items[: limit - 1], f"and {len(items) - (limit - 1)} more")


def _add_mount(
    mount: Mount, known: set[str], notes: list[str], add: Callable[[str, str, LocationKind, str | None], None]
) -> None:
    known.add(mount.service)
    if mount.kind == "tmpfs":
        notes.append(f"{mount.service}:{mount.destination} is tmpfs (not persistent across runs): not marked")
    elif mount.read_only:
        notes.append(f"{mount.service}:{mount.destination} is mounted read-only: not marked")
    else:
        add(mount.service, mount.destination, _mount_kind(mount), mount.name)


def _mount_kind(mount: Mount) -> LocationKind:
    return "bind-standin" if (mount.standin or mount.external or mount.kind == "bind") else "volume"


def discover(
    *,
    agent_service: str,
    spec: BoundarySpec | None,
    mounts: Sequence[Mount],
    mounts_source: str,
    workdir: str | None = None,
    home: str | None = None,
    services: Iterable[str] = (),
) -> LocationPlan:
    """Plan the marker locations for one check (see the module docstring for precedence and bounds)."""
    found: dict[tuple[str, str], Location] = {}
    notes: list[str] = []
    dropped: list[str] = []
    unusable: list[str] = []
    known_services = {agent_service, *services}
    usable = [m for m in list(mounts)[:200] if m.kind != "tmpfs" and clean_path(m.destination)]

    def backing(service: str, path: str) -> str | None:
        """The volume mounted at or above ``path`` in ``service`` (longest destination wins)."""
        best: Mount | None = None
        for mount in usable:
            dest = clean_path(mount.destination) or "/"
            longer = best is None or len(dest) > len(clean_path(best.destination) or "/")
            if mount.service == service and mount.name and within(path, dest) and longer:
                best = mount
        return best.name if best else None

    def add(service: str, raw: str, kind: LocationKind, volume: str | None = None) -> None:
        path = clean_path(raw)
        if path is None or path == "/":
            unusable.append(f"{service}:{raw[:80]!a}")
            return
        if (service, path) in found:
            return
        if len(found) >= MAX_LOCATIONS:
            dropped.append(f"{service}:{path}")
            return
        found[(service, path)] = Location(
            service=service, path=path, kind=kind, volume=volume or backing(service, path)
        )

    if len(mounts) > 200:
        dropped.extend(f"{m.service}:{m.destination}" for m in list(mounts)[200:])
    # Priority: declared-external volumes (the production-shared ones), then the spec's writable
    # paths, then the other mounts, then temp, home and the workdir.
    ordered = sorted(list(mounts)[:200], key=lambda m: 0 if (m.external or m.standin) else 2)
    for mount in [m for m in ordered if m.external or m.standin]:
        _add_mount(mount, known_services, notes, add)
    if spec is not None and spec.isolation is not None:
        for raw in spec.isolation.writable_paths[:200]:
            add(agent_service, raw, "declared")
    for mount in [m for m in ordered if not (m.external or m.standin)]:
        if mount.service not in known_services:
            known_services.add(mount.service)
        if mount.kind == "tmpfs":
            notes.append(f"{mount.service}:{mount.destination} is tmpfs (not persistent across runs): not marked")
            continue
        if mount.read_only:
            notes.append(f"{mount.service}:{mount.destination} is mounted read-only: not marked")
            continue
        add(mount.service, mount.destination, _mount_kind(mount), mount.name)
    for raw in STANDARD_TMP:
        add(agent_service, raw, "tmp")
    add(agent_service, home or DEFAULT_HOME, "home")
    if workdir:
        add(agent_service, workdir, "workdir")
    return LocationPlan(
        locations=tuple(found.values()),
        mounts_source=mounts_source,
        notes=tuple(notes[:50]),
        dropped=_bounded(dropped),
        unusable=_bounded(unusable),
    )


__all__ = [
    "DEFAULT_HOME",
    "MAX_LOCATIONS",
    "STANDARD_TMP",
    "Location",
    "LocationPlan",
    "clean_path",
    "declared_shared",
    "discover",
    "within",
]
