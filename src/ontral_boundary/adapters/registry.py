"""Adapter registry: entry-point discovery, fixed detection order and ``adapter="auto"``.

Adapters register under the ``ontral_boundary.adapters`` entry-point group (the package
declares ``harbor = "ontral_boundary.adapters.harbor:HarborAdapter"``). :func:`discover` loads
each one once per process and caches it. A class is constructed without arguments; an instance
is used as it is. Detection order is fixed: entry-point names in ascending order.

:func:`resolve` runs ``detect`` on every installed adapter in that order. It returns the one
adapter that recognizes the directory, or raises UNSUPPORTED_ENVIRONMENT. The message names
every adapter tried and what it looked for, and says when several adapters matched (ambiguous)
or none did. Nothing is executed: adapters only detect statically.
"""

from __future__ import annotations

import importlib.metadata
import threading
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from ontral_boundary.contracts.errors import BoundaryError, wrap_exception
from ontral_boundary.contracts.ports import DetectResult, EnvironmentAdapter, SafePathRef

from .base import log_event, masked_clip, masked_display, unsupported

ENTRY_POINT_GROUP: Final = "ontral_boundary.adapters"
AUTO: Final = "auto"


@dataclass(frozen=True, slots=True)
class InstalledAdapter:
    """One entry point: its name, target, distribution, the loaded adapter or the load error."""

    name: str
    target: str
    distribution: str | None
    distribution_version: str | None
    adapter: EnvironmentAdapter | None
    error: str | None = None

    @property
    def version(self) -> str | None:
        """The adapter's own ``version`` (``None`` when it failed to load)."""
        return self.adapter.version if self.adapter is not None else None


_LOCK: Final = threading.Lock()
_CACHE: dict[str, tuple[InstalledAdapter, ...]] = {}


def discover(*, refresh: bool = False) -> tuple[InstalledAdapter, ...]:
    """Installed adapters in detection order (cached per process; ``refresh`` reloads).

    A plugin that fails to load or does not satisfy ``EnvironmentAdapter`` is listed with
    ``adapter=None`` and an ``error`` (the exception type only, never its message).
    """
    with _LOCK:
        if refresh or ENTRY_POINT_GROUP not in _CACHE:
            _CACHE[ENTRY_POINT_GROUP] = _load_all()
        return _CACHE[ENTRY_POINT_GROUP]


def clear_cache() -> None:
    """Forget the discovered adapters (the next :func:`discover` reloads them)."""
    with _LOCK:
        _CACHE.clear()


def installed_versions() -> dict[str, str | None]:
    """``{adapter name: adapter version}`` for version reporting (``None`` if it failed to load)."""
    return {item.name: item.version for item in discover()}


def _load_all() -> tuple[InstalledAdapter, ...]:
    found: dict[str, InstalledAdapter] = {}
    for ep in sorted(importlib.metadata.entry_points(group=ENTRY_POINT_GROUP), key=lambda e: e.name):
        if ep.name in found:
            continue
        dist = getattr(ep, "dist", None)
        dist_name = dist.metadata["Name"] if dist is not None else None
        dist_version = dist.version if dist is not None else None
        try:
            loaded = ep.load()
            adapter = loaded() if isinstance(loaded, type) else loaded
        except Exception as exc:  # noqa: BLE001 - a broken plugin is listed, never trusted
            found[ep.name] = InstalledAdapter(ep.name, ep.value, dist_name, dist_version, None, type(exc).__name__)
            log_event("adapter.load_failed", adapter=ep.name, error=type(exc).__name__)
            continue
        if not isinstance(adapter, EnvironmentAdapter):
            found[ep.name] = InstalledAdapter(
                ep.name, ep.value, dist_name, dist_version, None, "does not implement EnvironmentAdapter"
            )
            continue
        found[ep.name] = InstalledAdapter(ep.name, ep.value, dist_name, dist_version, adapter)
    return tuple(found.values())


def resolve(
    root: SafePathRef, requested: str = AUTO, *, adapters: Sequence[EnvironmentAdapter] | None = None
) -> EnvironmentAdapter:
    """The adapter for ``root``: the one named by ``requested``, or the single one that detects it.

    ``adapters`` replaces the installed set (tests, or a composition root that injects its own).
    They are tried in ascending ``name`` order.

    Raises:
        UNSUPPORTED_ENVIRONMENT: the requested adapter is not installed or does not recognize
            ``root``; with ``auto``, no adapter or more than one adapter recognizes it. The
            message lists the adapters tried and what each looked for.
        SCOPE_VIOLATION / INPUT_TOO_LARGE: raised by an adapter's ``detect``; never swallowed.
        INTERNAL_ERROR: an adapter's ``detect`` failed unexpectedly (correlation ID only).
    """
    candidates = sorted(adapters if adapters is not None else _usable(), key=lambda a: a.name)
    where = masked_display(getattr(root, "rel_path", "the environment"), 120)
    if requested != AUTO:
        named = [a for a in candidates if a.name == requested]
        if not named:
            installed = ", ".join(a.name for a in candidates) or "none"
            raise unsupported(f"adapter {masked_display(requested, 32)!r} is not installed (installed: {installed})")
        result = _detect(named[0], root)
        if not result.detected:
            raise unsupported(f"adapter {named[0].name} does not recognize {where} ({_looked_for(result)})")
        return named[0]
    matched: list[EnvironmentAdapter] = []
    tried: list[str] = []
    for adapter in candidates:
        result = _detect(adapter, root)
        if result.detected:
            matched.append(adapter)
        else:
            tried.append(f"{adapter.name} ({_looked_for(result)})")
    if len(matched) == 1:
        return matched[0]
    if matched:
        names = ", ".join(a.name for a in matched)
        raise unsupported(f"{where} is ambiguous: adapters {names} all recognize it; pass adapter=<name>")
    listing = "; ".join(tried) or "no adapter is installed"
    raise unsupported(masked_clip(f"no installed adapter recognizes {where}; tried {listing}", 400))


def _usable() -> list[EnvironmentAdapter]:
    return [item.adapter for item in discover() if item.adapter is not None]


def _detect(adapter: EnvironmentAdapter, root: SafePathRef) -> DetectResult:
    try:
        return adapter.detect(root)
    except BoundaryError:
        raise
    except Exception as exc:
        wrapped = wrap_exception(exc)
        log_event("adapter.detect_failed", adapter=adapter.name, correlation_id=wrapped.correlation_id)
        raise wrapped from exc


def _looked_for(result: DetectResult) -> str:
    return masked_clip("; ".join(result.reasons) or "no reason given", 200)


__all__ = [
    "AUTO",
    "ENTRY_POINT_GROUP",
    "InstalledAdapter",
    "clear_cache",
    "discover",
    "installed_versions",
    "resolve",
]
