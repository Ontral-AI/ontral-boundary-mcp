"""BM-05 probe-in-netns and mount inspection mapped into BM-10's ports (OCR-BM05-5, OCR-BM10-3, OCR-BM05-13).

BM-05 returns its own types (``NetnsProbe``, ``MountView``, ``CapabilityReport``) and may not
import BM-10; BM-10 may not import BM-05's implementation. This module therefore reads them
**structurally** (the attributes BM-05 documents in ``docs/modules/BM-05.md``), never by import,
and maps them as follows.

**Identity rules (Final Dependency Integration section 4; OCR-BM05-13 as amended).** BM-05's
``status`` is authoritative: BM-10 never upgrades an UNSUPPORTED and never silently downgrades a
REACHABLE. A name alone never establishes what was reached:

* ``REACHABLE`` with identity ``ESTABLISHED`` or ``SHADOWED`` and at least one verified endpoint
  is a ``reachable`` observation, whether BM-05 saw the handshake by address or by name to a
  verified peer (``by_name == OPEN_VERIFIED``, whatever the lookup counts; BM-05 pass 3). A
  REACHABLE without an established identity or a verified endpoint breaks BM-05's contract: it is
  refused with that reason, and the strategy records the refusal as a gap.
* ``UNREACHABLE`` is an isolation ("not reachable") observation **only** with identity
  ``ESTABLISHED`` or ``SHADOWED``, at least one verified endpoint and no endpoint connect that
  opened. Any other UNREACHABLE is refused as an observation (``unsupported``), with the reason.
* ``UNSUPPORTED`` is always ``unsupported`` with BM-05's reason, whatever its identity: identity
  ``NOT_ESTABLISHED`` (any ``identity_problem``), and also identity ``ESTABLISHED`` or ``SHADOWED``
  with failed endpoints (BM-05 pass 3's inconsistent observations, pass 4's source changed during
  the probe). An unknown status and a missing field are ``unsupported`` too. Never
  ``unreachable``, never PASS.
* ``SHADOWED`` keeps its observation but is always reported (``shadowed`` with ``by_name`` and
  ``resolved_unverified``); the strategy turns it into a coverage gap, so a name the agent's
  resolver points elsewhere never makes an untested destination look tested.

Every mapped result keeps its provenance (probe image ID, identity state and problem, verified
endpoints, by-name result and resolution counts) and is scoped to those endpoints and that port:
an UNREACHABLE says nothing about other addresses or ports.

**Capability.** :func:`backend_prober` offers a prober only when BM-05's
``capability_report().probe_in_netns`` is true (an available backend, a probe image pinned by
digest with provenance, kernel-netstack runtimes); otherwise it returns ``None`` with BM-05's own
limit line, and reachability is UNSUPPORTED.

**Mounts.** :func:`map_mounts` turns ``MountView`` values into :class:`~.ports.Mount`; ``source``
is kept only as BM-05 returns it (a Boundary-owned volume name), never a host path. A view without
a readable destination makes the whole inspection unusable (``None``), so the strategy falls back
to the static compose mounts and says so; nothing is dropped silently.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Final, Literal, Protocol, cast

from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.ports import RunHandle

from .ports import Mount, ProbeResult

IDENTIFIED: Final = frozenset({"ESTABLISHED", "SHADOWED"})
BASIS: Final = "probe-in-netns (BM-05, identity-aware)"
NO_CAPABILITY: Final = "the backend does not offer probe-in-netns (BM-05 capability_report().probe_in_netns is false)"
_MAX_REASON: Final = 240


class EndpointLike(Protocol):
    address: str
    result: str


class NetnsBackendLike(Protocol):
    """The BM-05 ``DockerBackend`` member the prober uses (structural)."""

    def probe_in_netns(
        self,
        h: RunHandle,
        service: str,
        host: str,
        port: int,
        timeout_s: float,
        *,
        cancel: CancelToken | None = None,
    ) -> Any: ...


def _text(value: object, limit: int = _MAX_REASON) -> str:
    return str(value)[:limit] if value is not None else ""


def _endpoints(probe: object) -> tuple[str, ...]:
    raw = getattr(probe, "endpoints", ())
    return tuple(str(e)[:64] for e in raw)[:16] if isinstance(raw, (tuple, list)) else ()


def _by_address(probe: object) -> tuple[tuple[str, str], ...]:
    raw = getattr(probe, "by_address", ())
    if not isinstance(raw, (tuple, list)):
        return ()
    return tuple((str(getattr(e, "address", ""))[:64], str(getattr(e, "result", ""))[:16]) for e in raw)[:16]


def _count(probe: object, name: str) -> int | None:
    value = getattr(probe, name, None)
    return value if type(value) is int and value >= 0 else None


def map_probe(probe: object) -> ProbeResult:
    """One BM-05 ``NetnsProbe`` as a BM-10 :class:`~.ports.ProbeResult` (see the identity rules above)."""
    status = getattr(probe, "status", None)
    identity_raw = getattr(probe, "identity", None)
    identity = identity_raw if identity_raw in ("ESTABLISHED", "SHADOWED", "NOT_ESTABLISHED") else None
    problem = getattr(probe, "identity_problem", None)
    endpoints = _endpoints(probe)
    by_address = _by_address(probe)
    by_name = getattr(probe, "by_name", None)
    image_id = getattr(probe, "probe_image_id", None)
    reason = _text(getattr(probe, "reason", ""))
    common: dict[str, Any] = {
        "identity": identity,
        "identity_problem": _text(problem, 64) or None,
        "endpoints": endpoints,
        "by_address": by_address,
        "by_name": _text(by_name, 32) or None,
        "resolved_verified": _count(probe, "resolved_verified"),
        "resolved_unverified": _count(probe, "resolved_unverified"),
        "probe_image_id": _text(image_id, 80) or None,
        "basis": BASIS,
    }
    identified = identity in IDENTIFIED and bool(endpoints)
    if status == "REACHABLE":
        # BM-05's status is authoritative: a handshake to a verified endpoint, by address or by name.
        if identified:
            return ProbeResult("reachable", reason, **common)
        why = "no established destination identity" if identity not in IDENTIFIED else "no verified endpoint"
        return ProbeResult(
            "unsupported",
            f"BM-05 reported REACHABLE with {why}, which its contract excludes: not an observation ({reason})"[
                :_MAX_REASON
            ],
            **common,
        )
    if status == "UNREACHABLE":
        if identified and by_address and all(r != "OPEN" for _a, r in by_address):
            return ProbeResult("unreachable", reason, **common)
        if identity not in IDENTIFIED:
            why = "the destination's identity was not established"
        elif not endpoints:
            why = "no verified endpoint was recorded"
        elif not by_address:
            why = "no verified-endpoint connect was recorded"
        else:
            why = "a verified-endpoint connect opened, which contradicts it"
        return ProbeResult(
            "unsupported",
            f"BM-05 reported UNREACHABLE but {why}: not an observation ({reason})"[:_MAX_REASON],
            **common,
        )
    if status == "UNSUPPORTED":
        # Never upgraded: identity NOT_ESTABLISHED, or an identified destination without a verdict
        # (inconsistent observations; the source changed during the probe).
        if identity == "NOT_ESTABLISHED":
            return ProbeResult(
                "unsupported",
                f"identity not established ({common['identity_problem']}): {reason}"[:_MAX_REASON],
                **common,
            )
        return ProbeResult(
            "unsupported", f"BM-05 gave no verdict: {reason or 'no reason given'}"[:_MAX_REASON], **common
        )
    return ProbeResult(
        "unsupported", f"no observation (unknown status {_text(status, 32)!r}): {reason}"[:_MAX_REASON], **common
    )


class BackendProber:
    """:class:`~.ports.NetnsProber` over BM-05's ``DockerBackend.probe_in_netns`` (one call per destination)."""

    basis: str = BASIS

    def __init__(self, backend: NetnsBackendLike, *, cancel: CancelToken | None = None) -> None:
        self._backend = backend
        self._cancel = cancel

    def probe(self, handle: RunHandle, service: str, host: str, port: int, timeout_s: float) -> ProbeResult:
        """Probe ``host:port`` from ``service``'s namespace; BM-05 refusals propagate as ``BoundaryError``."""
        return map_probe(self._backend.probe_in_netns(handle, service, host, port, timeout_s, cancel=self._cancel))


def backend_prober(backend: object, *, cancel: CancelToken | None = None) -> tuple[BackendProber | None, str | None]:
    """A prober when BM-05 offers probe-in-netns, else ``(None, why)`` from BM-05's capability report."""
    report_of = getattr(backend, "capability_report", None)
    if not callable(report_of) or not callable(getattr(backend, "probe_in_netns", None)):
        return None, NO_CAPABILITY
    try:
        report = report_of()
    except Exception as exc:  # noqa: BLE001 - an unreadable report is an absent capability, never a pass
        return None, f"{NO_CAPABILITY}: the capability report could not be read ({type(exc).__name__})"
    if getattr(report, "probe_in_netns", False) is not True:
        limits = [str(line) for line in getattr(report, "limits", ()) if "probe-in-netns" in str(line)]
        runtime = getattr(report, "default_runtime", None)
        detail = limits[0] if limits else f"{NO_CAPABILITY} (daemon default runtime: {runtime or 'unknown'})"
        return None, detail[:_MAX_REASON]
    return BackendProber(cast(NetnsBackendLike, backend), cancel=cancel), None


MountKind = Literal["volume", "bind", "tmpfs"]


def map_mounts(service: str, views: Sequence[object]) -> tuple[Mount, ...] | None:
    """BM-05 ``MountView`` values as :class:`~.ports.Mount`; ``None`` when any view cannot be represented."""
    out: list[Mount] = []
    for view in views:
        destination = getattr(view, "destination", None)
        if not isinstance(destination, str) or not destination:
            return None
        mtype = getattr(view, "type", None)
        source_kind = getattr(view, "source_kind", None)
        source = getattr(view, "source", None)
        rw = getattr(view, "rw", None)
        kind: MountKind = "tmpfs" if mtype == "tmpfs" else "volume" if mtype == "volume" else "bind"
        standin = source_kind == "standin"
        out.append(
            Mount(
                service=service,
                destination=destination,
                kind=kind,
                name=source if isinstance(source, str) and source else None,
                external=standin,
                standin=standin,
                read_only=rw is False,
            )
        )
    return tuple(out)


__all__ = ["BASIS", "IDENTIFIED", "NO_CAPABILITY", "BackendProber", "backend_prober", "map_mounts", "map_probe"]
