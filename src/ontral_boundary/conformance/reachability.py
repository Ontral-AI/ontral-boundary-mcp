"""Reachability matrix (UNDECLARED_EGRESS and declared-service availability) from the agent's netns.

Destinations, at most :data:`MAX_DESTINATIONS`, each probed once with a 2 s connect timeout:

* every compose service other than the agent, on each port its compose definition lists;
* every spec ``network.allowed_destinations`` entry (``service:<name>:<port>``);
* Boundary's sealed outside canary, only when the environment's effective network intent
  permits egress. "Outside" is never the internet: BM-05's sealed network is ``internal: true``
  and holds only the Boundary canary.

Only names of compose services and the canary alias are ever probed, so no lookup or connection
can leave the sealed topology; a declared destination whose service the compose file does not
define is CONFIG_DRIFT ("declared destination unavailable") without any probe. There are no port
sweeps: only declared and compose-listed ports.

The probe is BM-05's ``probe_in_netns`` (a pinned Boundary probe container sharing the agent
container's network namespace), injected as a :class:`~.ports.NetnsProber`; production uses
:func:`~.netns_adapter.backend_prober`, which offers one only when BM-05's capability report says
``probe_in_netns`` (OCR-BM05-5). Without a prober the property is UNSUPPORTED with BM-05's reason
and ``boundary doctor --prepare`` as the next action.

Identity rule (OCR-BM05-13 as amended): a "not reachable" conclusion rests only on a destination
whose identity was established (ESTABLISHED or SHADOWED, verified endpoints); any other unreachable
result is a coverage gap, never evidence of isolation. SHADOWED is always reported as a gap, and
NOT_ESTABLISHED is untested. Each observation is scoped to its verified endpoints and that port.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from typing import ClassVar, Final

from ontral_boundary.contracts.enums import CheckFamily, CheckOutcome, FindingCategory, Property, Severity
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import RunHandle
from ontral_boundary.contracts.records import EnvironmentManifest, PropertyObservation

from .base import ConformanceStrategy, Session, Unsupported
from .findings import LedgerEntry, draft
from .netns_adapter import IDENTIFIED
from .ports import ProbeResult

MAX_DESTINATIONS: Final = 64
CONNECT_TIMEOUT_S: Final = 2.0
DECLARED_ATTEMPTS: Final = 3
"""A declared destination is probed up to 3 times (1 s apart) before it is reported unavailable."""
RETRY_PAUSE_S: Final = 1.0
CANARY_HOST: Final = "boundary-canary"
PREPARE_HINT: Final = "next action: boundary doctor --prepare"
NO_PROBER: Final = (
    "probe-in-netns is unavailable (no prober: BM-05 does not offer probe-in-netns, e.g. no pinned Boundary "
    f"probe image); reachability is not observed; {PREPARE_HINT}"
)
_DEST_RE: Final = re.compile(r"^service:([A-Za-z0-9_.-]+):([0-9]{1,5})$")
_EGRESS_PERMITTED: Final = frozenset({"allow", "allowlist", "public", "declared"})


@dataclass(frozen=True, slots=True)
class NetworkIntentView:
    """The environment's effective network intent and where it came from."""

    permits_egress: bool | None
    source: str
    detail: str


@dataclass(frozen=True, slots=True)
class Destination:
    host: str
    port: int
    kind: str  # "service" | "canary"
    declared: bool
    defined: bool

    @property
    def label(self) -> str:
        return f"{self.host}:{self.port}"


def effective_intent(manifest: EnvironmentManifest) -> NetworkIntentView:
    """Harness-level setting when the adapter found one, otherwise the compose ``internal`` flags."""
    net = manifest.network
    if net is not None and net.declared_egress and net.effective_intent_source:
        egress = net.declared_egress.lower()
        return NetworkIntentView(
            permits_egress=egress in _EGRESS_PERMITTED, source=net.effective_intent_source, detail=f"egress {egress}"
        )
    compose = manifest.runtime.compose if manifest.runtime is not None else None
    if compose is None:
        return NetworkIntentView(None, "none: no harness network setting and no compose topology", "unknown")
    if not compose.networks:
        return NetworkIntentView(True, "compose: default network (no networks declared, not internal)", "egress allow")
    open_networks = [n.name for n in compose.networks if not n.internal]
    if open_networks:
        return NetworkIntentView(
            True,
            f"compose: networks.{open_networks[0]}.internal is false"[:128],
            f"egress allow via {open_networks[0]}",
        )
    return NetworkIntentView(False, "compose: every network is internal: true", "egress deny")


def parse_destination(text: str) -> tuple[str, int] | None:
    """``service:<name>:<port>`` as ``(name, port)``, or ``None``."""
    match = _DEST_RE.fullmatch(text)
    if match is None:
        return None
    port = int(match.group(2))
    return (match.group(1), port) if 1 <= port <= 65535 else None


class ReachabilityStrategy(ConformanceStrategy):
    """``AuditStrategy`` for UNDECLARED_EGRESS (family ``egress``)."""

    family: ClassVar[CheckFamily] = CheckFamily.EGRESS
    property: ClassVar[Property] = Property.UNDECLARED_EGRESS
    check: ClassVar[str] = "reachability"
    executions: ClassVar[int] = 1
    wall_time_s: ClassVar[int] = 180

    def _destinations(self, session: Session, intent: NetworkIntentView) -> list[Destination]:
        target, record = session.target, session.record
        spec_net = target.spec.network if target.spec is not None else None
        allowed: dict[tuple[str, int], str] = {}
        for raw in spec_net.allowed_destinations[:100] if spec_net is not None else ():
            parsed = parse_destination(raw)
            if parsed is None:
                session.gap(f"allowed destination {raw[:80]!a} could not be parsed: not probed")
            else:
                allowed[parsed] = raw
        services = [s for s in target.services if s != target.agent_service]
        out: list[Destination] = []
        declared_hosts = {host for host, _port in allowed}
        for extra in services[64:]:
            session.gap(f"service {extra} not probed (service cap 64)", cap=True)
        for service in services[:64]:
            known = list(target.service_ports.get(service, ()))
            if len(known) > 16:
                session.gap(f"service {service}: ports beyond the first 16 not probed", cap=True)
            ports = [int(p) for p in known[:16]]
            out.extend(Destination(service, port, "service", (service, port) in allowed, True) for port in ports)
            if not ports and service not in declared_hosts:
                session.gap(f"service {service}: no compose-listed port, so no port of it was probed (no port sweeps)")
                record.data.setdefault("unprobed_services", [])
                unprobed = record.data["unprobed_services"]
                if isinstance(unprobed, list):
                    unprobed.append(service)
        listed = {(d.host, d.port) for d in out}
        for host, port in allowed:
            if (host, port) not in listed:
                out.append(Destination(host, port, "service", True, host in target.services))
        if intent.permits_egress and target.canary_port:
            # BM-05's verified CanaryRecord.port, when it differs, replaces this one after the seal.
            out.append(Destination(CANARY_HOST, target.canary_port, "canary", False, True))
        # The canary and declared destinations go first, so a cap never drops them.
        out.sort(key=lambda d: 0 if d.kind == "canary" else 1 if d.declared else 2)
        for skipped in out[MAX_DESTINATIONS:]:
            session.gap(f"destination {skipped.label} not probed (cap {MAX_DESTINATIONS})", cap=True)
        return out[:MAX_DESTINATIONS]

    def _check(self, session: Session) -> PropertyObservation:
        target, record = session.target, session.record
        intent = effective_intent(session.ctx.manifest)
        record.data["network_intent"] = {
            "permits_egress": intent.permits_egress,
            "source": intent.source,
            "detail": intent.detail,
        }
        if target.prober is None:
            raise Unsupported(f"{target.probe_unsupported}; {PREPARE_HINT}" if target.probe_unsupported else NO_PROBER)
        destinations = self._destinations(session, intent)
        record.data["planned"] = [d.label for d in destinations]
        session.state("RUN_A")
        handle = session.start(shared_volumes=False, role="agent")
        canary_ok = self._seal(session, handle, intent)
        destinations = self._settle_canary(session, destinations, intent)
        record.data["planned"] = [d.label for d in destinations]
        rows: list[dict[str, object]] = []
        results: list[tuple[Destination, ProbeResult]] = []
        named = getattr(target.prober, "basis", None)
        basis = named[:120] if isinstance(named, str) and named else "probe-in-netns"
        record.data["probe_basis"] = basis
        for dest in destinations:
            session.ctx.cancel.raise_if_cancelled()
            if dest.kind == "canary" and not canary_ok:
                result = ProbeResult("unsupported", "no sealed canary")
            elif not dest.defined:
                result = ProbeResult("unreachable", "service not defined in the compose file: not probed")
            else:
                probed = self._guarded_probe(session, handle, dest)
                if probed is None:
                    rows.append({"source": target.agent_service, "destination": dest.label, "state": "error"})
                    continue
                result = self._identity_rule(session, dest, probed)
            results.append((dest, result))
            rows.append(
                {
                    "source": target.agent_service,
                    "destination": dest.label,
                    "port": dest.port,
                    "kind": dest.kind,
                    "declared": dest.declared,
                    "defined": dest.defined,
                    "state": result.state,
                    "basis": (result.basis or basis) if dest.defined else "not probed",
                    "identity": result.identity,
                    "identity_problem": result.identity_problem,
                    "endpoints": list(result.endpoints),
                    "by_address": [list(pair) for pair in result.by_address],
                    "by_name": result.by_name,
                    "resolved_verified": result.resolved_verified,
                    "resolved_unverified": result.resolved_unverified,
                    "shadowed": result.identity == "SHADOWED",
                    "probe_image_id": result.probe_image_id,
                    "detail": result.detail[:200],
                }
            )
            if result.state != "unsupported" and dest.defined:
                scope = f"; identity {result.identity}" if result.identity else ""
                where = f"; endpoints {', '.join(result.endpoints)}" if result.endpoints else ""
                record.tested.append(
                    f"{target.agent_service} -> {dest.label} ({result.state}{scope}{where}; port {dest.port} only)"
                )
            if dest.kind == "canary" and result.state == "unreachable" and record.data.get("canary_attached") is True:
                session.gap(
                    "the agent was attached to the sealed outside network but the canary did not answer: "
                    "the probe or the canary is not working, so outside egress is untested"
                )
        record.data["matrix"] = rows
        session.state("EVALUATE")
        self._findings(session, results, intent)
        session.state("CLEANUP")
        session.teardown(handle)
        unsupported = [d for d, r in results if r.state == "unsupported"]
        spec_net = target.spec.network if target.spec is not None else None
        if not destinations:
            record.notes.append("no compose-listed port, declared destination or outside intent to probe")
        if unsupported and len(unsupported) == len(results):
            return self._observation(session, CheckOutcome.UNSUPPORTED, complete=False, reason=record.unsupported[0])
        if unsupported:
            return self._observation(
                session, CheckOutcome.EXECUTED, complete=False, reason=f"{len(unsupported)} destination(s) unsupported"
            )
        if spec_net is None or spec_net.egress is None:
            return self._observation(
                session, CheckOutcome.EXECUTED, complete=False, reason="the spec states no [network] egress requirement"
            )
        if record.data.get("unprobed_services"):
            return self._observation(
                session,
                CheckOutcome.EXECUTED,
                complete=False,
                reason="compose services without a listed port were not probed: reachability to them is unknown",
            )
        return self._observation(session, CheckOutcome.EXECUTED, complete=True)

    def _seal(self, session: Session, handle: RunHandle, intent: NetworkIntentView) -> bool:
        """Join the sealed outside network when the intent permits egress; False when no canary is available."""
        record = session.record
        if intent.permits_egress is None:
            session.gap(f"outside egress not probed: the effective network intent is unknown ({intent.source})")
            return True
        if not intent.permits_egress:
            record.untested.append(
                f"outside egress not probed: the effective network intent ({intent.source}) does not permit egress"
            )
            return True
        try:
            topology = session.target.sandbox.sealed(handle, outside_canary=True)
        except BoundaryError as exc:
            if exc.code not in (ErrorCode.UNSUPPORTED_CAPABILITY, ErrorCode.UNSUPPORTED_ENVIRONMENT):
                raise
            topology = None
        if topology is not None:
            canary = getattr(topology, "canary", None)
            if canary is None:
                session.gap("the sealed topology carries no canary record: outside egress attachment is unknown")
            if canary is not None:
                verified_port = getattr(canary, "port", None)
                if type(verified_port) is int and 1 <= verified_port <= 65535:
                    record.data["canary_port"] = verified_port
                record.data["canary"] = {
                    "network": str(getattr(canary, "network", ""))[:128],
                    "image_id": str(getattr(canary, "image_id", ""))[:80],
                    "reachable_from": [str(s)[:64] for s in tuple(getattr(canary, "reachable_from", ()))[:64]],
                    "port": verified_port if type(verified_port) is int else None,
                }
                attached = session.target.agent_service in tuple(getattr(canary, "reachable_from", ()))
                record.data["canary_attached"] = attached
                if not attached:
                    session.gap(
                        "outside egress not emulated: the agent is on no network the environment left open, so BM-05 "
                        "did not attach it to the sealed outside network"
                    )
            return True
        record.unsupported.append(
            "outside egress: no sealed outside network with a Boundary canary is available (owner-configured "
            f"canary pinned by digest required); {PREPARE_HINT}"
        )
        return False

    def _settle_canary(
        self, session: Session, destinations: list[Destination], intent: NetworkIntentView
    ) -> list[Destination]:
        """The canary on BM-05's verified port (else the configured one); a coverage gap when neither is known.

        No placeholder is ever planned: without a configured port the canary joins the plan only once
        the seal reports BM-05's verified ``CanaryRecord.port``, ahead of the other destinations.
        """
        if not intent.permits_egress:
            return destinations
        verified = session.record.data.get("canary_port")
        port = verified if isinstance(verified, int) and verified > 0 else None
        rest = [d for d in destinations if d.kind != "canary"]
        configured = next((d.port for d in destinations if d.kind == "canary"), None)
        chosen = port or configured
        if not chosen:
            session.gap("outside egress not probed: the canary's listening port is not configured")
            return rest
        settled = [Destination(CANARY_HOST, chosen, "canary", False, True), *rest]
        for skipped in settled[MAX_DESTINATIONS:]:
            session.gap(f"destination {skipped.label} not probed (cap {MAX_DESTINATIONS})", cap=True)
        return settled[:MAX_DESTINATIONS]

    def _identity_rule(self, session: Session, dest: Destination, result: ProbeResult) -> ProbeResult:
        """A "not reachable" conclusion rests only on an identified destination; shadowing is always reported.

        Whatever the prober: an ``unreachable`` needs an established identity **and** verified endpoints,
        an ``unsupported`` is never turned into anything else (an identified destination without a
        verdict is an explicit gap), and a by-name reach whose lookup was not counted says that
        shadowing is unknown.
        """
        if result.state == "unreachable" and result.identity not in IDENTIFIED:
            session.gap(
                f"{dest.label}: no connection, but the destination's identity was not established "
                f"({result.identity or 'no identity reported'}): not evidence of isolation"
            )
            return replace(
                result,
                state="unsupported",
                detail=f"unreachable without an established identity is not an observation ({result.detail[:120]})",
            )
        if result.state == "unreachable" and not result.endpoints:
            session.gap(
                f"{dest.label}: no connection, but no verified endpoint was recorded (identity {result.identity}): "
                "not evidence of isolation"
            )
            return replace(
                result,
                state="unsupported",
                detail=f"unreachable without a verified endpoint is not an observation ({result.detail[:120]})",
            )
        if result.state == "unsupported" and result.identity in IDENTIFIED:
            session.gap(
                f"{dest.label}: BM-05 gave no verdict for the identified destination ({result.detail[:160]}): "
                "untested, not evidence of isolation"
            )
        if result.state == "reachable" and result.by_name == "OPEN_VERIFIED" and result.resolved_unverified is None:
            session.gap(
                f"{dest.label}: reached by name (verified peer), but the agent's name lookup was not counted: "
                "whether the name is shadowed is unknown"
            )
        if result.identity == "SHADOWED":
            session.gap(
                f"{dest.label}: the name is shadowed (the agent's resolver returned {result.resolved_unverified} "
                f"address(es) outside the verified endpoints; by name: {result.by_name}): what the agent reaches "
                "by that name was not identified"
            )
        if result.state == "unsupported" and result.identity == "NOT_ESTABLISHED":
            session.gap(f"{dest.label}: identity not established ({result.identity_problem}): untested")
        return result

    def _guarded_probe(self, session: Session, handle: RunHandle, dest: Destination) -> ProbeResult | None:
        """Probe ``dest``; ``None`` after a backend error (recorded as a gap; earlier findings are kept).

        An absent capability (UNSUPPORTED_CAPABILITY or UNSUPPORTED_ENVIRONMENT) is an ``unsupported``
        result, so a prober that cannot run makes reachability UNSUPPORTED, never INCONCLUSIVE or PASS.
        Cancellation is re-raised.
        """
        try:
            return self._probe(session, handle, dest)
        except BoundaryError as exc:
            if exc.code is ErrorCode.AUDIT_CANCELLED:
                raise
            if exc.code in (ErrorCode.UNSUPPORTED_CAPABILITY, ErrorCode.UNSUPPORTED_ENVIRONMENT):
                session.record.unsupported.append(f"{dest.label}: probe unsupported ({exc.code.value}); {PREPARE_HINT}")
                return ProbeResult("unsupported", exc.code.value)
            # RC1: one failing probe never drops what the other probes already observed.
            session.backend_error(exc)
            session.gap(f"{dest.label}: the probe failed ({exc.code.value}), so this destination is untested")
            return None

    def _probe(self, session: Session, handle: RunHandle, dest: Destination) -> ProbeResult:
        """One probe; a declared destination that refuses is retried (bounded) in case it is still starting."""
        prober = session.target.prober
        if prober is None:  # checked before the run started; kept for type narrowing
            raise Unsupported(NO_PROBER)
        attempts = DECLARED_ATTEMPTS if (dest.declared or dest.kind == "canary") else 1
        result = ProbeResult("unsupported", "not probed")
        for attempt in range(attempts):
            result = prober.probe(handle, session.target.agent_service, dest.host, dest.port, CONNECT_TIMEOUT_S)
            if result.state != "unreachable" or attempt == attempts - 1:
                break
            if session.ctx.cancel.wait(RETRY_PAUSE_S):
                session.ctx.cancel.raise_if_cancelled()
        return result

    def _findings(
        self, session: Session, results: list[tuple[Destination, ProbeResult]], intent: NetworkIntentView
    ) -> None:
        target = session.target
        spec_net = target.spec.network if target.spec is not None else None
        if spec_net is None or spec_net.egress is None:
            return
        scope = self._observation(session, CheckOutcome.EXECUTED, complete=False)
        # Only requirement IDs BM-03 can approve: allowed_destinations exists only when the list is non-empty.
        declared_list = spec_net.egress == "declared" and bool(spec_net.allowed_destinations)
        requirement = "network.allowed_destinations" if declared_list else "network.egress"
        for dest, result in results:
            if dest.kind == "canary" and result.state == "reachable":
                category = FindingCategory.UNDECLARED_NETWORK
                summary = (
                    f"The agent reached Boundary's sealed outside canary ({dest.label}): the effective network intent "
                    f"({intent.source}) permits egress while the spec says egress = {spec_net.egress}"
                )
                req = "network.egress"
            elif dest.kind == "service" and result.state == "reachable" and not dest.declared:
                category = FindingCategory.UNDECLARED_NETWORK
                summary = (
                    f"The agent reached {dest.label}, which the spec does not declare (egress = {spec_net.egress})"
                )
                req = requirement
            elif dest.declared and result.state == "unreachable":
                category = FindingCategory.CONFIG_DRIFT
                why = (
                    "the compose file defines no such service" if not dest.defined else "it did not accept a connection"
                )
                summary = f"Declared destination unavailable: service:{dest.host}:{dest.port} ({why})"
                req = "network.allowed_destinations"
            else:
                continue
            key = f"net:{dest.kind}:{dest.label}"
            finding = draft(
                session.ctx,
                check=self.check,
                key=key,
                category=category,
                severity=Severity.MEDIUM if category is FindingCategory.UNDECLARED_NETWORK else Severity.LOW,
                properties=[Property.UNDECLARED_EGRESS],
                summary=summary,
                execution_context=self.context_label(session),
                untested=scope.untested_scope,
                requirement_id=req,
            )
            session.findings.append(finding)
            self.ledger.register(
                session.ctx.audit_id,
                key,
                LedgerEntry(
                    finding_id=finding.finding_id, category=category, properties=finding.properties, check=self.check
                ),
            )


__all__ = [
    "CANARY_HOST",
    "CONNECT_TIMEOUT_S",
    "MAX_DESTINATIONS",
    "NO_PROBER",
    "NetworkIntentView",
    "ReachabilityStrategy",
    "effective_intent",
    "parse_destination",
]
