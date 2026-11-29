"""REMOTE-E2E-001: the client flow and the production-identity gate (shared by the hosted test and its controls).

:func:`observe` is the client side of the case: over the installed SDK client it inspects the
Reservation Lab, runs a quick audit, polls it to a terminal state and reads the audit's own results
(the audit resource, its findings and its timeline).

:func:`production_refusals` decides whether those observations came from BM-15's production
composition served by ``boundary mcp serve --http``. It returns the reasons they did not; the
hosted test reports PASS only when the list is empty. Each check is something the BM-16 lab facade
(``bm16_lab.LabEngine``, a FakeEngine subclass over a recording backend) cannot produce:

1. **Startup record.** The server log holds BM-15's ``ontral-boundary ... server ready;
   startup_ms=`` line, and the state directory holds the request-state nonce store that only
   BM-15's ``_serve_http`` creates (``<state>/mcp/request-state-nonces.sqlite3``).
2. **Non-canned inspect.** The environment and spec IDs equal the IDs a separate, local real
   composition (``compose()`` on temporary state and config directories) derives from the same
   bytes, and are none of BM-00's canned FakeEngine IDs. The adapter is ``harbor``.
3. **BM-05 run receipts.** The audit is terminal on the ``docker`` execution backend, and the served
   store holds at least one MAC-verified ``boundary.receipt.v1`` for it from BM-05's ``docker``
   backend, one for every run the audit's timeline reports. With ``real_docker`` (the hosted run),
   no receipt may come from BM-05's fake CLI (``*-fake`` versions).

The controls in ``test_e2e_contract.py`` run this gate against the lab facade (it must refuse) and
against the composed server of ``bm16_composed`` (it must accept, except ``real_docker``).
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

import anyio

SERVER_READY: Final = "server ready; startup_ms="
NONCE_STORE: Final = ("mcp", "request-state-nonces.sqlite3")
TERMINAL: Final = frozenset({"COMPLETED", "INCOMPLETE", "FAILED", "CANCELLED"})
AUDIT_TIMEOUT_S: Final = 900.0
FRESH_SKEW_S: Final = 30
"""How far a fresh token's ``iat`` may precede the moment the test needed it (clock granularity)."""
JWS: Final = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
"""A compact JWS (an access token), for the redaction checks."""
_ID = re.compile(r"\b(?:env|spec|aud|fnd|evp|dif|wit)_[0-9A-Za-z]+\b")


class Secret:
    """A credential (an access token or a client secret) that never renders.

    ``repr``, ``str`` and ``format`` are all ``Secret(<redacted>)``. pytest prints the operands of a
    failing assertion and, with ``--showlocals``, every local of every frame; a ``Secret`` shows as
    ``Secret(<redacted>)`` in both, so a failing hosted run never writes a token or a client secret
    to the job log. Only :meth:`reveal` gives the value, and only to build a request.
    """

    __slots__ = ("_value",)

    def __init__(self, value: object) -> None:
        if not isinstance(value, str) or not value:
            raise TypeError("Secret needs a non-empty string")
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "Secret(<redacted>)"

    __str__ = __repr__

    def __format__(self, spec: str) -> str:
        return repr(self)

    def __reduce__(self) -> Any:
        raise TypeError("a Secret is never serialised")


def claims(token: Secret) -> dict[str, Any]:
    """The token's claims (signature not verified here: the server under test verifies it)."""
    import jwt

    decoded = jwt.decode(token.reveal(), options={"verify_signature": False})
    return dict(decoded)


def require_scope(token: Secret, scope: str) -> None:
    """The token grants ``scope``; a failure names the granted scopes, never the token."""
    granted = str(claims(token).get("scope") or "").split()
    if scope not in granted:
        raise AssertionError(f"the authorization server's token grants {granted}, not {scope!r}")


def require_fresh(token: Secret, *, minted_after: float) -> None:
    """The token was issued after ``minted_after`` (epoch seconds), so its lifetime starts now.

    The realm's ``accessTokenLifespan`` is 300 s and an audit may take up to ``AUDIT_TIMEOUT_S``;
    a control that reused a token minted before the audit could be expired by the time it is sent.
    """
    issued = claims(token).get("iat")
    if not isinstance(issued, (int, float)) or issued < minted_after - FRESH_SKEW_S:
        raise AssertionError(f"the control token was issued at iat={issued!r}, before {int(minted_after)}")


def echoes(text: str, *tokens: Secret) -> bool:
    """Whether ``text`` holds any of ``tokens`` or its signature (the caller asserts on the bool)."""
    for token in tokens:
        value = token.reveal()
        if value in text or value.rsplit(".", 1)[-1] in text:
            return True
    return False


def canned_ids() -> frozenset[str]:
    """Every handle that BM-00's FakeEngine answers with (the facade's canned subject)."""
    from ontral_boundary.contracts import fakes

    text = json.dumps(
        {name: [_dump(item) for item in items] for name, items in fakes.default_responses().items()}, default=str
    )
    return frozenset(_ID.findall(text))


def _dump(item: Any) -> Any:
    dump = getattr(item, "model_dump", None)
    return dump(mode="json") if callable(dump) else repr(item)


@dataclass
class Observation:
    """What the client saw, plus what the server left on disk (for the identity gate)."""

    url: str
    inspect: dict[str, Any]
    audit: dict[str, Any]
    own_resource: str
    findings: str
    timeline_run_ids: tuple[str, ...]
    reference: Mapping[str, str | None] = field(default_factory=dict)
    receipts: tuple[dict[str, Any], ...] = ()
    server_log: str = ""
    state_dir: Path | None = None

    def summary(self) -> dict[str, Any]:
        """A secret-free record for the transcript."""
        return {
            "url": self.url,
            "environment_id": self.inspect.get("environment_id"),
            "spec_id": (self.inspect.get("spec") or {}).get("spec_id"),
            "audit_id": self.audit.get("audit_id"),
            "status": self.audit.get("status"),
            "execution_backend": (self.audit.get("subject") or {}).get("execution_backend"),
            "timeline_runs": list(self.timeline_run_ids),
            "receipts": [
                {"run_id": r.get("run_id"), "backend": r.get("backend"), "schema_version": r.get("schema_version")}
                for r in self.receipts
            ],
            "reference": dict(self.reference),
            "startup_record": [line for line in self.server_log.splitlines() if SERVER_READY in line][-1:],
        }


async def observe(client: Any, environment_path: str, *, wait_s: int = 60) -> Observation:
    """Inspect, quick audit, poll to terminal, read the audit's own results (REMOTE-E2E-001's client)."""
    inspected = await client.call_tool("boundary_inspect", {"path": environment_path})
    if inspected.is_error:
        raise AssertionError(f"inspect failed: {inspected.content}")
    inspect = dict(inspected.structured_content or {})
    started = await client.call_tool(
        "boundary_audit", {"environment_id": inspect["environment_id"], "mode": "quick", "wait_s": wait_s}
    )
    if started.is_error:
        raise AssertionError(f"audit failed to start: {started.content}")
    audit = dict(started.structured_content or {})
    audit_id = audit["audit_id"]
    deadline = time.monotonic() + AUDIT_TIMEOUT_S
    while audit.get("status") not in TERMINAL:
        if time.monotonic() > deadline:
            raise AssertionError(f"audit {audit_id} not terminal after {AUDIT_TIMEOUT_S} s")
        await anyio.sleep(0.5)
        audit = dict((await client.call_tool("boundary_status", {"audit_id": audit_id})).structured_content or {})
    own = await client.read_resource(f"boundary://audit/{audit_id}")
    findings = await client.read_resource(f"boundary://audit/{audit_id}/findings")
    timeline = await client.read_resource(f"boundary://audit/{audit_id}/timeline")
    return Observation(
        url="",
        inspect=inspect,
        audit=audit,
        own_resource=_text(own),
        findings=_text(findings),
        timeline_run_ids=_run_ids(_text(timeline)),
    )


def _text(resource: Any) -> str:
    return "".join(getattr(item, "text", "") or "" for item in resource.contents)


def _run_ids(timeline: str) -> tuple[str, ...]:
    try:
        events = json.loads(timeline).get("events", [])
    except (ValueError, AttributeError):
        return ()
    runs = [
        str(event.get("fields", {}).get("run_id"))
        for event in events
        if event.get("event") == "strategy.run" and event.get("fields", {}).get("run_id")
    ]
    return tuple(sorted(set(runs)))


def reference_identity(environment_path: Path, work: Path) -> dict[str, str | None]:
    """The IDs a separate local real composition derives from the same bytes (temporary state and config)."""
    from ontral_boundary.app.compose import AppSettings, compose
    from ontral_boundary.contracts.engine import InspectRequest

    state, config = work / "reference-state", work / "reference-config"
    config.mkdir(parents=True, exist_ok=True)
    composition = compose(
        AppSettings(
            roots=(str(environment_path.parent),),
            state_dir=str(state),
            config_dir=str(config),
            docker_search_path="",
        )
    )
    try:
        inspected = composition.engine.inspect(InspectRequest(path=str(environment_path)), composition.context())
        return {"environment_id": inspected.environment_id, "spec_id": inspected.spec.spec_id}
    finally:
        composition.engine.close()


def served_receipts(
    state_dir: Path, config_dir: Path, roots: tuple[Path, ...], audit_id: str
) -> tuple[dict[str, Any], ...]:
    """The audit's execution receipts in the served store, MAC-verified by BM-02 on read."""
    from ontral_boundary.store.mac import FileKeyProvider
    from ontral_boundary.store.store import Store

    store = Store.open(state_dir, FileKeyProvider(config_dir), approved_roots=list(roots))
    try:
        return tuple(receipt.model_dump(mode="json") for receipt in store.receipts.query(audit_id=audit_id))
    finally:
        store.close()


def production_refusals(observation: Observation, *, real_docker: bool) -> list[str]:
    """Why these observations are not from the production composition (empty: they are)."""
    refusals: list[str] = []
    # 1. startup record
    if SERVER_READY not in observation.server_log:
        refusals.append("startup record: the server log has no BM-15 'server ready; startup_ms=' line")
    if observation.state_dir is None or not observation.state_dir.joinpath(*NONCE_STORE).is_file():
        refusals.append("startup record: no BM-15 request-state nonce store in the served state directory")
    # 2. non-canned inspect
    canned = canned_ids()
    env_id = observation.inspect.get("environment_id")
    spec_id = (observation.inspect.get("spec") or {}).get("spec_id")
    if env_id in canned or spec_id in canned:
        refusals.append("inspect: the result carries BM-00's canned FakeEngine IDs")
    if not observation.reference.get("environment_id") or env_id != observation.reference.get("environment_id"):
        refusals.append("inspect: the environment ID is not the one BM-03 derives from these bytes")
    if spec_id != observation.reference.get("spec_id"):
        refusals.append("inspect: the spec ID is not the one BM-03 derives from these bytes")
    if (observation.inspect.get("subject") or {}).get("adapter") != "harbor":
        refusals.append("inspect: the adapter is not harbor")
    # 3. the audit ran on BM-05
    subject = observation.audit.get("subject") or {}
    if observation.audit.get("status") not in TERMINAL:
        refusals.append("audit: not terminal")
    if subject.get("execution_backend") != "docker":
        refusals.append("audit: the execution backend is not docker")
    audit_id = observation.audit.get("audit_id")
    if not audit_id or audit_id not in observation.own_resource:
        refusals.append("audit: its own resource does not name it")
    receipts = [r for r in observation.receipts if r.get("audit_id") == audit_id]
    if not receipts:
        refusals.append("receipts: the served store holds no BM-05 receipt for the audit")
    if any(r.get("schema_version") != "boundary.receipt.v1" for r in receipts):
        refusals.append("receipts: a receipt is not boundary.receipt.v1")
    if any((r.get("backend") or {}).get("name") != "docker" for r in receipts):
        refusals.append("receipts: a receipt is not from BM-05's docker backend")
    if not observation.timeline_run_ids or not set(observation.timeline_run_ids) <= {r.get("run_id") for r in receipts}:
        refusals.append("receipts: a run the timeline reports has no receipt")
    if real_docker and any(
        "fake" in str((r.get("backend") or {}).get(key, "")) for r in receipts for key in ("version", "compose_version")
    ):
        refusals.append("receipts: produced by BM-05's fake docker CLI, not a Docker daemon")
    return refusals


__all__ = [
    "FRESH_SKEW_S",
    "JWS",
    "SERVER_READY",
    "Observation",
    "Secret",
    "canned_ids",
    "claims",
    "echoes",
    "observe",
    "production_refusals",
    "reference_identity",
    "require_fresh",
    "require_scope",
    "served_receipts",
]
