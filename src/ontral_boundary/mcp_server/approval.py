"""Human approval of BoundarySpec requirements over MCP: elicitation or AUTHORIZATION_REQUIRED.

``ApprovalChannel.request`` decides how a human can approve:

* if the material text (the whole ``ApprovalRequest.text``, which the binding digest covers) is
  **display-unsafe**, that is BM-00 ``mask_credentials`` would change it, no form is offered at all:
  the result is ``AUTHORIZATION_REQUIRED`` whose ``requires_user`` next actions are the exact-text
  terminal path (``boundary spec approve <spec_id>``, ``cli_tty``) and removing the credential-like
  value from the BoundarySpec. A human never approves text that was masked for display (Phase D,
  architect ruling on review finding R14-14); the error carries neither the secret nor a masked
  rendition, only a count of masked spans and the affected requirement IDs;
* a 2026-07-28 client that declared form elicitation on *this* request (and user authority that
  allows ``mcp_elicitation``) gets an ``InputRequiredResult`` with one form elicitation showing the
  exact requirement text, unchanged, plus an opaque ``requestState``;
* every other client gets ``AUTHORIZATION_REQUIRED`` with a ``requires_user`` next action: the
  human runs ``boundary spec approve <spec_id>`` in a terminal.

(The 2025-11-25 legacy path, where the SDK can send ``elicitation/create`` during the call, is
driven by the tool handler with :meth:`ApprovalChannel.presentation`,
:meth:`ApprovalChannel.confirm_unchanged` and :func:`decision_from_elicitation`; it applies the same
display rule.)

``ApprovalChannel.complete`` turns the retried request into a ``HumanApproval`` only after the
request state verifies: HMAC-SHA256 under a server-held key (never derived from client input),
format version, issue and expiry times (ten minutes), the calling principal, the spec ID, and a
single-use nonce. It then recomputes the current ``ApprovalRequest`` and refuses, with nothing
recorded, if the text became display-unsafe (``AUTHORIZATION_REQUIRED``), or if its binding digest,
requirement IDs or the digest of the exact form the human was shown (bound in the state as the
*presentation digest*) changed (``INVALID_ARGUMENT``). Request state is attacker-controlled until
its MAC verifies; any state failure is ``INVALID_ARGUMENT`` and nothing is recorded. A tool
argument, request ``_meta`` or repository file can never produce a ``HumanApproval``: the only
inputs are the verified state, the current request and the elicitation response the host collected
from its user.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final, Protocol, runtime_checkable

import mcp_types as types
from mcp_types.version import MODERN_PROTOCOL_VERSIONS

from ontral_boundary.contracts.canonical import digest_bytes, is_digest
from ontral_boundary.contracts.engine import ApprovalRequest, ClientInfo, HumanApproval, Principal
from ontral_boundary.contracts.enums import ApprovalChannel as ApprovalChannelName
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.records import NextAction
from ontral_boundary.contracts.redaction import mask_credentials

STATE_TTL_S: Final = 600
"""Request state expires ten minutes after it was issued."""
STATE_PREFIX: Final = "bst1."
MAX_STATE_CHARS: Final = 65_536
MAX_FUTURE_SKEW_S: Final = 60
NONCE_BYTES: Final = 16
APPROVAL_INPUT_KEY: Final = "approval"
MAX_NONCES: Final = 100_000
INVALID_STATE_MESSAGE: Final = "approval request expired or invalid; call boundary_spec_approve again"
_KEY_LABEL: Final = b"ontral-boundary/mcp/request-state/v1"
_PRINCIPAL_LABEL: Final = b"principal:"
_STATE_KIND: Final = "spec_approve"
_STATE_VERSION: Final = 2
"""Payload version 2 adds the presentation digest; version 1 states (without it) are refused."""
_DECISIONS: Final = ("approve", "decline")
_CLI_COMMAND: Final = "boundary spec approve {spec_id}"


# --------------------------------------------------------------------------------------------
# Replay protection
# --------------------------------------------------------------------------------------------
@runtime_checkable
class NonceStore(Protocol):
    """Single-use record of request-state nonces (an injected port; see the module docs).

    ``consume`` returns True exactly once per nonce while it is unexpired and False for every
    later use. It must be safe to call from several threads and, when shared, from several
    server instances.
    """

    def consume(self, nonce: str, expires_at: float) -> bool: ...


class InMemoryNonceStore:
    """Process-local ``NonceStore``. Bounded: past ``max_entries`` live nonces it refuses (fails closed)."""

    def __init__(self, *, clock: Callable[[], float], max_entries: int = MAX_NONCES) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be positive")
        self._clock = clock
        self._max = max_entries
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def consume(self, nonce: str, expires_at: float) -> bool:
        now = self._clock()
        with self._lock:
            expired = [key for key, until in self._seen.items() if until <= now]
            for key in expired:
                del self._seen[key]
            if nonce in self._seen or len(self._seen) >= self._max:
                return False
            self._seen[nonce] = max(expires_at, now)
            return True


# --------------------------------------------------------------------------------------------
# Request state (HMAC-SHA256)
# --------------------------------------------------------------------------------------------
def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64u_decode(text: str) -> bytes:
    """Strict inverse of ``_b64u`` (only the canonical unpadded encoding decodes)."""
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if _b64u(raw) != text:
        raise ValueError("non-canonical base64url")
    return raw


def new_nonce() -> str:
    """A fresh single-use request-state nonce (16 random bytes, base64url)."""
    return _b64u(os.urandom(NONCE_BYTES))


@dataclass(frozen=True, slots=True)
class ApprovalState:
    """The verified content of a request state."""

    spec_id: str
    binding_digest: str
    requirement_ids: tuple[str, ...]
    nonce: str
    issued_at: int
    expires_at: int
    presentation_digest: str
    requested_ids: tuple[str, ...] | None = None
    """The requirement IDs the first call's arguments named (``None``: the arguments named none)."""


class RequestStateCodec:
    """Mints and verifies request state: ``bst1.<payload>.<mac>``, payload canonical JSON (base64url).

    The MAC key is derived from the server key with a fixed label, so the raw key is never used
    directly and never leaves the process. The principal is bound by a keyed tag, not its name, so
    the state does not reveal who the local user is.
    """

    def __init__(self, server_key: bytes, *, clock: Callable[[], float], ttl_s: int = STATE_TTL_S) -> None:
        if len(server_key) < 32:
            raise ValueError("the request-state key must be at least 32 bytes")
        self._key = hmac.new(server_key, _KEY_LABEL, hashlib.sha256).digest()
        self._clock = clock
        self._ttl = ttl_s

    def _principal_tag(self, principal: Principal) -> str:
        material = json.dumps([principal.kind, principal.subject, principal.issuer], separators=(",", ":"))
        return _b64u(hmac.new(self._key, _PRINCIPAL_LABEL + material.encode("utf-8"), hashlib.sha256).digest()[:16])

    def _mac(self, signed: str) -> str:
        return _b64u(hmac.new(self._key, signed.encode("ascii"), hashlib.sha256).digest())

    # Shared by every request-state kind (``spec_approve`` here, ``deep_consent`` in ``consent``):
    # one key, one MAC, one principal tag; each kind parses and checks its own payload.
    def seal(self, payload: Mapping[str, Any]) -> str:
        """``bst1.<payload>.<mac>``: ``payload`` as canonical JSON (base64url), MAC'd under this codec's key."""
        body = _b64u(json.dumps(dict(payload), separators=(",", ":"), sort_keys=True).encode("utf-8"))
        signed = STATE_PREFIX + body
        return f"{signed}.{self._mac(signed)}"

    def unseal(self, token: object) -> Any:
        """The decoded payload of ``token`` once its MAC verifies; ``INVALID_ARGUMENT`` otherwise.

        Checks only type and size, prefix and shape, the MAC (constant-time) and that the payload is
        JSON; the caller checks the payload's kind, version, times and principal tag.
        """
        if not isinstance(token, str) or not token or len(token) > MAX_STATE_CHARS:
            raise _invalid_state()
        if not token.startswith(STATE_PREFIX) or token.count(".") != 2:
            raise _invalid_state()
        signed, _, mac = token.rpartition(".")
        if not hmac.compare_digest(mac.encode("ascii", "replace"), self._mac(signed).encode("ascii")):
            raise _invalid_state()
        try:
            return json.loads(_b64u_decode(signed[len(STATE_PREFIX) :]).decode("utf-8"))
        except (ValueError, TypeError, UnicodeDecodeError):
            raise _invalid_state() from None

    def now(self) -> int:
        """The codec clock, in whole seconds (what ``issued_at`` records)."""
        return int(self._clock())

    def expiry(self, issued_at: int) -> int:
        """``issued_at`` plus the state lifetime (ten minutes)."""
        return issued_at + self._ttl

    def within_lifetime(self, issued_at: int, expires_at: int) -> bool:
        """Issued no later than the allowed clock skew, not yet expired, and no longer-lived than the TTL."""
        now = self._clock()
        if not issued_at <= now + MAX_FUTURE_SKEW_S or not now < expires_at:
            return False
        return expires_at - issued_at <= self._ttl

    def principal_tag(self, principal: Principal) -> str:
        """The keyed tag that binds a state to ``principal`` without naming it."""
        return self._principal_tag(principal)

    def principal_matches(self, tag: object, principal: Principal) -> bool:
        """Constant-time comparison of a payload's tag with ``principal``'s."""
        return hmac.compare_digest(str(tag), self._principal_tag(principal))

    def mint(
        self,
        request: ApprovalRequest,
        principal: Principal,
        *,
        presentation_digest: str,
        requested_ids: Sequence[str] | None = None,
    ) -> tuple[str, ApprovalState]:
        """A fresh, single-use state for ``request``, ``principal`` and the exact form shown.

        ``presentation_digest`` is :attr:`Presentation.digest` of the form sent with this state, and
        ``requested_ids`` the requirement IDs the call's own arguments named (``None`` when none).
        """
        if not is_digest(presentation_digest):
            raise ValueError("presentation_digest must be a sha256: digest")
        now = self.now()
        state = ApprovalState(
            spec_id=request.spec_id,
            binding_digest=request.binding_digest,
            requirement_ids=tuple(request.requirement_ids),
            nonce=new_nonce(),
            issued_at=now,
            expires_at=self.expiry(now),
            presentation_digest=presentation_digest,
            requested_ids=None if requested_ids is None else tuple(requested_ids),
        )
        payload = {
            "v": _STATE_VERSION,
            "k": _STATE_KIND,
            "s": state.spec_id,
            "d": state.binding_digest,
            "r": list(state.requirement_ids),
            "n": state.nonce,
            "i": state.issued_at,
            "e": state.expires_at,
            "p": self._principal_tag(principal),
            "f": state.presentation_digest,
            "q": None if state.requested_ids is None else list(state.requested_ids),
        }
        return self.seal(payload), state

    def verify(self, token: object, principal: Principal) -> ApprovalState:
        """Verify ``token`` for ``principal``; raise ``BoundaryError(INVALID_ARGUMENT)`` on any failure.

        Checked in order: type and size, prefix and shape, the MAC (constant-time), the payload
        shape (version and kind ``spec_approve`` included), the issue and expiry times, and the
        principal binding. The nonce is *not* consumed here; the caller consumes it once every
        other check has passed.
        """
        payload = self.unseal(token)
        try:
            state = _state_from_payload(payload)
        except (ValueError, TypeError, KeyError):
            raise _invalid_state() from None
        if not self.within_lifetime(state.issued_at, state.expires_at):
            raise _invalid_state()
        if not self.principal_matches(payload["p"], principal):
            raise _invalid_state()
        return state


def _state_from_payload(payload: Any) -> ApprovalState:
    if not isinstance(payload, dict) or payload.get("v") != _STATE_VERSION or payload.get("k") != _STATE_KIND:
        raise ValueError("unexpected state shape")
    ids = payload["r"]
    if not isinstance(ids, list) or not ids or not all(isinstance(i, str) for i in ids):
        raise ValueError("requirement IDs")
    for key in ("s", "d", "n", "p", "f"):
        if not isinstance(payload[key], str):
            raise TypeError(key)
    if not is_digest(payload["f"]):
        raise ValueError("presentation digest")
    issued, expires = payload["i"], payload["e"]
    if type(issued) is not int or type(expires) is not int:
        raise TypeError("times")
    requested = payload["q"]
    if requested is not None and (not isinstance(requested, list) or not all(isinstance(i, str) for i in requested)):
        raise TypeError("requested IDs")
    return ApprovalState(
        payload["s"],
        payload["d"],
        tuple(ids),
        payload["n"],
        issued,
        expires,
        payload["f"],
        None if requested is None else tuple(requested),
    )


def _invalid_state(state_field: bool = True) -> BoundaryError:
    """INVALID_ARGUMENT with the frozen expired-or-invalid message (``requestState`` named when relevant)."""
    return BoundaryError(
        ErrorCode.INVALID_ARGUMENT, INVALID_STATE_MESSAGE, fields=["requestState"] if state_field else ()
    )


# --------------------------------------------------------------------------------------------
# The elicitation form and its response
# --------------------------------------------------------------------------------------------
def cli_approval_action(spec_id: str) -> NextAction:
    """The terminal command a human runs to approve when the host cannot ask them."""
    return NextAction(
        tool="cli",
        arguments={"command": _CLI_COMMAND.format(spec_id=spec_id)},
        why="a human must approve the requirements in a terminal; the model cannot approve them",
        requires_user=True,
    )


def authorization_required(spec_id: str, detail: str) -> BoundaryError:
    """``AUTHORIZATION_REQUIRED`` with the CLI next action (nothing was recorded)."""
    return BoundaryError(ErrorCode.AUTHORIZATION_REQUIRED, detail, next_actions=[cli_approval_action(spec_id)])


MAX_LISTED_IDS_CHARS: Final = 200
"""Budget for the affected requirement IDs listed in a display-unsafe refusal (the rest are counted)."""


def is_display_safe(text: str) -> bool:
    """True when BM-00 ``mask_credentials`` leaves ``text`` unchanged (nothing credential-like)."""
    return mask_credentials(text).text == text


def exact_text_action(spec_id: str) -> NextAction:
    """The trusted local path for text an MCP host must not be shown: the human's own terminal."""
    return NextAction(
        tool="cli",
        arguments={"command": _CLI_COMMAND.format(spec_id=spec_id)},
        why=(
            "a human reviews the exact requirement text and approves it in a trusted local terminal "
            "(cli_tty); the boundary CLI is provided by BM-15 and is not available in this build"
        ),
        requires_user=True,
    )


def remove_credential_action() -> NextAction:
    """The other way forward: take the credential-like value out of the BoundarySpec, ask again."""
    return NextAction(
        tool="boundary_spec_validate",
        why=(
            "a human removes the credential-like value from the BoundarySpec, validates the changed "
            "spec and requests approval again for its new spec_id"
        ),
        requires_user=True,
    )


def _affected_ids(request: ApprovalRequest) -> tuple[list[str], int]:
    """Requirements with a display-unsafe ID, statement or oracle: the IDs safe to list, plus a count.

    An ID that is itself credential-shaped is never listed, only counted (an item whose only unsafe
    part is its ID is counted too); listing stops at ``MAX_LISTED_IDS_CHARS`` characters.
    """
    listed: list[str] = []
    unlisted = 0
    used = 0
    for item in request.items:
        rid = item.requirement_id
        texts = [rid, item.statement] + ([item.oracle] if item.oracle is not None else [])
        if all(is_display_safe(text) for text in texts):
            continue
        if is_display_safe(rid) and used + len(rid) + 2 <= MAX_LISTED_IDS_CHARS:
            listed.append(rid)
            used += len(rid) + 2
        else:
            unlisted += 1
    return listed, unlisted


def display_unsafe_refusal(request: ApprovalRequest, *, cli_allowed: bool) -> BoundaryError:
    """``AUTHORIZATION_REQUIRED`` for an approval whose material text must not be displayed.

    Nothing was shown and nothing was recorded. The error names how many spans would have been
    masked and which requirements are affected; it never carries the text, the secret or a masked
    rendition of either.
    """
    spans = max(1, mask_credentials(request.text).count)
    listed, unlisted = _affected_ids(request)
    detail = (
        f"the approval text contains {spans} credential-like value(s) that Boundary does not show "
        "through an MCP host, and an approval may not bind to text the human could not read; "
        "no approval form was sent and nothing was recorded"
    )
    if listed:
        detail += "; affected requirements: " + ", ".join(listed) + (f" (+{unlisted} more)" if unlisted else "")
    elif unlisted:
        detail += f"; affected requirements: {unlisted}"
    actions = [remove_credential_action()]
    if cli_allowed:
        actions.insert(0, exact_text_action(request.spec_id))
    else:
        detail += "; approval.channels does not allow cli_tty"
    return BoundaryError(ErrorCode.AUTHORIZATION_REQUIRED, detail, next_actions=actions)


@dataclass(frozen=True, slots=True)
class Presentation:
    """The exact approval form a human is shown, and the digest that binds an approval to it."""

    message: str
    requested_schema: dict[str, Any]
    digest: str


def presentation_digest(message: str, requested_schema: Mapping[str, Any]) -> str:
    """``sha256:`` over the exact form (message and requested schema) as JSON bytes.

    Exact: sorted keys, ASCII escapes, no Unicode normalization, so two forms that differ in any
    code point have different digests.
    """
    data = json.dumps(
        {"message": message, "requestedSchema": requested_schema},
        sort_keys=True,
        ensure_ascii=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    return digest_bytes(data.encode("ascii"))


def _schema_strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [text for item in value for text in _schema_strings(item)]
    if isinstance(value, dict):
        return [text for key, item in value.items() for text in (*_schema_strings(key), *_schema_strings(item))]
    return []


def elicitation_form(request: ApprovalRequest) -> tuple[str, dict[str, Any]]:
    """The message and the flat requested schema, with the requirement text exactly as given.

    It never masks anything: callers show it only for display-safe text (see
    :meth:`ApprovalChannel.presentation`).
    """
    message = (
        f"Boundary asks you, the human user, to approve requirements of BoundarySpec {request.spec_id} "
        f"(binding digest {request.binding_digest}). Your answer is recorded as your approval. "
        "Approve only what you have read below; the AI agent cannot approve on your behalf.\n\n" + request.text
    )
    ids = list(request.requirement_ids)
    schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "decision": {
                "type": "string",
                "title": "Decision",
                "description": "approve records your approval of the selected requirements; decline records a refusal.",
                "enum": list(_DECISIONS),
            },
            "approved_requirements": {
                "type": "array",
                "title": "Requirements to approve",
                "description": (
                    "Requirement IDs you approve. Leaving every ID selected approves all listed requirements."
                ),
                "items": {"type": "string", "enum": ids},
                "default": ids,
            },
        },
        "required": ["decision"],
    }
    return message, schema


def present(request: ApprovalRequest) -> Presentation | None:
    """The form for ``request``, or ``None`` when any part of it is display-unsafe.

    The material text is checked first; as defense in depth the composed message and every string
    of the requested schema (the requirement-ID enum included) must be display-safe too.
    """
    if not is_display_safe(request.text):
        return None
    message, schema = elicitation_form(request)
    if not is_display_safe(message) or not all(is_display_safe(text) for text in _schema_strings(schema)):
        return None
    return Presentation(message=message, requested_schema=schema, digest=presentation_digest(message, schema))


def decision_from_elicitation(
    result: types.ElicitResult,
    *,
    spec_id: str,
    binding_digest: str,
    requirement_ids: Sequence[str],
    principal: Principal,
    client: ClientInfo | None,
    decided_at: datetime,
) -> HumanApproval | None:
    """The ``HumanApproval`` a form response expresses, or ``None`` when the human dismissed it.

    Raises ``BoundaryError(INVALID_ARGUMENT)`` for an accepted response whose content does not
    match the form (unknown decision, IDs outside the request, an approval that names nothing).
    """
    if result.action == "cancel":
        return None
    decision = "decline"
    approved: tuple[str, ...] = ()
    if result.action == "accept":
        content = result.content or {}
        unknown = sorted(set(content) - {"decision", "approved_requirements"})
        raw_decision = content.get("decision")
        if unknown or raw_decision not in _DECISIONS:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "the elicitation response does not match the approval form")
        decision = str(raw_decision)
        if decision == "approve":
            approved = _approved_ids(content.get("approved_requirements"), requirement_ids)
    return HumanApproval(
        spec_id=spec_id,
        binding_digest=binding_digest,
        decision="approve" if decision == "approve" else "decline",
        approved_requirement_ids=approved,
        channel=ApprovalChannelName.MCP_ELICITATION,
        principal=principal,
        client=client,
        decided_at=decided_at,
    )


def _approved_ids(raw: object, offered: Sequence[str]) -> tuple[str, ...]:
    if raw is None:
        return tuple(offered)
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "approved_requirements must be a list of requirement IDs")
    chosen = set(raw)
    if not chosen:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "an approval must name at least one requirement")
    if not chosen <= set(offered):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "approved_requirements names IDs that were not shown")
    return tuple(i for i in offered if i in chosen)


def declares_form_elicitation(capabilities: types.ClientCapabilities | None) -> bool:
    """True when the client declared form elicitation (an empty ``elicitation`` object means form)."""
    if capabilities is None or capabilities.elicitation is None:
        return False
    elicitation = capabilities.elicitation
    return elicitation.form is not None or elicitation.url is None


# --------------------------------------------------------------------------------------------
# The channel
# --------------------------------------------------------------------------------------------
class ApprovalChannel:
    """MRTR approval with integrity-protected request state, or the AUTHORIZATION_REQUIRED fallback."""

    def __init__(
        self,
        *,
        server_key: bytes,
        nonce_store: NonceStore,
        clock: Callable[[], float],
        allowed_channels: Sequence[ApprovalChannelName],
    ) -> None:
        self._codec = RequestStateCodec(server_key, clock=clock)
        self._nonces = nonce_store
        self._clock = clock
        channels = tuple(allowed_channels)
        self._elicitation_allowed = ApprovalChannelName.MCP_ELICITATION in channels
        self._cli_allowed = ApprovalChannelName.CLI_TTY in channels

    def fallback(self, spec_id: str, detail: str) -> BoundaryError:
        """``AUTHORIZATION_REQUIRED``; with the CLI next action unless user authority disabled ``cli_tty``."""
        if self._cli_allowed:
            return authorization_required(spec_id, detail)
        return BoundaryError(
            ErrorCode.AUTHORIZATION_REQUIRED,
            f"{detail}; approval.channels allows only mcp_elicitation, so approve from a host that supports it",
        )

    @property
    def elicitation_allowed(self) -> bool:
        """Whether user authority permits ``mcp_elicitation`` at all (``approval.channels``)."""
        return self._elicitation_allowed

    def can_elicit(self, capabilities: types.ClientCapabilities | None, protocol_version: str) -> bool:
        """MRTR elicitation is possible for this request (modern revision and declared form elicitation)."""
        return (
            self._elicitation_allowed
            and protocol_version in MODERN_PROTOCOL_VERSIONS
            and declares_form_elicitation(capabilities)
        )

    def request(
        self,
        approval_request: ApprovalRequest,
        client_caps: types.ClientCapabilities | None,
        *,
        principal: Principal,
        protocol_version: str,
        requested_ids: Sequence[str] | None = None,
    ) -> types.InputRequiredResult | BoundaryError:
        """``InputRequiredResult`` (one form elicitation plus request state) or ``AUTHORIZATION_REQUIRED``.

        The elicitation is offered only when the client declared form elicitation on this request,
        the revision is 2026-07-28 and user authority allows ``mcp_elicitation``.
        """
        try:
            shown = self.presentation(approval_request)
        except BoundaryError as refusal:
            return refusal
        if not self.can_elicit(client_caps, protocol_version):
            return self.fallback(
                approval_request.spec_id,
                "this host cannot ask the user for approval here; the user approves in a terminal",
            )
        token, _ = self._codec.mint(
            approval_request, principal, presentation_digest=shown.digest, requested_ids=requested_ids
        )
        elicit = types.ElicitRequest(
            params=types.ElicitRequestFormParams(message=shown.message, requested_schema=shown.requested_schema)
        )
        return types.InputRequiredResult(input_requests={APPROVAL_INPUT_KEY: elicit}, request_state=token)

    def presentation(self, approval_request: ApprovalRequest) -> Presentation:
        """The exact form for ``approval_request``; ``AUTHORIZATION_REQUIRED`` when it is display-unsafe.

        The refusal's next actions are the exact-text terminal path (unless user authority disabled
        ``cli_tty``) and removing the credential-like value from the BoundarySpec.
        """
        shown = present(approval_request)
        if shown is None:
            raise display_unsafe_refusal(approval_request, cli_allowed=self._cli_allowed)
        return shown

    def confirm_unchanged(
        self,
        current: object,
        *,
        spec_id: str,
        binding_digest: str,
        requirement_ids: Sequence[str],
        presentation_digest: str,
        state_field: bool = True,
    ) -> Presentation:
        """Check that the request the human answered is still the current one, before recording.

        ``current`` is the ``ApprovalRequest`` recomputed now. Raises ``AUTHORIZATION_REQUIRED`` when
        it became display-unsafe, and ``INVALID_ARGUMENT`` (the expired-or-invalid message) when it
        is for another spec or its binding digest, requirement IDs or exact form changed.
        """
        if not isinstance(current, ApprovalRequest) or current.spec_id != spec_id:
            raise _invalid_state(state_field)
        shown = self.presentation(current)
        unchanged = (
            hmac.compare_digest(current.binding_digest, binding_digest)
            and tuple(current.requirement_ids) == tuple(requirement_ids)
            and hmac.compare_digest(shown.digest, presentation_digest)
        )
        if not unchanged:
            raise _invalid_state(state_field)
        return shown

    def complete(
        self,
        input_responses: Mapping[str, Any] | None,
        request_state: str | None,
        *,
        spec_id: str,
        principal: Principal,
        client: ClientInfo | None,
        current: Callable[[], object],
        requested_ids: Sequence[str] | None,
    ) -> HumanApproval | None:
        """Verify ``request_state`` and turn the elicitation response into a ``HumanApproval``.

        Returns ``None`` when the human dismissed the form (nothing to record). Raises
        ``BoundaryError(INVALID_ARGUMENT)`` for a missing, tampered, expired, foreign (other spec or
        principal) or replayed state, for a retry whose arguments name other requirement IDs than the
        first call's (``requested_ids``, bound in the state), and for a response that does not answer
        the form. The nonce
        is consumed as soon as the state verifies, so every state is single use whatever happens next.
        Only then is ``current()`` called (it recomputes the ``ApprovalRequest`` through the engine,
        so a forged state never reaches the engine); :meth:`confirm_unchanged` decides whether the
        answer still applies (``AUTHORIZATION_REQUIRED`` if the text became display-unsafe,
        ``INVALID_ARGUMENT`` if the spec, binding digest, requirement IDs or form changed).
        """
        if not self._elicitation_allowed:
            raise _invalid_state()
        state = self._codec.verify(request_state, principal)
        if state.spec_id != spec_id:
            raise _invalid_state()
        if state.requested_ids != (None if requested_ids is None else tuple(requested_ids)):
            raise _invalid_state()
        if not self._nonces.consume(state.nonce, float(state.expires_at)):
            raise _invalid_state()
        responses = dict(input_responses or {})
        response = responses.get(APPROVAL_INPUT_KEY)
        if set(responses) != {APPROVAL_INPUT_KEY} or not isinstance(response, types.ElicitResult):
            raise BoundaryError(
                ErrorCode.INVALID_ARGUMENT,
                "the retry must carry exactly one elicitation response under 'approval'",
                fields=["inputResponses"],
            )
        self.confirm_unchanged(
            current(),
            spec_id=state.spec_id,
            binding_digest=state.binding_digest,
            requirement_ids=state.requirement_ids,
            presentation_digest=state.presentation_digest,
        )
        return decision_from_elicitation(
            response,
            spec_id=state.spec_id,
            binding_digest=state.binding_digest,
            requirement_ids=state.requirement_ids,
            principal=principal,
            client=client,
            decided_at=datetime.fromtimestamp(self._clock(), tz=UTC),
        )


__all__ = [
    "APPROVAL_INPUT_KEY",
    "INVALID_STATE_MESSAGE",
    "STATE_TTL_S",
    "ApprovalChannel",
    "ApprovalState",
    "InMemoryNonceStore",
    "NonceStore",
    "Presentation",
    "RequestStateCodec",
    "authorization_required",
    "cli_approval_action",
    "decision_from_elicitation",
    "declares_form_elicitation",
    "display_unsafe_refusal",
    "elicitation_form",
    "exact_text_action",
    "is_display_safe",
    "new_nonce",
    "present",
    "presentation_digest",
    "remove_credential_action",
]
