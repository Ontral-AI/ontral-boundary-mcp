"""Deep-mode requester consent inside ``boundary_audit`` (OCR-BM00-8): one MRTR form, or AUTHORIZATION_REQUIRED.

BM-00's contract (``contracts.consent``) decides *whether* a deep audit may call a model; this
module is BM-14's surface for asking the requesting human. The flow, driven by
``tools.ToolService._audit``:

1. ``audit_start`` fails with a refusal for which ``is_deep_consent_refusal(error)`` is true;
2. every case BM-00 rule 6 names is refused first, with ``AUTHORIZATION_REQUIRED`` naming why
   (:meth:`DeepConsentChannel.unavailable` and :func:`unsupported_refusal`): user authority
   (``approval.channels``) without ``mcp_elicitation``, a 2025-11-25 host (for a remote requester
   this is the rule's "remote legacy host"; a local one gets the same refusal, because the consent
   round trip exists only as MRTR request state), a request that declared no form elicitation, and
   an engine without ``DeepConsentAPI``;
3. ``consent_api(engine).deep_consent_request(req, MCP_ELICITATION, ctx)`` returns the exact
   ``text`` and ``binding_digest``;
4. BM-14's display-safety rule (Phase D S1) applies to that exact text: when BM-00
   ``mask_credentials`` would change it, no form is sent and the result is ``AUTHORIZATION_REQUIRED``
   naming why (a count of the credential-like spans, never the text);
5. otherwise **one** form elicitation whose message is ``text`` unchanged, with a single
   ``decision`` field (``consent`` or ``decline``), and request state of kind ``deep_consent``
   bound to the principal (keyed tag), the binding digest, the presentation digest (the exact form),
   a single-use nonce and ten minutes. It uses the approval channel's key (the same server key,
   hence the same derived MAC key) and the same nonce store;
6. the retry verifies the state first (MAC, version, issue and expiry, principal, kind, then the
   nonce and the response shape), so a forged state never reaches the engine. A dismissed form
   (``cancel``) then ends with ``AUTHORIZATION_REQUIRED`` and **no** engine call. Otherwise the
   request is recomputed: newly display-unsafe text is ``AUTHORIZATION_REQUIRED``; a changed binding
   digest or presentation digest is ``INVALID_ARGUMENT``; nothing is recorded in either case. An
   accepted form maps to ``consent`` or ``decline`` and the host's ``decline`` action to
   ``decline``; ``deep_consent`` records it; only a recorded consent is followed by ``audit_start``.

Requests never carry consent: the tool's request model is closed, request ``_meta`` is never read,
and the only inputs to a :class:`~ontral_boundary.contracts.consent.DeepConsent` are the verified
state, the recomputed request and the elicitation response the host collected from its user.
"""

from __future__ import annotations

import hmac
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final

import mcp_types as types
from mcp_types.version import MODERN_PROTOCOL_VERSIONS

from ontral_boundary.contracts.canonical import is_digest
from ontral_boundary.contracts.consent import (
    DEEP_CONSENT_UNSUPPORTED,
    ConsentDecision,
    DeepConsent,
    DeepConsentRequest,
)
from ontral_boundary.contracts.engine import ClientInfo, Principal
from ontral_boundary.contracts.enums import ApprovalChannel as ApprovalChannelName
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.records import NextAction
from ontral_boundary.contracts.redaction import mask_credentials

from .approval import (
    NonceStore,
    Presentation,
    RequestStateCodec,
    declares_form_elicitation,
    is_display_safe,
    new_nonce,
    presentation_digest,
)

CONSENT_INPUT_KEY: Final = "deep_consent"
"""The ``inputRequests``/``inputResponses`` key of the consent form."""
CONSENT_STATE_KIND: Final = "deep_consent"
_STATE_VERSION: Final = 1
_DECISIONS: Final = ("consent", "decline")
CLI_DEEP_AUDIT_COMMAND: Final = "boundary audit --mode deep"
INVALID_CONSENT_STATE_MESSAGE: Final = "deep-mode consent request expired or invalid; call boundary_audit again"
_NEEDS_CONSENT: Final = "deep mode needs the requesting user's consent, and "
_NOTHING_STARTED: Final = "; nothing was recorded and no audit was started"


# --------------------------------------------------------------------------------------------
# Refusals (BM-00 rule 6): AUTHORIZATION_REQUIRED naming why, never a silent approval
# --------------------------------------------------------------------------------------------
def terminal_action() -> NextAction:
    """The local requester's trusted path: run the deep audit in their own terminal (``cli_tty``)."""
    return NextAction(
        tool="cli",
        arguments={"command": CLI_DEEP_AUDIT_COMMAND},
        why=(
            "the requesting human runs the deep audit in the environment's directory in a trusted local "
            "terminal, where Boundary shows the exact consent text and asks; the AI agent cannot consent"
        ),
        requires_user=True,
    )


def consent_refusal(
    principal: Principal, why: str, *, cli_allowed: bool, code: ErrorCode = ErrorCode.AUTHORIZATION_REQUIRED
) -> BoundaryError:
    """``AUTHORIZATION_REQUIRED`` naming ``why``; a local requester gets the terminal path (if allowed).

    A remote requester never gets the terminal: the operator's ``cli_tty`` never consents for it.
    """
    detail = f"{_NEEDS_CONSENT}{why}{_NOTHING_STARTED}"
    if principal.kind != "local":
        detail += "; a remote requester consents only through a 2026-07-28 form elicitation on its own host"
        return BoundaryError(code, detail)
    if not cli_allowed:
        detail += "; approval.channels does not allow cli_tty, so the terminal cannot ask either"
        return BoundaryError(code, detail)
    return BoundaryError(code, detail, next_actions=[terminal_action()])


def unsupported_refusal(principal: Principal, *, cli_allowed: bool) -> BoundaryError:
    """Rule 6 for an engine without ``DeepConsentAPI`` (BM-00 ``DEEP_CONSENT_UNSUPPORTED``)."""
    detail = DEEP_CONSENT_UNSUPPORTED
    if principal.kind == "local" and cli_allowed:
        return BoundaryError(ErrorCode.AUTHORIZATION_REQUIRED, detail, next_actions=[terminal_action()])
    return BoundaryError(ErrorCode.AUTHORIZATION_REQUIRED, detail)


def display_unsafe_consent(request: DeepConsentRequest, principal: Principal, *, cli_allowed: bool) -> BoundaryError:
    """``AUTHORIZATION_REQUIRED`` for consent text that must not be displayed (no form, nothing recorded).

    It names how many spans would have been masked; it never carries the text, the secret or a
    masked rendition of either.
    """
    spans = max(1, mask_credentials(request.text).count)
    why = (
        f"the consent text contains {spans} credential-like value(s) that Boundary does not show through an "
        "MCP host, and a consent may not bind to text the human could not read, so no consent form was sent"
    )
    return consent_refusal(principal, why, cli_allowed=cli_allowed)


def _invalid_state() -> BoundaryError:
    return BoundaryError(ErrorCode.INVALID_ARGUMENT, INVALID_CONSENT_STATE_MESSAGE, fields=["requestState"])


# --------------------------------------------------------------------------------------------
# The form and its response
# --------------------------------------------------------------------------------------------
def consent_form(request: DeepConsentRequest) -> tuple[str, dict[str, Any]]:
    """The message (exactly ``request.text``) and the flat requested schema (one ``decision``).

    It never masks anything: callers show it only for display-safe text (:func:`present_consent`).
    """
    schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "decision": {
                "type": "string",
                "title": "Decision",
                "description": (
                    "consent records your consent to model use in this one deep audit; decline records a refusal."
                ),
                "enum": list(_DECISIONS),
            },
        },
        "required": ["decision"],
    }
    return request.text, schema


def present_consent(request: DeepConsentRequest) -> Presentation | None:
    """The exact form for ``request``, or ``None`` when its text is display-unsafe.

    The message is the text itself; the schema is fixed and carries no request data, but each of
    its strings is checked too (defense in depth, as for approval forms).
    """
    if not is_display_safe(request.text):
        return None
    message, schema = consent_form(request)
    decision = schema["properties"]["decision"]
    strings = [message, decision["title"], decision["description"], *decision["enum"]]
    if not all(is_display_safe(text) for text in strings):
        return None
    return Presentation(message=message, requested_schema=schema, digest=presentation_digest(message, schema))


def decision_from_response(result: types.ElicitResult) -> ConsentDecision | None:
    """The decision a form response expresses, or ``None`` when the human dismissed it (``cancel``).

    A pure function of the response, checked before any engine call. ``accept`` maps to the form's
    ``consent`` or ``decline``; the host's ``decline`` action is a decline. An accepted response
    that does not answer the form exactly is ``INVALID_ARGUMENT``.
    """
    if result.action == "cancel":
        return None
    if result.action != "accept":
        return "decline"
    content = result.content or {}
    if set(content) != {"decision"} or content.get("decision") not in _DECISIONS:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "the elicitation response does not match the consent form")
    return "consent" if content["decision"] == "consent" else "decline"


def consent_for(
    decision: ConsentDecision,
    *,
    binding_digest: str,
    principal: Principal,
    client: ClientInfo | None,
    decided_at: datetime,
) -> DeepConsent:
    """The ``DeepConsent`` for ``deep_consent``: always channel ``mcp_elicitation`` and the caller's principal."""
    return DeepConsent(
        binding_digest=binding_digest,
        decision=decision,
        channel=ApprovalChannelName.MCP_ELICITATION,
        principal=principal,
        client=client,
        decided_at=decided_at,
    )


# --------------------------------------------------------------------------------------------
# Request state of kind ``deep_consent``
# --------------------------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class ConsentState:
    """The verified content of a ``deep_consent`` request state."""

    binding_digest: str
    presentation_digest: str
    nonce: str
    issued_at: int
    expires_at: int


def mint_consent_state(
    codec: RequestStateCodec, request: DeepConsentRequest, principal: Principal, *, presentation: str
) -> tuple[str, ConsentState]:
    """A fresh single-use state bound to ``principal``, the binding digest and the exact form shown."""
    if not is_digest(presentation):
        raise ValueError("presentation must be a sha256: digest")
    now = codec.now()
    state = ConsentState(
        binding_digest=request.binding_digest,
        presentation_digest=presentation,
        nonce=new_nonce(),
        issued_at=now,
        expires_at=codec.expiry(now),
    )
    payload = {
        "v": _STATE_VERSION,
        "k": CONSENT_STATE_KIND,
        "d": state.binding_digest,
        "f": state.presentation_digest,
        "n": state.nonce,
        "i": state.issued_at,
        "e": state.expires_at,
        "p": codec.principal_tag(principal),
    }
    return codec.seal(payload), state


def verify_consent_state(codec: RequestStateCodec, token: object, principal: Principal) -> ConsentState:
    """Verify ``token`` for ``principal``: ``INVALID_ARGUMENT`` (nothing else happens) on any failure.

    Checked in order: type, size and shape and the MAC (``codec.unseal``), the version, the issue
    and expiry times, the principal binding, the kind, then the field shapes. The nonce is *not*
    consumed here.
    """
    try:
        payload = codec.unseal(token)
    except BoundaryError:
        raise _invalid_state() from None  # the consent message, never the approval one
    if not isinstance(payload, dict) or payload.get("v") != _STATE_VERSION:
        raise _invalid_state()
    issued, expires = payload.get("i"), payload.get("e")
    if type(issued) is not int or type(expires) is not int or not codec.within_lifetime(issued, expires):
        raise _invalid_state()
    if not codec.principal_matches(payload.get("p"), principal):
        raise _invalid_state()
    if payload.get("k") != CONSENT_STATE_KIND or set(payload) != {"v", "k", "d", "f", "n", "i", "e", "p"}:
        raise _invalid_state()
    binding, shown, nonce = payload["d"], payload["f"], payload["n"]
    if not (isinstance(binding, str) and is_digest(binding) and isinstance(shown, str) and is_digest(shown)):
        raise _invalid_state()
    if not isinstance(nonce, str) or not nonce:
        raise _invalid_state()
    return ConsentState(binding, shown, nonce, issued, expires)


# --------------------------------------------------------------------------------------------
# The channel
# --------------------------------------------------------------------------------------------
class DeepConsentChannel:
    """MRTR deep-mode consent with integrity-protected request state, or the AUTHORIZATION_REQUIRED refusal.

    ``server_key`` and ``nonce_store`` are the approval channel's (``build_server`` passes the same
    objects), so both kinds of state share one MAC key and one single-use record; the ``kind``
    field keeps an approval state from ever completing a consent, and the reverse.
    """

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

    @property
    def cli_allowed(self) -> bool:
        return self._cli_allowed

    def unavailable(
        self, principal: Principal, capabilities: types.ClientCapabilities | None, version: str
    ) -> str | None:
        """Why this request cannot ask for consent (BM-00 rule 6), or ``None`` when it can."""
        if not self._elicitation_allowed:
            return "approval.channels in the user config does not allow mcp_elicitation, so this host cannot ask"
        if version not in MODERN_PROTOCOL_VERSIONS:
            who = "a remote requester's" if principal.kind != "local" else "the requesting user's"
            return f"this host speaks the legacy {version} protocol, on which Boundary does not ask for {who} consent"
        if not declares_form_elicitation(capabilities):
            return "this host did not declare form elicitation on this request, so it cannot ask the requesting user"
        return None

    def refuse(self, principal: Principal, why: str) -> BoundaryError:
        return consent_refusal(principal, why, cli_allowed=self._cli_allowed)

    def unsupported(self, principal: Principal) -> BoundaryError:
        return unsupported_refusal(principal, cli_allowed=self._cli_allowed)

    def presentation(self, request: DeepConsentRequest, principal: Principal) -> Presentation:
        """The exact form; ``AUTHORIZATION_REQUIRED`` (no form, nothing recorded) when display-unsafe."""
        shown = present_consent(request)
        if shown is None:
            raise display_unsafe_consent(request, principal, cli_allowed=self._cli_allowed)
        return shown

    def ask(self, request: DeepConsentRequest, principal: Principal) -> types.InputRequiredResult:
        """One form elicitation showing ``request.text`` unchanged, plus a fresh ``deep_consent`` state."""
        shown = self.presentation(request, principal)
        token, _ = mint_consent_state(self._codec, request, principal, presentation=shown.digest)
        elicit = types.ElicitRequest(
            params=types.ElicitRequestFormParams(message=shown.message, requested_schema=shown.requested_schema)
        )
        return types.InputRequiredResult(input_requests={CONSENT_INPUT_KEY: elicit}, request_state=token)

    def verify(
        self, input_responses: Mapping[str, Any] | None, request_state: str | None, principal: Principal
    ) -> tuple[ConsentState, types.ElicitResult]:
        """The verified state and the one response; ``INVALID_ARGUMENT`` otherwise. Burns the nonce.

        Runs before any engine call: the state (MAC, version, times, principal, kind), then the
        single-use nonce (consumed as soon as the state verifies, whatever happens next), then the
        response shape (exactly one :class:`~mcp_types.ElicitResult` under ``deep_consent``).
        """
        state = verify_consent_state(self._codec, request_state, principal)
        if not self._nonces.consume(state.nonce, float(state.expires_at)):
            raise _invalid_state()
        responses = dict(input_responses or {})
        response = responses.get(CONSENT_INPUT_KEY)
        if set(responses) != {CONSENT_INPUT_KEY} or not isinstance(response, types.ElicitResult):
            raise BoundaryError(
                ErrorCode.INVALID_ARGUMENT,
                f"the retry must carry exactly one elicitation response under '{CONSENT_INPUT_KEY}'",
                fields=["inputResponses"],
            )
        return state, response

    def confirm_unchanged(self, current: DeepConsentRequest, state: ConsentState, principal: Principal) -> None:
        """The recomputed request must still be display-safe and bound to the same digest and form.

        ``AUTHORIZATION_REQUIRED`` when it became display-unsafe; ``INVALID_ARGUMENT`` (the
        expired-or-invalid message) when its binding digest or exact form changed.
        """
        shown = self.presentation(current, principal)
        unchanged = hmac.compare_digest(current.binding_digest, state.binding_digest) and hmac.compare_digest(
            shown.digest, state.presentation_digest
        )
        if not unchanged:
            raise _invalid_state()

    def decided_at(self) -> datetime:
        return datetime.fromtimestamp(self._clock(), tz=UTC)


def declined_refusal() -> BoundaryError:
    """``AUTHORIZATION_REQUIRED`` after a recorded decline: ``audit_start`` is not called."""
    return BoundaryError(
        ErrorCode.AUTHORIZATION_REQUIRED,
        "the requesting user declined model use for this deep audit; the decline was recorded and no audit was started",
    )


__all__ = [
    "CLI_DEEP_AUDIT_COMMAND",
    "CONSENT_INPUT_KEY",
    "CONSENT_STATE_KIND",
    "INVALID_CONSENT_STATE_MESSAGE",
    "ConsentState",
    "DeepConsentChannel",
    "consent_for",
    "consent_form",
    "consent_refusal",
    "decision_from_response",
    "declined_refusal",
    "display_unsafe_consent",
    "mint_consent_state",
    "present_consent",
    "terminal_action",
    "unsupported_refusal",
    "verify_consent_state",
]
