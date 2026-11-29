"""Deep-mode and model-use authorization: user config and human consent, never the request.

Order of checks (each before any model call, so a refused audit makes none):

1. offline (request flag or user config) refuses deep mode: INVALID_ARGUMENT
   ``deep mode requires a model provider; offline forbids it``;
2. ``model_audit.enabled = true`` and ``model_audit.provider`` in the user config
   (``AuthorityConfig.model_audit_enabled`` / ``model_provider``) and an injected provider:
   otherwise AUTHORIZATION_REQUIRED naming those keys;
3. a provider that reports cost needs ``budget.max_cost_usd``: otherwise INVALID_ARGUMENT;
4. requester consent, BM-00's frozen contract (``contracts.consent``, OCR-BM00-7):

   * ``deep_consent_required(ctx)``: a **remote** principal always needs a recorded consent of its
     own, whatever ``model_consent`` says (an operator's ``waived`` never substitutes for it); a
     local principal needs one unless the user config says ``waived``;
   * the recorded consent: for each channel the subject can name (the channel is part of the
     binding digest; a remote requester's only ``mcp_elicitation``), the expected subject is
     resolved by the **injected** :class:`ConsentSubjects` (the composition's one shared
     resolution, never a copy), and the injected ``DeepConsentLedger``'s
     ``latest(ctx.principal, deep_consent_binding_digest(expected))`` must pass
     ``check_deep_consent``. ``AuditEngine`` consumes the granted record atomically with creating
     the audit (``ledger.consume``; ``False`` refuses the start);
   * the injected :class:`ConsentGate` (the CLI's TTY) stays an alternative **for local principals
     only**; it is never consulted for a remote one;
   * otherwise ``deep_consent_refusal`` (AUTHORIZATION_REQUIRED, recognised by
     ``is_deep_consent_refusal``). Without the injected subjects and ledger no recorded consent can
     be read, so a remote principal is always refused; a local principal without them keeps the
     earlier refusal, :class:`ConsentRequired`, carrying the :class:`ModelConsentRequest` and a
     ``requires_user`` next action that names provider, model and budget.

Describing the provider (identity and capabilities) is not a model call.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Final, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict

from ontral_boundary.contracts.consent import (
    DeepConsentCheck,
    DeepConsentLedger,
    DeepConsentSubject,
    check_deep_consent,
    deep_consent_binding_digest,
    deep_consent_refusal,
    deep_consent_required,
)
from ontral_boundary.contracts.engine import AuditRequest, AuthorityConfig, CallContext
from ontral_boundary.contracts.enums import ApprovalChannel, AuditMode
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import ModelProvider
from ontral_boundary.contracts.records import Budget, ModelIdentity, NextAction

OFFLINE_DEEP: Final = "deep mode requires a model provider; offline forbids it"
ENABLE_KEY: Final = "model_audit.enabled"
PROVIDER_KEY: Final = "model_audit.provider"
UNWIRED_CONSENT: Final = "this engine reads no recorded consent (no consent subjects and ledger are wired)"
"""The reason of the MISSING refusal when ``AuditEngine`` has no ``consent_subjects`` and ``consent_ledger``."""
RACED_CONSENT: Final = "another audit start used this consent first"
"""The reason of the CONSUMED refusal when ``ledger.consume`` returns False at creation."""


class ModelConsentRequest(BaseModel):
    """What a human consents to before a deep audit may call a model."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    environment_id: str
    request_digest: str
    provider: str
    model_id: str
    max_model_calls: int | None
    max_tokens: int | None
    max_cost_usd: str | None
    wall_time_s: int | None


@runtime_checkable
class ConsentGate(Protocol):
    """Human consent channel (MCP elicitation or a CLI prompt, composed by BM-14/BM-15)."""

    def request_consent(self, request: ModelConsentRequest, ctx: CallContext) -> bool:
        """True only when a human consented to exactly ``request``."""
        ...


@runtime_checkable
class ConsentSubjects(Protocol):
    """The one resolution of a deep audit's consent subject, injected by the composition (BM-15 owns it).

    BM-15's ``ontral_boundary.app.consent.DeepConsentSubjects`` implements it. BM-08 never imports
    the composition and never keeps a copy, so the digest BM-14 recomputes on its retry is the one
    BM-08 checks.
    """

    def subject(self, req: AuditRequest, channel: ApprovalChannel, ctx: CallContext) -> DeepConsentSubject:
        """The consent subject of the deep audit ``req`` would start for ``ctx`` through ``channel``."""
        ...


class ConsentRequired(BoundaryError):  # noqa: N818 - an outcome the caller handles, not a defect
    """AUTHORIZATION_REQUIRED with the consent request a human must answer."""

    def __init__(self, request: ModelConsentRequest) -> None:
        budget = f"{request.max_model_calls} model calls, {request.max_tokens} tokens" + (
            f", USD {request.max_cost_usd}" if request.max_cost_usd else ""
        )
        arguments: dict[str, str | int | bool | tuple[str, ...]] = {
            "environment_id": request.environment_id,
            "mode": "deep",
            "provider": request.provider[:64],
            "model": request.model_id[:64],
        }
        if request.max_model_calls is not None:
            arguments["max_model_calls"] = request.max_model_calls
        if request.max_tokens is not None:
            arguments["max_tokens"] = request.max_tokens
        if request.max_cost_usd is not None:
            arguments["max_cost_usd"] = request.max_cost_usd
        super().__init__(
            ErrorCode.AUTHORIZATION_REQUIRED,
            f"deep mode needs per-audit consent for provider {request.provider}, model {request.model_id}, "
            f"budget {budget}",
            next_actions=(
                NextAction(
                    tool="boundary_audit",
                    arguments=arguments,
                    why=f"a human must consent to model use ({request.provider} {request.model_id}, {budget})"[:240],
                    requires_user=True,
                ),
            ),
        )
        self.request = request


def refuse_offline_deep() -> BoundaryError:
    return BoundaryError(ErrorCode.INVALID_ARGUMENT, OFFLINE_DEEP, fields=("mode", "offline"))


def check_enabled(authority: AuthorityConfig, provider: ModelProvider | None) -> None:
    """AUTHORIZATION_REQUIRED unless the user config enables model audits and names a provider."""
    if not authority.model_audit_enabled or authority.model_provider is None or provider is None:
        raise BoundaryError(
            ErrorCode.AUTHORIZATION_REQUIRED,
            f"deep mode needs {ENABLE_KEY} = true and {PROVIDER_KEY} set in the user config file",
            next_actions=(
                NextAction(
                    tool="cli",
                    arguments={"command": "boundary config"},
                    why=f"set {ENABLE_KEY} = true and {PROVIDER_KEY} in the user config (repository text cannot)",
                    requires_user=True,
                ),
            ),
        )


def deep_model(
    *, authority: AuthorityConfig, offline: bool, provider: ModelProvider | None, budget: Budget
) -> ModelIdentity:
    """Run checks 1-3 of the module docstring; return the model identity to bind to the subject."""
    if offline or authority.offline:
        raise refuse_offline_deep()
    check_enabled(authority, provider)
    assert provider is not None  # noqa: S101 - check_enabled refused None
    identity = provider.describe()
    if provider.capabilities().reports_cost and budget.max_cost_usd is None:
        raise BoundaryError(
            ErrorCode.INVALID_ARGUMENT,
            "deep mode with a provider that reports cost requires budget.max_cost_usd",
            fields=("budget.max_cost_usd",),
        )
    return ModelIdentity(provider=identity.provider, model_id=identity.model_id, parameters=dict(identity.parameters))


def consent_channels(ctx: CallContext) -> tuple[ApprovalChannel, ...]:
    """Every channel a consent subject for ``ctx`` can name: a remote requester's only ``mcp_elicitation``."""
    if ctx.principal.kind == "local":
        return tuple(ApprovalChannel)
    return (ApprovalChannel.MCP_ELICITATION,)


def recorded_consent(
    *,
    request: AuditRequest,
    ctx: CallContext,
    subjects: ConsentSubjects | None,
    ledger: DeepConsentLedger | None,
    now: datetime,
) -> DeepConsentCheck:
    """The recorded consent for the deep audit ``request`` would start (check 4's ledger part).

    For each channel of :func:`consent_channels`: ``expected = subjects.subject(request, channel,
    ctx)``, then ``check_deep_consent(expected, ledger.latest(ctx.principal,
    deep_consent_binding_digest(expected)), ctx, now=now)``. The first GRANTED check is returned;
    otherwise the first refusal that is not MISSING (the most specific one), else MISSING. Without
    ``subjects`` and ``ledger`` it is MISSING (:data:`UNWIRED_CONSENT`): nothing can be read.
    """
    if subjects is None or ledger is None:
        return DeepConsentCheck(status="MISSING", reason=UNWIRED_CONSENT)
    refused: list[DeepConsentCheck] = []
    for channel in consent_channels(ctx):
        expected = subjects.subject(request, channel, ctx)
        record = ledger.latest(ctx.principal, deep_consent_binding_digest(expected))
        check = check_deep_consent(expected, record, ctx, now=now)
        if check.status == "GRANTED" and check.consent_record_id is not None:
            return check
        refused.append(check)
    return next((c for c in refused if c.status != "MISSING"), refused[0])


def require_deep_consent(
    *,
    request: AuditRequest,
    ctx: CallContext,
    model: ModelIdentity,
    budget: Budget,
    request_digest: str,
    gate: ConsentGate | None,
    subjects: ConsentSubjects | None,
    ledger: DeepConsentLedger | None,
    now: datetime,
) -> str | None:
    """Check 4 of the module docstring, before any model call.

    Returns the ID of the recorded consent the caller must consume atomically with creating the
    audit, or None when nothing is to be consumed: consent is not required (a local principal
    under ``waived``), or a local principal's :class:`ConsentGate` said yes. Raises
    ``deep_consent_refusal``, or, for a local principal without the injected subjects and ledger,
    the earlier :class:`ConsentRequired`.
    """
    if not deep_consent_required(ctx):
        return None
    found = recorded_consent(request=request, ctx=ctx, subjects=subjects, ledger=ledger, now=now)
    if found.status == "GRANTED" and found.consent_record_id is not None:
        return found.consent_record_id
    if ctx.principal.kind != "local":  # a remote requester's own recorded consent, or nothing
        raise deep_consent_refusal(found, request)
    consent_request = ModelConsentRequest(
        environment_id=request.environment_id,
        request_digest=request_digest,
        provider=model.provider,
        model_id=model.model_id,
        max_model_calls=budget.max_model_calls,
        max_tokens=budget.max_tokens,
        max_cost_usd=budget.max_cost_usd,
        wall_time_s=budget.wall_time_s,
    )
    try:
        granted = gate is not None and gate.request_consent(consent_request, ctx) is True
    except Exception:  # noqa: BLE001 - a failing consent channel is a refusal, never consent
        granted = False
    if granted:
        return None
    if subjects is None or ledger is None:
        raise ConsentRequired(consent_request)
    raise deep_consent_refusal(found, request)


def authorize_deep(
    *,
    authority: AuthorityConfig,
    offline: bool,
    provider: ModelProvider | None,
    gate: ConsentGate | None,
    budget: Budget,
    environment_id: str,
    request_digest: str,
    ctx: CallContext,
) -> ModelIdentity:
    """Checks 1-4 without a consent ledger (so a remote principal is always refused); the model identity.

    ``AuditEngine`` runs :func:`deep_model` and :func:`require_deep_consent` itself, so that an
    idempotent replay is answered between them and the granted consent is consumed at creation.
    """
    model = deep_model(authority=authority, offline=offline, provider=provider, budget=budget)
    require_deep_consent(
        request=AuditRequest(environment_id=environment_id, mode=AuditMode.DEEP),
        ctx=ctx,
        model=model,
        budget=budget,
        request_digest=request_digest,
        gate=gate,
        subjects=None,
        ledger=None,
        now=datetime.now(UTC),
    )
    return model


__all__ = [
    "ENABLE_KEY",
    "OFFLINE_DEEP",
    "PROVIDER_KEY",
    "RACED_CONSENT",
    "UNWIRED_CONSENT",
    "ConsentGate",
    "ConsentRequired",
    "ConsentSubjects",
    "ModelConsentRequest",
    "authorize_deep",
    "check_enabled",
    "consent_channels",
    "deep_model",
    "recorded_consent",
    "refuse_offline_deep",
    "require_deep_consent",
]
