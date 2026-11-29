"""Requester consent for deep-mode model use (frozen in BM-00 correction 3b).

Deep mode calls a model provider. That spends the operator's provider budget on behalf of the
principal that asked for the audit, so the **requesting human** must consent to it, through a
human-facing channel, for exactly that audit. This module is the contract BM-08 (enforcement),
BM-14 (elicitation inside ``boundary_audit``), BM-15 (wiring) and BM-16 (the remote E2E leg)
implement. It is additive: :class:`~.engine.EngineAPI` is unchanged.

**Form.** The two engine operations live in a separate protocol, :class:`DeepConsentAPI`, which
BM-15's ``Engine`` adopts. A caller obtains it only through :func:`consent_api`, which raises
``AUTHORIZATION_REQUIRED`` when the engine does not implement it, so a missing implementation is
never read as consent. When BM-15 implements both operations, a later BM-00 pass folds them into
``EngineAPI`` (and ``ENGINE_METHODS``); ``DeepConsentAPI`` then stays as a narrower alias.

**Flow** (analogous to ``spec_approval_request``/``spec_approve``):

1. ``boundary_audit`` with ``mode = "deep"``: BM-08 refuses with ``AUTHORIZATION_REQUIRED`` unless
   :func:`check_deep_consent` allows it (rule 1 below);
2. the surface calls ``deep_consent_request(req, channel, ctx)``: the engine resolves everything
   the audit would bind (provider, model, effective budget, checks, spec status) and returns a
   :class:`DeepConsentRequest` with the exact text and the ``binding_digest``; it remembers the
   request in the :class:`DeepConsentLedger` for ``ctx.principal``;
3. the surface shows ``text`` unchanged to the human (BM-14: one form elicitation through MRTR;
   BM-15's CLI: the TTY) and turns the human's answer into a :class:`DeepConsent`;
4. ``deep_consent(consent, ctx)`` validates it with :func:`record_deep_consent` and stores the
   :class:`DeepConsentRecord`;
5. the surface calls ``audit_start`` again with the same request; BM-08 rebuilds the expected
   :class:`DeepConsentSubject` once for **every channel** of :func:`deep_consent_channels`
   (``ctx.authority.approval_channels`` that the principal may use, in that order: a remote
   principal only ``mcp_elicitation``), as BM-15's ``DeepConsentSubjects`` resolves them, reads
   the ledger's latest record for ``(ctx.principal, binding_digest)`` of each, and starts only when
   :func:`check_deep_consent` returns ``GRANTED`` for one of them; it consumes that record
   atomically when it creates the audit. When none is ``GRANTED`` it refuses with the first
   channel's status that is not ``MISSING``, else ``MISSING``.

**Normative rules** (BM-08 enforces 1 to 5 with :func:`check_deep_consent`; rule 6 is
:func:`consent_api`'s and the surfaces' (BM-14, BM-15's CLI); the acceptance hooks are listed in
``docs/modules/BM-00.md``):

1. **Who must consent.** A ``remote`` principal always needs a recorded consent of its own,
   whatever ``AuthorityConfig.model_consent`` says: an operator's ``waived`` applies only to local
   principals (the operator's own OS user), and **a local operator waiver never substitutes for a
   remote requester's consent** (:func:`deep_consent_required`). A local principal needs one
   unless the user config says ``waived``.
2. **Binding.** A consent binds to the canonical digest of a :class:`DeepConsentSubject` and its
   text: the requester (``kind``, ``issuer`` and ``subject``), the audit request (environment,
   spec and its status, Boundary version, mode, effective checks, the caller's roots), the
   model-assisted operation, the provider identity (provider, model, parameters), the effective
   budget, and the approval context (channel, surface, client). Any difference is ``MISMATCHED``.
3. **Who decides.** Only the requester, through a channel the user config allows. A remote
   requester decides only through ``mcp_elicitation`` on its own host: the operator's terminal
   (``cli_tty``) never consents for a remote principal.
4. **Lifetime.** A request is answerable for :data:`DEEP_CONSENT_REQUEST_TTL_S` seconds after it
   was issued; a decision outside that window is refused and nothing is recorded. A recorded
   consent authorizes **one** audit start within :data:`DEEP_CONSENT_USE_TTL_S` seconds after the
   decision; later it is ``STALE``, once used it is ``CONSUMED``. A later decline for the same
   digest supersedes an earlier consent, consumed or not. A consent authorizes one start for its
   own principal only: ``consent_record_id`` is a unique, unguessable handle (at least 128 random
   bits), and a ledger never stores two records under one ID.
5. **Fail closed.** Missing, declined, cancelled (no decision recorded), invalid, stale, consumed
   or mismatched consent refuses the audit with ``AUTHORIZATION_REQUIRED`` before any model call,
   and nothing in a request, a tool argument, request ``_meta`` or model output can produce a
   consent.
6. **Unsupported hosts.** A host or surface without the required consent mechanism (no declared
   form elicitation, ``approval.channels`` without the channel, an engine without
   :class:`DeepConsentAPI`, a legacy transport that cannot ask) gets ``AUTHORIZATION_REQUIRED``
   naming why, never a silent approval.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from datetime import datetime, timedelta
from typing import Annotated, Final, Literal, Protocol, Self, runtime_checkable

from pydantic import Field, StringConstraints, model_validator

from ._base import Digest, FrozenModel, NameStr, PathStr, RefStr, ShortStr, Text280, UtcDatetime
from .canonical import digest
from .engine import AuditRequest, CallContext, ClientInfo, Principal
from .enums import ApprovalChannel, AuditMode, CheckFamily, SpecStatus, Surface
from .errors import BoundaryError, ErrorCode
from .ids import AuditId, EnvironmentId, SpecId
from .records import Budget, NextAction
from .redaction import REDACTED, is_secret_key, mask_credentials

DEEP_CONSENT_VERSION: Final = "boundary.deep_consent.v1"
DEEP_CONSENT_REQUEST_TTL_S: Final = 600
"""A consent request can be answered for ten minutes after it was issued (as approval request state)."""
DEEP_CONSENT_USE_TTL_S: Final = 600
"""A recorded consent authorizes one audit start within ten minutes after the decision."""
MAX_CLOCK_SKEW_S: Final = 60
"""A decision dated further than this in the future is invalid."""
DEEP_CONSENT_METHODS: Final[tuple[str, ...]] = ("deep_consent_request", "deep_consent")
DEEP_CONSENT_UNSUPPORTED: Final = (
    "deep mode needs the requesting user's consent, and this engine has no deep-mode consent operation; "
    "nothing was started"
)
DEEP_CONSENT_REFUSAL_PREFIX: Final = "deep mode needs the requesting user's consent ("
"""Every refusal from :func:`deep_consent_refusal` has a ``detail`` that starts with this."""
MODEL_OPERATION_DEEP_SEARCH: Final = "deep_audit.model_assisted_search"
ModelOperation = Literal["deep_audit.model_assisted_search"]
"""The model-assisted operations a consent can name (v0.1: deep mode's reward-path search)."""
ConsentDecision = Literal["consent", "decline"]
ConsentStatus = Literal["GRANTED", "NOT_REQUIRED", "MISSING", "DECLINED", "CONSUMED", "STALE", "MISMATCHED", "INVALID"]
ALLOWING_STATUSES: Final[frozenset[str]] = frozenset({"GRANTED", "NOT_REQUIRED"})
ParameterValue = str | int | bool
RecordId = Annotated[str, StringConstraints(min_length=1, max_length=256)]


# --------------------------------------------------------------------------------------------
# What a consent binds to
# --------------------------------------------------------------------------------------------
class DeepConsentSubject(FrozenModel):
    """Everything one deep-mode consent binds to (rule 2); its digest is the binding digest.

    Every field is resolved by the engine, never copied from request text: ``principal``,
    ``roots``, ``surface`` and ``client`` come from ``CallContext``; ``checks`` and ``budget`` are
    the **effective** values BM-08 would run with (the mode's default families when the request
    names none; the request budget clamped by the user-config defaults and ceilings);
    ``provider``, ``model_id`` and ``model_parameters`` are the configured provider's
    ``describe()``. ``environment_id`` and ``spec_id`` are content-addressed, so they name the
    exact version of the environment and of the BoundarySpec; ``spec_status`` binds its approval
    state and ``boundary_version`` the engine version.
    """

    principal: Principal
    environment_id: EnvironmentId
    spec_id: SpecId | None = None
    spec_status: SpecStatus
    boundary_version: ShortStr
    mode: Literal[AuditMode.DEEP] = AuditMode.DEEP
    checks: tuple[CheckFamily, ...] = Field(min_length=1, max_length=9)
    roots: tuple[PathStr, ...] = Field(min_length=1, max_length=64)
    operation: ModelOperation = MODEL_OPERATION_DEEP_SEARCH
    provider: NameStr
    model_id: NameStr
    model_parameters: dict[ShortStr, ParameterValue] = Field(default_factory=dict, max_length=32)
    budget: Budget
    channel: ApprovalChannel
    surface: Surface
    client: ClientInfo | None = None

    @model_validator(mode="after")
    def _exact_and_bounded(self) -> Self:
        if list(self.checks) != sorted(set(self.checks)):
            raise ValueError("checks are the effective families, sorted and without repeats")
        if list(self.roots) != sorted(set(self.roots)):
            raise ValueError("roots are the caller's approved roots, sorted and without repeats")
        budget = self.budget
        if budget.max_model_calls is None or budget.max_tokens is None or budget.wall_time_s is None:
            raise ValueError("a consent names a bounded budget: max_model_calls, max_tokens and wall_time_s")
        if self.principal.kind == "remote" and self.channel is not ApprovalChannel.MCP_ELICITATION:
            raise ValueError("a remote requester consents only through mcp_elicitation on its own host")
        if (self.spec_id is None) != (self.spec_status is SpecStatus.ABSENT):
            raise ValueError("spec_id is omitted exactly when the spec status is ABSENT")
        return self


def _budget_text(budget: Budget) -> str:
    parts = [
        f"at most {budget.max_model_calls} model calls",
        f"{budget.max_tokens} tokens",
        f"USD {budget.max_cost_usd}" if budget.max_cost_usd is not None else "no cost limit set",
        f"{budget.wall_time_s} s wall time",
    ]
    if budget.max_executions is not None:
        parts.append(f"{budget.max_executions} executions")
    return ", ".join(parts)


_COUNT_PARAMETERS: Final = frozenset({"max_output_tokens"})
"""Token-count parameter names (``ModelParams.max_output_tokens``) shown with an integer value although
``is_secret_key`` matches them, as ``SECRET_KEY_EXEMPTIONS`` exempts ``max_tokens``."""


def _parameter_text(key: str, value: ParameterValue) -> str:
    """One model parameter, display-safe under BM-00's own detectors (BM-14 OCR-6, c3d review finding 4).

    * A secret-shaped **name** (``is_secret_key``) is rendered ``key=value`` whatever the value type, so
      ``mask_credentials`` masks the value (``api_key=1234...``, ``password=1234``) and BM-14 refuses the
      form (fail closed). A value too short for the assignment detector is rendered ``key=[REDACTED]``,
      so it is never shown either. The only exception is an integer in :data:`_COUNT_PARAMETERS`.
    * Any other string is ``key=value``, so a secret-shaped value is still masked.
    * Any other number or boolean is ``key value``: without an assignment separator ``mask_credentials``
      leaves a legitimate name such as ``max_output_tokens 4096`` unchanged.
    """
    shown = str(value).lower() if isinstance(value, bool) else str(value)
    if is_secret_key(key) and not (key in _COUNT_PARAMETERS and type(value) is int):
        assignment = f"{key}={shown}"
        return assignment if mask_credentials(assignment).count else f"{key}={REDACTED}"
    if isinstance(value, str):
        return f"{key}={value}"
    return f"{key} {shown}"


def deep_consent_text(subject: DeepConsentSubject) -> str:
    """The exact text the requesting human is shown; a pure function of ``subject``.

    Surfaces show it unchanged (BM-14 applies its display-safety rule first and refuses with
    ``AUTHORIZATION_REQUIRED`` rather than mask it).
    """
    who = subject.principal
    requester = f"{who.kind} principal {who.subject}" + (f" (issuer {who.issuer})" if who.issuer else "")
    spec = f"{subject.spec_id} ({subject.spec_status.value})" if subject.spec_id else "none (ABSENT)"
    parameters = ", ".join(
        _parameter_text(key, subject.model_parameters[key]) for key in sorted(subject.model_parameters)
    )
    client = subject.client
    host = "" if client is None else f" via {client.name}" + (f" {client.version}" if client.version else "")
    lines = [
        "Boundary asks you, the human who requested this audit, to consent to model use in exactly one deep audit.",
        f"Requester: {requester}",
        f"Environment: {subject.environment_id}",
        f"BoundarySpec: {spec}",
        f"Mode: deep; checks: {', '.join(c.value for c in subject.checks)}",
        f"Roots: {', '.join(subject.roots)}",
        f"Model-assisted operation: {subject.operation}",
        f"Provider: {subject.provider}; model: {subject.model_id}"
        + (f"; parameters: {parameters}" if parameters else ""),
        f"Budget: {_budget_text(subject.budget)}",
        f"Asked through: {subject.channel.value} on the {subject.surface.value} surface{host}",
        f"Boundary version: {subject.boundary_version}",
        "Your answer covers this one audit only and expires ten minutes after you give it. The AI agent "
        "cannot consent on your behalf, and the server operator's settings do not consent for you.",
    ]
    return "\n".join(lines)


def deep_consent_binding_digest(subject: DeepConsentSubject) -> str:
    """``sha256:`` over the canonical JSON of the format, the subject and its exact text."""
    return digest({"format": DEEP_CONSENT_VERSION, "subject": subject, "text": deep_consent_text(subject)})


def deep_consent_subject(
    req: AuditRequest,
    ctx: CallContext,
    *,
    spec_status: SpecStatus,
    boundary_version: str,
    checks: Iterable[CheckFamily],
    provider: str,
    model_id: str,
    model_parameters: Mapping[str, ParameterValue],
    budget: Budget,
    channel: ApprovalChannel,
) -> DeepConsentSubject:
    """Build the subject from the request, the call context and the engine-resolved values.

    The principal, roots, surface and client always come from ``ctx``, so a caller cannot bind a
    consent to another principal or other roots. Raises ``BoundaryError(INVALID_ARGUMENT)`` when
    ``req`` is not a deep audit, and ``ValueError`` (a defect) for unresolved values.
    """
    if req.mode is not AuditMode.DEEP:
        raise BoundaryError(
            ErrorCode.INVALID_ARGUMENT, "deep-mode consent applies to deep audits only", fields=["mode"]
        )
    return DeepConsentSubject(
        principal=ctx.principal,
        environment_id=req.environment_id,
        spec_id=req.spec_id,
        spec_status=spec_status,
        boundary_version=boundary_version,
        checks=tuple(sorted(set(checks))),
        roots=tuple(sorted({root.as_posix() for root in ctx.roots.roots})),
        provider=provider,
        model_id=model_id,
        model_parameters=dict(model_parameters),
        budget=budget,
        channel=channel,
        surface=ctx.surface,
        client=ctx.client,
    )


# --------------------------------------------------------------------------------------------
# Request, decision, result and record
# --------------------------------------------------------------------------------------------
class DeepConsentRequest(FrozenModel):
    """Exactly what the requesting human must see, and the digest that binds a consent to it.

    ``text`` is :func:`deep_consent_text` of ``subject`` and ``binding_digest`` is
    :func:`deep_consent_binding_digest` of it; ``expires_at`` is at most
    :data:`DEEP_CONSENT_REQUEST_TTL_S` after ``issued_at``. A decision for any other digest, or
    after ``expires_at``, is refused.
    """

    subject: DeepConsentSubject
    text: Annotated[str, StringConstraints(min_length=1, max_length=20_000)]
    binding_digest: Digest
    issued_at: UtcDatetime
    expires_at: UtcDatetime

    @model_validator(mode="after")
    def _exact(self) -> Self:
        if self.text != deep_consent_text(self.subject):
            raise ValueError("text is exactly deep_consent_text(subject)")
        if self.binding_digest != deep_consent_binding_digest(self.subject):
            raise ValueError("binding_digest is deep_consent_binding_digest(subject)")
        lifetime = self.expires_at - self.issued_at
        if not timedelta(0) < lifetime <= timedelta(seconds=DEEP_CONSENT_REQUEST_TTL_S):
            raise ValueError(f"a consent request lives more than 0 and at most {DEEP_CONSENT_REQUEST_TTL_S} s")
        return self


def deep_consent_request_for(subject: DeepConsentSubject, issued_at: datetime) -> DeepConsentRequest:
    """The request for ``subject`` issued at ``issued_at``, answerable for the full TTL."""
    return DeepConsentRequest(
        subject=subject,
        text=deep_consent_text(subject),
        binding_digest=deep_consent_binding_digest(subject),
        issued_at=issued_at,
        expires_at=issued_at + timedelta(seconds=DEEP_CONSENT_REQUEST_TTL_S),
    )


class DeepConsent(FrozenModel):
    """A decision produced by a human-facing channel (MCP elicitation or CLI TTY), never a model.

    BM-14 maps an accepted form to ``consent`` or ``decline`` and a dismissed (``cancel``) form
    to no call at all, so a cancelled consent is a missing one. ``principal`` is the human's
    principal as the surface authenticated it and must equal the request's.
    """

    binding_digest: Digest
    decision: ConsentDecision
    channel: ApprovalChannel
    principal: Principal
    client: ClientInfo | None = None
    decided_at: UtcDatetime


class DeepConsentResult(FrozenModel):
    """Result of ``deep_consent``: what was recorded. ``valid_until`` only for a consent."""

    binding_digest: Digest
    status: Literal["CONSENTED", "DECLINED"]
    consent_record_id: RecordId
    channel: ApprovalChannel
    valid_until: UtcDatetime | None = None
    next_actions: tuple[NextAction, ...] = Field(default=(), max_length=5)

    @model_validator(mode="after")
    def _valid_until_only_for_consent(self) -> Self:
        if (self.status == "CONSENTED") != (self.valid_until is not None):
            raise ValueError("valid_until is set exactly for a recorded consent")
        return self


class DeepConsentRecord(FrozenModel):
    """One recorded consent decision (public format ``boundary.deep_consent.v1``).

    Stored by BM-15's wiring in BM-02's store (shared by replicas) and read by BM-08. It is
    self-describing: ``binding_digest`` is the digest of ``subject``, ``principal`` (the human
    who decided) equals ``subject.principal``, ``channel`` equals ``subject.channel`` and the
    decision lies within the request's lifetime. ``consumed_by`` is the one audit it started.
    """

    schema_version: Literal["boundary.deep_consent.v1"]
    consent_record_id: RecordId
    binding_digest: Digest
    subject: DeepConsentSubject
    decision: ConsentDecision
    channel: ApprovalChannel
    principal: Principal
    client: ClientInfo | None = None
    issued_at: UtcDatetime
    expires_at: UtcDatetime
    decided_at: UtcDatetime
    consumed_by: AuditId | None = None

    @model_validator(mode="after")
    def _self_consistent(self) -> Self:
        if self.binding_digest != deep_consent_binding_digest(self.subject):
            raise ValueError("binding_digest is the digest of subject")
        if self.principal != self.subject.principal:
            raise ValueError("only the requesting principal decides")
        if self.channel is not self.subject.channel:
            raise ValueError("the decision came through the channel the request named")
        if not self.issued_at <= self.decided_at <= self.expires_at:
            raise ValueError("the decision lies within the request's lifetime")
        if self.expires_at - self.issued_at > timedelta(seconds=DEEP_CONSENT_REQUEST_TTL_S):
            raise ValueError(f"a consent request lives at most {DEEP_CONSENT_REQUEST_TTL_S} s")
        if self.consumed_by is not None and self.decision != "consent":
            raise ValueError("only a consent can start an audit")
        return self


def record_deep_consent(
    request: DeepConsentRequest | None,
    consent: DeepConsent,
    ctx: CallContext,
    *,
    now: datetime,
    record_id: str,
) -> DeepConsentRecord:
    """Validate ``consent`` against the pending ``request`` and return the record to store.

    ``request`` is the ledger's pending request for ``(ctx.principal, consent.binding_digest)``.
    Nothing is recorded on any refusal:

    * no pending request (unknown, foreign or forgotten digest), a decider that is not the caller
      or not the requester, another channel, or a decision outside the request's lifetime or in
      the future: ``INVALID_ARGUMENT``;
    * a channel the user config does not allow (``approval.channels``): ``AUTHORIZATION_REQUIRED``.
    """
    if request is None or request.binding_digest != consent.binding_digest:
        raise BoundaryError(
            ErrorCode.INVALID_ARGUMENT,
            "no pending deep-mode consent request with this binding digest for this caller; request consent again",
        )
    subject = request.subject
    if consent.principal != ctx.principal or subject.principal != ctx.principal:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "only the requesting principal can consent to its deep audit")
    if consent.channel is not subject.channel:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "the consent came through another channel than the one asked")
    if consent.channel not in ctx.authority.approval_channels:
        raise BoundaryError(
            ErrorCode.AUTHORIZATION_REQUIRED,
            f"approval.channels in the user config does not allow {consent.channel.value}",
        )
    if now > request.expires_at or not request.issued_at <= consent.decided_at <= request.expires_at:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "the consent request expired; request consent again")
    if consent.decided_at > now + timedelta(seconds=MAX_CLOCK_SKEW_S):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "the consent decision is dated in the future")
    return DeepConsentRecord(
        schema_version=DEEP_CONSENT_VERSION,
        consent_record_id=record_id,
        binding_digest=request.binding_digest,
        subject=subject,
        decision=consent.decision,
        channel=consent.channel,
        principal=consent.principal,
        client=consent.client,
        issued_at=request.issued_at,
        expires_at=request.expires_at,
        decided_at=consent.decided_at,
    )


# --------------------------------------------------------------------------------------------
# The predicate BM-08 enforces
# --------------------------------------------------------------------------------------------
class DeepConsentCheck(FrozenModel):
    """Outcome of :func:`check_deep_consent`. Only ``GRANTED`` and ``NOT_REQUIRED`` allow a start."""

    status: ConsentStatus
    reason: Text280
    consent_record_id: RefStr | None = None

    @property
    def allowed(self) -> bool:
        return self.status in ALLOWING_STATUSES


def deep_consent_channels(ctx: CallContext) -> tuple[ApprovalChannel, ...]:
    """The channels BM-08 evaluates at start (flow step 5): every allowed channel the principal may use.

    ``ctx.authority.approval_channels`` in that order, without repeats; a remote principal keeps only
    ``mcp_elicitation`` (rule 3), so a subject is never built for a channel it cannot name.
    """
    allowed = tuple(dict.fromkeys(ctx.authority.approval_channels))
    if ctx.principal.kind != "local":
        return tuple(c for c in allowed if c is ApprovalChannel.MCP_ELICITATION)
    return allowed


def deep_consent_required(ctx: CallContext) -> bool:
    """Rule 1: a remote principal always needs its own consent; a local one unless ``waived``."""
    if ctx.principal.kind != "local":
        return True
    return ctx.authority.model_consent != "waived"


def check_deep_consent(
    expected: DeepConsentSubject,
    record: DeepConsentRecord | None,
    ctx: CallContext,
    *,
    now: datetime,
) -> DeepConsentCheck:
    """Decide whether ``record`` authorizes starting the deep audit ``expected`` describes now.

    ``expected`` is what BM-08 would run (built with :func:`deep_consent_subject`); ``record`` is
    the ledger's latest decision for ``(ctx.principal, deep_consent_binding_digest(expected))``.
    Every check is re-done here, so a record that bypassed validation (for example a corrupted
    store row) still fails closed.
    """
    if not deep_consent_required(ctx):
        return DeepConsentCheck(status="NOT_REQUIRED", reason="the user config waives consent for this local principal")
    if expected.principal != ctx.principal:
        return DeepConsentCheck(status="MISMATCHED", reason="the expected audit belongs to another principal")
    if record is None:
        return DeepConsentCheck(status="MISSING", reason="no consent decision is recorded for this audit request")
    rid = record.consent_record_id
    version = str(record.schema_version)  # a record that bypassed validation may carry anything
    if version != DEEP_CONSENT_VERSION or record.binding_digest != deep_consent_binding_digest(record.subject):
        return DeepConsentCheck(
            status="INVALID", reason="the consent record does not match its own subject", consent_record_id=rid
        )
    if record.binding_digest != deep_consent_binding_digest(expected):
        return DeepConsentCheck(
            status="MISMATCHED", reason="the consent was given for a different audit request", consent_record_id=rid
        )
    if record.principal != ctx.principal or record.subject.principal != ctx.principal:
        return DeepConsentCheck(
            status="MISMATCHED", reason="the consent was given by another principal", consent_record_id=rid
        )
    if record.channel is not record.subject.channel or record.channel not in ctx.authority.approval_channels:
        return DeepConsentCheck(
            status="INVALID", reason="the consent came through a channel that is not allowed", consent_record_id=rid
        )
    if ctx.principal.kind != "local" and record.channel is not ApprovalChannel.MCP_ELICITATION:
        return DeepConsentCheck(
            status="INVALID", reason="a remote requester consents only through its own host", consent_record_id=rid
        )
    if record.decision != "consent":
        return DeepConsentCheck(status="DECLINED", reason="the requester declined model use", consent_record_id=rid)
    lifetime = record.expires_at - record.issued_at
    if (
        not timedelta(0) < lifetime <= timedelta(seconds=DEEP_CONSENT_REQUEST_TTL_S)
        or not record.issued_at <= record.decided_at <= record.expires_at
        or record.decided_at > now + timedelta(seconds=MAX_CLOCK_SKEW_S)
    ):
        return DeepConsentCheck(
            status="INVALID", reason="the consent is dated outside its request", consent_record_id=rid
        )
    if now > record.decided_at + timedelta(seconds=DEEP_CONSENT_USE_TTL_S):
        return DeepConsentCheck(status="STALE", reason="the consent expired; ask again", consent_record_id=rid)
    if record.consumed_by is not None:
        return DeepConsentCheck(status="CONSUMED", reason="the consent already started an audit", consent_record_id=rid)
    return DeepConsentCheck(status="GRANTED", reason="the requester consented to this audit", consent_record_id=rid)


def deep_consent_refusal(check: DeepConsentCheck, req: AuditRequest) -> BoundaryError:
    """``AUTHORIZATION_REQUIRED`` for a check that does not allow the start (nothing was started)."""
    if check.allowed:
        raise ValueError("deep_consent_refusal is only for refused checks")
    return BoundaryError(
        ErrorCode.AUTHORIZATION_REQUIRED,
        f"{DEEP_CONSENT_REFUSAL_PREFIX}{check.status}): {check.reason}",
        next_actions=(
            NextAction(
                tool="boundary_audit",
                arguments={"environment_id": req.environment_id, "mode": "deep"},
                why="the requesting human must consent to model use for this audit; the AI agent cannot",
                requires_user=True,
            ),
        ),
    )


def is_deep_consent_refusal(error: BoundaryError) -> bool:
    """True for a refusal a human can resolve by consenting (BM-14 then asks; anything else passes through).

    It is the ``AUTHORIZATION_REQUIRED`` of :func:`deep_consent_refusal`, recognised by its
    ``detail`` prefix, never by free text from elsewhere. Configuration refusals (model audits not
    enabled, no provider) are not consent refusals: consenting cannot fix them.
    """
    return error.code is ErrorCode.AUTHORIZATION_REQUIRED and error.detail.startswith(DEEP_CONSENT_REFUSAL_PREFIX)


# --------------------------------------------------------------------------------------------
# Ports
# --------------------------------------------------------------------------------------------
@runtime_checkable
class DeepConsentAPI(Protocol):
    """The engine's consent operations (BM-15 ``Engine``). Each raises only ``BoundaryError``."""

    def deep_consent_request(self, req: AuditRequest, channel: ApprovalChannel, ctx: CallContext) -> DeepConsentRequest:
        """Return the exact text and binding digest for consenting to ``req`` through ``channel``.

        Runs BM-08's checks 1 to 3 first (offline: INVALID_ARGUMENT; model audits not enabled:
        AUTHORIZATION_REQUIRED; a cost-reporting provider without ``max_cost_usd``:
        INVALID_ARGUMENT); a non-deep ``req`` is INVALID_ARGUMENT; a channel the user config does
        not allow, or ``cli_tty`` for a remote principal, is AUTHORIZATION_REQUIRED. The request
        is remembered for ``ctx.principal``; no model is called and nothing else is recorded.
        """
        ...

    def deep_consent(self, consent: DeepConsent, ctx: CallContext) -> DeepConsentResult:
        """Record the human's decision for a pending request of ``ctx.principal``.

        Validation is :func:`record_deep_consent`; nothing is recorded on a refusal.
        """
        ...


def consent_api(engine: object) -> DeepConsentAPI:
    """``engine`` as a :class:`DeepConsentAPI`, or ``AUTHORIZATION_REQUIRED`` when it has none (rule 6)."""
    if isinstance(engine, DeepConsentAPI):
        return engine
    raise BoundaryError(ErrorCode.AUTHORIZATION_REQUIRED, DEEP_CONSENT_UNSUPPORTED)


@runtime_checkable
class DeepConsentLedger(Protocol):
    """Pending consent requests and recorded decisions, keyed by principal and binding digest.

    BM-15 wires an implementation over BM-02's store, shared by every replica, so a consent
    recorded on one replica authorizes the audit started on another. A principal never reads
    another principal's entries: a foreign key and an unknown key both give ``None``.
    """

    def remember(self, request: DeepConsentRequest) -> None:
        """Keep ``request`` as pending for ``request.subject.principal`` (replacing an older one)."""
        ...

    def pending(self, principal: Principal, binding_digest: str) -> DeepConsentRequest | None:
        """The pending request for exactly this principal and digest, or ``None``."""
        ...

    def record(self, record: DeepConsentRecord) -> None:
        """Store a decision; a later decision for the same key supersedes the earlier one.

        ``record.consent_record_id`` is unique and unguessable (BM-15 mints ``dcn_`` plus 128 random bits);
        a record whose ID is already stored, for any principal, is refused: it raises and stores nothing.
        """
        ...

    def latest(self, principal: Principal, binding_digest: str) -> DeepConsentRecord | None:
        """The latest decision for exactly this principal and digest, or ``None``."""
        ...

    def consume(self, consent_record_id: str, audit_id: str) -> bool:
        """Atomically mark a consent as used by ``audit_id``; False if unknown, declined, already used or superseded.

        False unless ``consent_record_id`` is still the latest decision for its ``(principal, binding
        digest)``: a consent that a later decline has superseded is never consumed, even when the decline
        was recorded after BM-08's ``latest`` read it as GRANTED (rule 4; BM-15 c8 checks this inside the
        same transaction as the consume). IDs are unique (``record``), so this touches exactly the one
        record BM-08 checked for its own principal; it never consumes another principal's consent.
        """
        ...


__all__ = [
    "ALLOWING_STATUSES",
    "DEEP_CONSENT_METHODS",
    "DEEP_CONSENT_REFUSAL_PREFIX",
    "DEEP_CONSENT_REQUEST_TTL_S",
    "DEEP_CONSENT_UNSUPPORTED",
    "DEEP_CONSENT_USE_TTL_S",
    "DEEP_CONSENT_VERSION",
    "MAX_CLOCK_SKEW_S",
    "MODEL_OPERATION_DEEP_SEARCH",
    "ConsentDecision",
    "ConsentStatus",
    "DeepConsent",
    "DeepConsentAPI",
    "DeepConsentCheck",
    "DeepConsentLedger",
    "DeepConsentRecord",
    "DeepConsentRequest",
    "DeepConsentResult",
    "DeepConsentSubject",
    "ModelOperation",
    "check_deep_consent",
    "consent_api",
    "deep_consent_binding_digest",
    "deep_consent_channels",
    "deep_consent_refusal",
    "deep_consent_request_for",
    "deep_consent_required",
    "deep_consent_subject",
    "deep_consent_text",
    "is_deep_consent_refusal",
    "record_deep_consent",
]
