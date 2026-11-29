"""Remote principals: identity from ``iss`` + ``sub``, and each principal's server-side authority.

* :func:`principal_of` maps a verified token to ``Principal(kind="remote", issuer, subject)``,
  the identity BM-02 binds handles to; :func:`principal_from_access_token` does the same for the
  SDK's ``AccessToken`` (``claims["iss"]`` and ``subject`` as set by the verifier).
* :func:`build_policies` turns ``[remote.principals.<sub>]`` into a :class:`PrincipalPolicy` per
  subject: a frozen BM-01 ``RootScope`` built from that principal's roots only, and an
  ``AuthorityConfig`` derived from the server's user authority with the principal's budget ceiling
  (element-wise minimum, so a principal entry can only lower limits), its concurrency and
  ``remote = True``. Nothing in a request can change either.
* :class:`PrincipalEngine` wraps the shared ``EngineAPI`` for one principal: every call must carry
  exactly that principal (a mismatch is refused before the engine runs), and audits plus
  confirmations started by the principal and not yet terminal are limited to ``max_concurrency``
  (CONFLICT beyond it, for that principal only).

The concurrency count is kept per server process. Replicas sharing a store each enforce the limit;
a store-wide count is an owner-change request to BM-08 (see ``docs/modules/BM-16.md``).
"""

from __future__ import annotations

import hashlib
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken

from ontral_boundary.contracts.consent import DeepConsent, DeepConsentAPI, DeepConsentRequest, DeepConsentResult
from ontral_boundary.contracts.engine import (
    ApprovalRequest,
    AuditHandle,
    AuditRequest,
    AuthorityConfig,
    CallContext,
    CancelResult,
    ConfirmRequest,
    DiffRequest,
    EngineAPI,
    EvidenceBuildResult,
    EvidenceRequest,
    GetRequest,
    GetResult,
    HumanApproval,
    InspectRequest,
    InspectResult,
    Principal,
    ResourceContent,
    SpecApproveResult,
    SpecDraftRequest,
    SpecDraftResult,
    SpecValidateRequest,
    SpecValidateResult,
    VerifyRequest,
    VerifyResult,
)
from ontral_boundary.contracts.enums import TERMINAL_AUDIT_STATUSES, ApprovalChannel
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.records import AuditResult, Budget, DiffResult
from ontral_boundary.workspace.scope import RootScope

from .settings import PrincipalConfig, RemoteSettings

MAX_TRACKED: Final = 64
_DECIMAL_FIELDS: Final = frozenset({"cpus_per_execution", "max_cost_usd"})


def principal_of(issuer: str, subject: str) -> Principal:
    """The remote principal identified by ``issuer`` and ``subject`` (what handles bind to)."""
    return Principal(kind="remote", issuer=issuer, subject=subject)


def principal_from_access_token(token: AccessToken | None) -> Principal | None:
    """The principal of an SDK ``AccessToken`` produced by the Boundary verifier, or ``None``."""
    if token is None or token.subject is None:
        return None
    issuer = (token.claims or {}).get("iss")
    if not isinstance(issuer, str) or not issuer:
        return None
    return principal_of(issuer, token.subject)


def principal_hash(principal: Principal) -> str:
    """A short, stable, non-reversible principal label for logs (never the subject itself)."""
    material = f"{principal.kind}\x00{principal.issuer or ''}\x00{principal.subject}".encode()
    return hashlib.sha256(b"ontral-boundary-remote-log-v1\x00" + material).hexdigest()[:16]


@dataclass(frozen=True, slots=True)
class PrincipalPolicy:
    """One principal's server-configured authority."""

    principal: Principal
    roots: RootScope
    authority: AuthorityConfig
    max_concurrency: int


def _min_budget(base: Budget, cap: Budget | None) -> Budget:
    if cap is None:
        return base
    merged: dict[str, Any] = {}
    for name in Budget.model_fields:
        ours, theirs = getattr(base, name), getattr(cap, name)
        if ours is None or theirs is None:
            merged[name] = theirs if ours is None else ours
        elif name in _DECIMAL_FIELDS:
            merged[name] = ours if float(ours) <= float(theirs) else theirs
        else:
            merged[name] = min(ours, theirs)
    return Budget.model_validate(merged)


def policy_for(config: PrincipalConfig, issuer: str, base: AuthorityConfig) -> PrincipalPolicy:
    """The policy of one ``[remote.principals.<sub>]`` entry over the server's ``base`` authority.

    Raises ``BoundaryError(INVALID_ARGUMENT)`` (from BM-01) for a missing, non-directory or broad
    root.
    """
    roots = RootScope.from_settings(list(config.roots))
    ceiling = _min_budget(base.budget_ceiling, config.budgets_max)
    authority = base.model_copy(
        update={
            "budget_ceiling": ceiling,
            "max_concurrency": min(base.max_concurrency, config.max_concurrency),
            "remote": True,
        }
    )
    authority = AuthorityConfig.model_validate(authority.model_dump())
    return PrincipalPolicy(
        principal=principal_of(issuer, config.subject),
        roots=roots,
        authority=authority,
        max_concurrency=config.max_concurrency,
    )


def build_policies(settings: RemoteSettings, base: AuthorityConfig) -> dict[str, PrincipalPolicy]:
    """A policy per configured subject (see :func:`policy_for`)."""
    return {config.subject: policy_for(config, settings.issuer, base) for config in settings.principals}


def bound_principal_provider(expected: Principal) -> Callable[[], Principal]:
    """A BM-14 ``principal_provider`` that re-derives the principal from the request's verified token.

    Called by BM-14 for every engine call. It returns ``expected`` only when the authenticated
    token of the current request is that principal; otherwise (no token in context, another
    principal) it raises ``BoundaryError(INTERNAL_ERROR)`` so nothing runs under a wrong identity.
    """

    def provide() -> Principal:
        current = principal_from_access_token(get_access_token())
        if current is None or current != expected:
            raise BoundaryError(ErrorCode.INTERNAL_ERROR, "request principal does not match its server binding")
        return expected

    return provide


class PrincipalEngine:
    """``EngineAPI`` for one principal over the shared engine (principal check and concurrency)."""

    def __init__(self, inner: EngineAPI, policy: PrincipalPolicy) -> None:
        if not isinstance(inner, EngineAPI):
            raise TypeError("inner must implement EngineAPI")
        self._inner = inner
        self._policy = policy
        self._lock = threading.Lock()
        self._active: dict[str, str | None] = {}

    @property
    def policy(self) -> PrincipalPolicy:
        """The principal's policy (read-only)."""
        return self._policy

    def _ctx(self, ctx: CallContext) -> CallContext:
        if ctx.principal != self._policy.principal:
            raise BoundaryError(ErrorCode.INTERNAL_ERROR, "call context principal does not match its server binding")
        return ctx

    def _running(self, ctx: CallContext) -> int:
        for audit_id in list(self._active):
            try:
                status = self._inner.audit_status(audit_id, ctx).status
            except BoundaryError:
                self._active.pop(audit_id, None)
                continue
            if status in TERMINAL_AUDIT_STATUSES:
                self._active.pop(audit_id, None)
        return len(self._active)

    def _admit(self, key: str | None, ctx: CallContext, start: Callable[[], AuditHandle]) -> AuditHandle:
        with self._lock:
            if key is not None and key in self._active.values():
                return start()  # idempotent retry of a running audit: starts nothing new
            if self._running(ctx) >= self._policy.max_concurrency:
                raise BoundaryError(
                    ErrorCode.CONFLICT,
                    f"concurrency limit: at most {self._policy.max_concurrency} audits may run at once for this "
                    "principal; wait for one to finish or cancel it",
                )
            handle = start()
            if handle.status not in TERMINAL_AUDIT_STATUSES and len(self._active) < MAX_TRACKED:
                self._active[handle.audit_id] = key
            return handle

    # ------------------------------------------------------------------ EngineAPI
    def inspect(self, req: InspectRequest, ctx: CallContext) -> InspectResult:
        return self._inner.inspect(req, self._ctx(ctx))

    def spec_draft(self, req: SpecDraftRequest, ctx: CallContext) -> SpecDraftResult:
        return self._inner.spec_draft(req, self._ctx(ctx))

    def spec_validate(self, req: SpecValidateRequest, ctx: CallContext) -> SpecValidateResult:
        return self._inner.spec_validate(req, self._ctx(ctx))

    def spec_approval_request(
        self, spec_id: str, requirement_ids: Sequence[str] | None, ctx: CallContext
    ) -> ApprovalRequest:
        return self._inner.spec_approval_request(spec_id, requirement_ids, self._ctx(ctx))

    def spec_approve(self, approval: HumanApproval, ctx: CallContext) -> SpecApproveResult:
        return self._inner.spec_approve(approval, self._ctx(ctx))

    def audit_start(self, req: AuditRequest, ctx: CallContext) -> AuditHandle:
        checked = self._ctx(ctx)
        return self._admit(req.idempotency_key, checked, lambda: self._inner.audit_start(req, checked))

    def audit_wait(self, audit_id: str, wait_s: float, ctx: CallContext) -> AuditResult:
        return self._inner.audit_wait(audit_id, wait_s, self._ctx(ctx))

    def audit_status(self, audit_id: str, ctx: CallContext) -> AuditResult:
        return self._inner.audit_status(audit_id, self._ctx(ctx))

    def cancel(self, audit_id: str, reason: str | None, ctx: CallContext) -> CancelResult:
        return self._inner.cancel(audit_id, reason, self._ctx(ctx))

    def confirm_start(self, req: ConfirmRequest, ctx: CallContext) -> AuditHandle:
        checked = self._ctx(ctx)
        return self._admit(None, checked, lambda: self._inner.confirm_start(req, checked))

    def diff(self, req: DiffRequest, ctx: CallContext) -> DiffResult:
        return self._inner.diff(req, self._ctx(ctx))

    def evidence_build(self, req: EvidenceRequest, ctx: CallContext) -> EvidenceBuildResult:
        return self._inner.evidence_build(req, self._ctx(ctx))

    def verify(self, req: VerifyRequest, ctx: CallContext) -> VerifyResult:
        return self._inner.verify(req, self._ctx(ctx))

    def get(self, req: GetRequest, ctx: CallContext) -> GetResult:
        return self._inner.get(req, self._ctx(ctx))

    def read_resource(self, uri: str, ctx: CallContext) -> ResourceContent:
        return self._inner.read_resource(uri, self._ctx(ctx))


class ConsentPrincipalEngine(PrincipalEngine):
    """A :class:`PrincipalEngine` whose inner engine also implements BM-00's ``DeepConsentAPI``.

    Both consent operations are forwarded exactly as the ``EngineAPI`` methods are: the call
    context must carry this server binding's principal (else INTERNAL_ERROR, and the inner engine is
    not called), and the inner engine's ``BoundaryError`` passes through unchanged (OCR-BM15-16).
    Without this, BM-14's ``consent_api`` found no consent operation on the remote stack and remote
    deep mode failed closed even after the requester consented.
    """

    def __init__(self, inner: EngineAPI, policy: PrincipalPolicy) -> None:
        if not isinstance(inner, DeepConsentAPI):
            raise TypeError("inner must implement DeepConsentAPI")
        super().__init__(inner, policy)
        self._consent: DeepConsentAPI = inner

    def deep_consent_request(self, req: AuditRequest, channel: ApprovalChannel, ctx: CallContext) -> DeepConsentRequest:
        return self._consent.deep_consent_request(req, channel, self._ctx(ctx))

    def deep_consent(self, consent: DeepConsent, ctx: CallContext) -> DeepConsentResult:
        return self._consent.deep_consent(consent, self._ctx(ctx))


def principal_engine(inner: EngineAPI, policy: PrincipalPolicy) -> PrincipalEngine:
    """The principal-bound engine for ``policy``: a ``DeepConsentAPI`` exactly when ``inner`` is one.

    An inner engine without the consent operations stays without them, so BM-14's rule 6 (an engine
    without ``DeepConsentAPI`` is AUTHORIZATION_REQUIRED, asked nothing) keeps its meaning.
    """
    if isinstance(inner, DeepConsentAPI):
        return ConsentPrincipalEngine(inner, policy)
    return PrincipalEngine(inner, policy)


def subjects(policies: Mapping[str, PrincipalPolicy]) -> tuple[str, ...]:
    """The configured subjects, sorted (for startup logs: counts only, never in responses)."""
    return tuple(sorted(policies))


__all__ = [
    "ConsentPrincipalEngine",
    "PrincipalEngine",
    "PrincipalPolicy",
    "bound_principal_provider",
    "build_policies",
    "policy_for",
    "principal_engine",
    "principal_from_access_token",
    "principal_hash",
    "principal_of",
]
