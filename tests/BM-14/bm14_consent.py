"""Deep-mode consent doubles for BM-14 (OCR-BM00-8): a ``FakeEngine`` that implements ``DeepConsentAPI``.

``ConsentEngine`` is an interface-test fixture. Its consent semantics are **BM-00's**, not BM-14's:
``deep_consent`` validates with ``record_deep_consent``; ``audit_start`` in deep mode enforces
``check_deep_consent`` against the ledger's latest decision, as OCR-BM00-7 asks BM-08 to; the ledger
is ``contracts.fakes.InMemoryDeepConsentLedger``. What this double resolves (provider, model,
parameters, the effective checks and budget) stands in for BM-08's resolution: each
``deep_consent_request`` takes the next *profile* of a scripted queue (the last one repeats), so a
test can change what the engine would run between the form and the retry, over both transports.

``model_calls`` counts the model-assisted searches a started deep audit would run: it grows only
after a start that ``check_deep_consent`` allowed. Passing tests here prove the MCP seam only; they
are never evidence that a real engine records consent or that a human consented to anything.
"""

from __future__ import annotations

import threading
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, Final

from bm14_doubles import RecordingEngine

from ontral_boundary.contracts import engine as eng
from ontral_boundary.contracts import fakes
from ontral_boundary.contracts.consent import (
    DEEP_CONSENT_USE_TTL_S,
    DeepConsent,
    DeepConsentCheck,
    DeepConsentRequest,
    DeepConsentResult,
    DeepConsentSubject,
    check_deep_consent,
    deep_consent_binding_digest,
    deep_consent_refusal,
    deep_consent_request_for,
    deep_consent_required,
    deep_consent_subject,
    record_deep_consent,
)
from ontral_boundary.contracts.enums import ApprovalChannel, AuditMode, CheckFamily, SpecStatus, Surface
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.records import Budget

DEFAULT_CHECKS: Final = (CheckFamily.SOLVABILITY, CheckFamily.REWARD_INTEGRITY)
DEFAULT_BUDGET: Final = Budget(max_model_calls=12, max_tokens=24_000, wall_time_s=900, max_cost_usd="2.50")
DEFAULT_PROFILE: Final[dict[str, Any]] = {
    "provider": "fake-provider",
    "model_id": "model-1",
    "model_parameters": {"api": "messages", "endpoint_host": "api.example.test"},
}


class ConsentEngine(fakes.FakeEngine):
    """``FakeEngine`` plus ``DeepConsentAPI`` with BM-00's contract functions and ledger double."""

    def __init__(self, *, clock: Callable[[], float], profiles: Sequence[Mapping[str, Any]] = ()) -> None:
        super().__init__()
        self.ledger = fakes.InMemoryDeepConsentLedger()
        self.clock = clock
        self._profiles: deque[dict[str, Any]] = deque(dict(p) for p in profiles) or deque([{}])
        self._current: dict[str, Any] = dict(self._profiles[0])
        self._guard = threading.Lock()
        self._records = 0
        self.model_calls = 0
        self.checks: list[DeepConsentCheck] = []

    def _now(self) -> datetime:
        return datetime.fromtimestamp(self.clock(), tz=UTC)

    def _next_profile(self) -> dict[str, Any]:
        with self._guard:
            profile = self._profiles.popleft() if len(self._profiles) > 1 else self._profiles[0]
            self._current = dict(profile)
            return dict(profile)

    def _subject(
        self, req: eng.AuditRequest, ctx: eng.CallContext, channel: ApprovalChannel, profile: Mapping[str, Any]
    ) -> DeepConsentSubject:
        values = {**DEFAULT_PROFILE, **profile}
        budget = DEFAULT_BUDGET
        if req.budget is not None:
            budget = DEFAULT_BUDGET.model_copy(
                update={k: v for k, v in req.budget.model_dump().items() if v is not None}
            )
        return deep_consent_subject(
            req,
            ctx,
            spec_status=SpecStatus.ABSENT if req.spec_id is None else SpecStatus.APPROVED,
            boundary_version=fakes.FAKE_VERSION,
            checks=req.checks or DEFAULT_CHECKS,
            provider=str(values["provider"]),
            model_id=str(values["model_id"]),
            model_parameters=dict(values["model_parameters"]),
            budget=budget,
            channel=channel,
        )

    # ---- DeepConsentAPI ------------------------------------------------------------------------
    def deep_consent_request(
        self, req: eng.AuditRequest, channel: ApprovalChannel, ctx: eng.CallContext
    ) -> DeepConsentRequest:
        if req.mode is not AuditMode.DEEP:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "deep-mode consent applies to deep audits only")
        if channel not in ctx.authority.approval_channels:
            raise BoundaryError(ErrorCode.AUTHORIZATION_REQUIRED, "this approval channel is disabled in user config")
        if ctx.principal.kind != "local" and channel is not ApprovalChannel.MCP_ELICITATION:
            raise BoundaryError(ErrorCode.AUTHORIZATION_REQUIRED, "a remote requester consents only on its own host")
        request = deep_consent_request_for(self._subject(req, ctx, channel, self._next_profile()), self._now())
        self.ledger.remember(request)
        return request

    def deep_consent(self, consent: DeepConsent, ctx: eng.CallContext) -> DeepConsentResult:
        with self._guard:
            self._records += 1
            record_id = f"dcr_{self._records}"
        pending = self.ledger.pending(ctx.principal, consent.binding_digest)
        record = record_deep_consent(pending, consent, ctx, now=self._now(), record_id=record_id)
        self.ledger.record(record)
        consented = record.decision == "consent"
        return DeepConsentResult(
            binding_digest=record.binding_digest,
            status="CONSENTED" if consented else "DECLINED",
            consent_record_id=record.consent_record_id,
            channel=record.channel,
            valid_until=record.decided_at + timedelta(seconds=DEEP_CONSENT_USE_TTL_S) if consented else None,
        )

    # ---- BM-08's enforcement, as OCR-BM00-7 specifies it --------------------------------------
    def audit_start(self, req: eng.AuditRequest, ctx: eng.CallContext) -> eng.AuditHandle:
        if req.mode is not AuditMode.DEEP:
            return super().audit_start(req, ctx)
        channel = ApprovalChannel.MCP_ELICITATION if ctx.surface is Surface.MCP else ApprovalChannel.CLI_TTY
        expected = self._subject(req, ctx, channel, self._current)
        record = None
        if deep_consent_required(ctx):
            record = self.ledger.latest(ctx.principal, deep_consent_binding_digest(expected))
        check = check_deep_consent(expected, record, ctx, now=self._now())
        self.checks.append(check)
        if not check.allowed:
            raise deep_consent_refusal(check, req)
        handle = super().audit_start(req, ctx)
        if check.status == "GRANTED" and not self.ledger.consume(str(check.consent_record_id), handle.audit_id):
            raise deep_consent_refusal(
                DeepConsentCheck(status="CONSUMED", reason="the consent already started an audit"), req
            )
        self.model_calls += 1
        return handle


class ConsentRecordingEngine(RecordingEngine):
    """``RecordingEngine`` that also records and delegates the two ``DeepConsentAPI`` operations."""

    def deep_consent_request(
        self, req: eng.AuditRequest, channel: ApprovalChannel, ctx: eng.CallContext
    ) -> DeepConsentRequest:
        self._record("deep_consent_request", {"request": req.model_dump(mode="json"), "channel": channel.value}, ctx)
        result: DeepConsentRequest = self.inner.deep_consent_request(req, channel, ctx)
        return result

    def deep_consent(self, consent: DeepConsent, ctx: eng.CallContext) -> DeepConsentResult:
        self._record("deep_consent", consent, ctx)
        result: DeepConsentResult = self.inner.deep_consent(consent, ctx)
        return result


__all__ = ["DEFAULT_BUDGET", "DEFAULT_CHECKS", "DEFAULT_PROFILE", "ConsentEngine", "ConsentRecordingEngine"]
