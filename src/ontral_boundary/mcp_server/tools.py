"""``tools/call`` handlers for the 12 Boundary tools.

Each call: look the tool up in the frozen catalog (an unknown name is a protocol error),
validate the arguments with BM-00's ``parse_tool_arguments`` (unknown fields and invalid values
become an ``INVALID_ARGUMENT`` result the model can correct), resolve every path argument inside
the approved roots with BM-01's ``SafePath`` (``SCOPE_VIOLATION`` otherwise), build a
``CallContext`` from settings and transport facts, call the engine off the event loop, and shape
the result (``results``). Engine ``BoundaryError`` becomes an ``isError`` result; anything else
becomes ``INTERNAL_ERROR`` with a correlation ID, the detail going to the local log only.

Authority never comes from arguments: the request models are closed, and approval is produced
only by ``ApprovalChannel`` from a verified elicitation response (or by the CLI). Deep-mode
consent is likewise produced only by ``DeepConsentChannel`` inside ``boundary_audit`` (OCR-BM00-8,
see ``consent``), never by a tool argument, request ``_meta`` or model output.
"""

from __future__ import annotations

import logging
import os
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from functools import partial
from typing import Any, Final, TypeVar

import anyio
import anyio.to_thread
import mcp_types as types
from mcp.server.context import ServerRequestContext
from mcp.shared.exceptions import MCPError, NoBackChannelError
from mcp_types.version import MODERN_PROTOCOL_VERSIONS
from pydantic import BaseModel, ValidationError

from ontral_boundary.contracts.consent import (
    DeepConsentAPI,
    DeepConsentRequest,
    DeepConsentResult,
    consent_api,
    is_deep_consent_refusal,
)
from ontral_boundary.contracts.engine import (
    ApprovalRequest,
    AuditHandle,
    AuditRequest,
    CallContext,
    CancelRequest,
    ConfirmRequest,
    DiffRequest,
    EvidenceRequest,
    GetRequest,
    GetResult,
    HumanApproval,
    InspectRequest,
    Principal,
    SpecApproveRequest,
    SpecApproveResult,
    SpecDraftRequest,
    SpecValidateRequest,
    StatusRequest,
    VerifyRequest,
    confirm_result_from,
    parse_tool_arguments,
)
from ontral_boundary.contracts.enums import ApprovalChannel as ApprovalChannelName
from ontral_boundary.contracts.enums import AuditKind, AuditMode
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode, invalid_argument_from
from ontral_boundary.contracts.records import AuditResult
from ontral_boundary.workspace.safepath import SafePath

from .approval import (
    INVALID_STATE_MESSAGE,
    ApprovalChannel,
    Presentation,
    decision_from_elicitation,
    declares_form_elicitation,
)
from .calls import EngineCaller, as_boundary_error, client_info_of
from .catalog import ToolCatalog, ToolEntry
from .consent import (
    INVALID_CONSENT_STATE_MESSAGE,
    DeepConsentChannel,
    consent_for,
    decision_from_response,
    declined_refusal,
)
from .lifecycle import ProgressReporter, bounded_wait, guarded
from .results import MAX_GET_PAGE_BYTES, error_result, internal_error, json_size, success_result

logger = logging.getLogger("ontral_boundary.mcp_server")

_GET_RESOURCE: Final = {
    "environment": "boundary://environment/{id}",
    "spec": "boundary://spec/{id}",
    "audit": "boundary://audit/{id}",
    "finding": "boundary://finding/{id}",
    "witness": "boundary://witness/{id}",
    "evidence": "boundary://evidence/{id}",
    "diff": "boundary://diff/{id}",
}
_PARENT: Final = ".."

Handler = Callable[["ToolCall"], Awaitable[types.CallToolResult | types.InputRequiredResult]]


class ToolCall:
    """One ``tools/call``: the request context, the catalog entry and the validated request model."""

    __slots__ = ("audit_id", "entry", "params", "rctx", "request")

    def __init__(
        self,
        rctx: ServerRequestContext[Any, Any],
        params: types.CallToolRequestParams,
        entry: ToolEntry,
        request: BaseModel,
    ) -> None:
        self.rctx = rctx
        self.params = params
        self.entry = entry
        self.request = request
        self.audit_id: str | None = None


def _progress_token(rctx: ServerRequestContext[Any, Any]) -> object | None:
    meta = rctx.meta or {}
    return meta.get("progress_token")


class ToolService:
    """Dispatches ``tools/call`` to the engine through the catalog, scope checks and result shaping."""

    def __init__(
        self, caller: EngineCaller, catalog: ToolCatalog, approval: ApprovalChannel, consent: DeepConsentChannel
    ) -> None:
        self._caller = caller
        self._catalog = catalog
        self._approval = approval
        self._consent = consent
        self._handlers: dict[str, Handler] = {
            "boundary_inspect": self._inspect,
            "boundary_spec_draft": self._spec_draft,
            "boundary_spec_validate": self._spec_validate,
            "boundary_spec_approve": self._spec_approve,
            "boundary_audit": self._audit,
            "boundary_status": self._status,
            "boundary_cancel": self._cancel,
            "boundary_confirm": self._confirm,
            "boundary_diff": self._diff,
            "boundary_evidence": self._evidence,
            "boundary_verify": self._verify,
            "boundary_get": self._get,
        }

    @property
    def engine(self) -> Any:
        return self._caller.engine

    @property
    def settings(self) -> Any:
        return self._caller.settings

    # ----------------------------------------------------------------------------------------
    # Entry point
    # ----------------------------------------------------------------------------------------
    async def call(
        self, rctx: ServerRequestContext[Any, Any], params: types.CallToolRequestParams
    ) -> types.CallToolResult | types.InputRequiredResult:
        """Handle one ``tools/call``. Raises ``MCPError`` only for an unknown tool."""
        entry = self._catalog.get(params.name)
        if entry is None:
            raise MCPError(code=-32602, message="Unknown tool", data={"name": params.name[:64]})
        started = time.monotonic()
        calls: list[ToolCall] = []
        outcome = "?"
        try:
            result = await self._dispatch(rctx, params, entry, calls)
        except anyio.get_cancelled_exc_class():
            outcome = "CANCELLED_BY_HOST"
            raise
        except Exception as exc:  # noqa: BLE001 - the tool boundary: every failure becomes a typed error result
            error = as_boundary_error(entry.name, exc)
            outcome = error.code.value
            result = error_result(entry.name, error)
        else:
            outcome = _outcome(result)
        finally:
            audit_id = calls[0].audit_id if calls else None
            logger.info(
                "tool %s finished in %d ms: %s%s",
                entry.name,
                int((time.monotonic() - started) * 1000),
                outcome,
                f" (audit {audit_id})" if audit_id else "",
            )
        return result

    async def _dispatch(
        self,
        rctx: ServerRequestContext[Any, Any],
        params: types.CallToolRequestParams,
        entry: ToolEntry,
        calls: list[ToolCall],
    ) -> types.CallToolResult | types.InputRequiredResult:
        request = parse_tool_arguments(entry.name, params.arguments)
        _reject_stray_inputs(entry.name, params)
        call = ToolCall(rctx, params, entry, request)
        calls.append(call)
        return await self._handlers[entry.name](call)

    # ----------------------------------------------------------------------------------------
    # Scope
    # ----------------------------------------------------------------------------------------
    async def _resolve(self, user_path: str, *, must_exist: bool) -> str:
        """The real path of ``user_path`` inside an approved root (``SCOPE_VIOLATION`` otherwise)."""
        scope = self.settings.roots
        safe = await anyio.to_thread.run_sync(partial(SafePath.resolve, scope, user_path, must_exist=must_exist))
        return str(safe.path)

    async def _scoped(self, request: BaseModel, fields: dict[tuple[str, ...], bool]) -> BaseModel:
        """``request`` with each present path field replaced by its resolved path, re-validated."""
        data = request.model_dump(mode="python", by_alias=True)
        changed = False
        for path, must_exist in fields.items():
            holder: Any = data
            for key in path[:-1]:
                holder = holder.get(key) if isinstance(holder, dict) else None
            if not isinstance(holder, dict) or holder.get(path[-1]) is None:
                continue
            holder[path[-1]] = await self._resolve(str(holder[path[-1]]), must_exist=must_exist)
            changed = True
        if not changed:
            return request
        try:
            return type(request).model_validate(data)
        except ValidationError as exc:
            raise invalid_argument_from(exc, what="resolved path arguments") from None

    async def _spec_path(self, spec_path: str) -> str:
        """Absolute spec paths must lie inside a root; relative ones stay below the environment."""
        if os.path.isabs(spec_path) or spec_path.startswith(("\\", "/")):
            return await self._resolve(spec_path, must_exist=False)
        parts = spec_path.replace("\\", "/").split("/")
        if _PARENT in parts or (os.name == "nt" and ":" in spec_path):
            raise BoundaryError(
                ErrorCode.SCOPE_VIOLATION,
                "spec_path must be relative to the environment without '..' segments, or absolute inside an "
                "approved root",
            )
        return spec_path

    # ----------------------------------------------------------------------------------------
    # Shared helpers
    # ----------------------------------------------------------------------------------------
    def _ctx(self, call: ToolCall, *, extra_s: float = 0.0) -> CallContext:
        return self._caller.context(call.rctx, extra_s=extra_s)

    def _shape(self, call: ToolCall, result: BaseModel, *, extra_links: tuple[str, ...] = ()) -> types.CallToolResult:
        if not isinstance(result, call.entry.result_model):
            raise internal_error("engine returned an unexpected result type")
        return success_result(call.entry, result, extra_links=extra_links)

    def _reporter(self, call: ToolCall, audit_id: str, ctx: CallContext) -> ProgressReporter | None:
        if _progress_token(call.rctx) is None:
            return None
        engine = self.engine

        async def read_timeline(uri: str) -> str | None:
            async def read() -> str | None:
                content = await self._caller.read(partial(engine.read_resource, uri, ctx), ctx)
                return content.text if getattr(content, "mime_type", None) == "application/json" else None

            return await guarded(read)

        return ProgressReporter(audit_id=audit_id, send=call.rctx.session.report_progress, read_timeline=read_timeline)

    async def _wait(self, call: ToolCall, audit_id: str, wait_s: float, ctx: CallContext) -> AuditResult:
        engine = self.engine
        first = await self._caller.read(partial(engine.audit_status, audit_id, ctx), ctx)

        async def wait_step(chunk: float) -> AuditResult:
            result: AuditResult = await self._caller.read(
                partial(engine.audit_wait, audit_id, chunk, ctx),
                ctx,
                timeout_s=chunk + self.settings.engine_call_timeout_s,
            )
            return result

        result: object = await bounded_wait(
            wait_s=wait_s,
            step_s=self.settings.wait_step_s,
            first=first,
            wait_step=wait_step,
            progress=self._reporter(call, audit_id, ctx),
        )
        if not isinstance(result, AuditResult) or result.audit_id != audit_id:
            raise internal_error("engine returned a result for another audit")
        return result

    # ----------------------------------------------------------------------------------------
    # Tools
    # ----------------------------------------------------------------------------------------
    async def _inspect(self, call: ToolCall) -> types.CallToolResult:
        request = await self._scoped(call.request, {("path",): True})
        request = _expect(request, InspectRequest)
        ctx = self._ctx(call)
        return self._shape(call, await self._caller.mutate(partial(self.engine.inspect, request, ctx), ctx))

    async def _spec_draft(self, call: ToolCall) -> types.CallToolResult:
        request = call.request
        request = _expect(request, SpecDraftRequest)
        ctx = self._ctx(call)
        return self._shape(call, await self._caller.mutate(partial(self.engine.spec_draft, request, ctx), ctx))

    async def _spec_validate(self, call: ToolCall) -> types.CallToolResult:
        request = call.request
        request = _expect(request, SpecValidateRequest)
        resolved = await self._spec_path(request.spec_path)
        if resolved != request.spec_path:
            request = request.model_copy(update={"spec_path": resolved})
        ctx = self._ctx(call)
        return self._shape(call, await self._caller.read(partial(self.engine.spec_validate, request, ctx), ctx))

    async def _audit(self, call: ToolCall) -> types.CallToolResult | types.InputRequiredResult:
        request = call.request
        request = _expect(request, AuditRequest)
        ctx = self._ctx(call, extra_s=request.wait_s)
        params = call.params
        if params.request_state is not None or params.input_responses:
            handle = await self._consent_retry(call, request, ctx)
        else:
            handle = await self._start_unless_consent_needed(request, ctx)
            if handle is None:
                return await self._ask_consent(call, request, ctx)
        if not isinstance(handle, AuditHandle):
            raise internal_error("engine returned an unexpected audit handle")
        call.audit_id = handle.audit_id
        return self._shape(call, await self._wait(call, handle.audit_id, request.wait_s, ctx))

    # ----------------------------------------------------------------------------------------
    # Deep-mode requester consent (OCR-BM00-8; see ``consent``)
    # ----------------------------------------------------------------------------------------
    async def _start_unless_consent_needed(self, request: AuditRequest, ctx: CallContext) -> object | None:
        """``audit_start``'s handle, or ``None`` when it refused a deep audit only for want of consent.

        Every other refusal, including any for a non-deep request, passes through unchanged.
        """
        try:
            handle: object = await self._caller.mutate(partial(self.engine.audit_start, request, ctx), ctx)
        except BoundaryError as refusal:
            if request.mode is AuditMode.DEEP and is_deep_consent_refusal(refusal):
                return None
            raise
        return handle

    def _consent_api(self, ctx: CallContext) -> DeepConsentAPI:
        """The engine's ``DeepConsentAPI`` (BM-00 ``consent_api``), or rule 6's AUTHORIZATION_REQUIRED."""
        try:
            return consent_api(self.engine)
        except BoundaryError:
            raise self._consent.unsupported(ctx.principal) from None

    def _consent_request_now(self, api: DeepConsentAPI, request: AuditRequest, ctx: CallContext) -> DeepConsentRequest:
        """The engine's current consent request for this call's arguments (runs in a worker thread)."""
        current: object = api.deep_consent_request(request, ApprovalChannelName.MCP_ELICITATION, ctx)
        if (
            not isinstance(current, DeepConsentRequest)
            or current.subject.principal != ctx.principal
            or current.subject.environment_id != request.environment_id
            or current.subject.channel is not ApprovalChannelName.MCP_ELICITATION
        ):
            raise internal_error("engine returned a consent request for another audit, principal or channel")
        return current

    async def _ask_consent(self, call: ToolCall, request: AuditRequest, ctx: CallContext) -> types.InputRequiredResult:
        """BM-08 refused for want of consent: one form elicitation, or AUTHORIZATION_REQUIRED naming why."""
        api = self._consent_api(ctx)
        rctx = call.rctx
        why = self._consent.unavailable(ctx.principal, rctx.session.client_capabilities, rctx.protocol_version)
        if why is not None:
            raise self._consent.refuse(ctx.principal, why)
        current = await self._caller.mutate(partial(self._consent_request_now, api, request, ctx), ctx)
        # Display-unsafe text is refused here: no form, no state, nothing recorded.
        return self._consent.ask(current, ctx.principal)

    async def _consent_retry(self, call: ToolCall, request: AuditRequest, ctx: CallContext) -> object:
        """The MRTR retry of a consent form: verify, recompute, record the decision, then start.

        Nothing reaches the engine before the state verifies (MAC, version, times, principal, kind),
        its nonce is burnt and the response has the form's shape; a dismissed form then ends here.
        """
        rctx, params = call.rctx, call.params
        principal = ctx.principal
        capabilities = rctx.session.client_capabilities
        if request.mode is not AuditMode.DEEP or self._consent.unavailable(
            principal, capabilities, rctx.protocol_version
        ):
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, INVALID_CONSENT_STATE_MESSAGE, fields=["requestState"])
        state, response = self._consent.verify(params.input_responses, params.request_state, principal)
        decision = decision_from_response(response)
        if decision is None:
            raise self._consent.refuse(principal, "the consent form was dismissed")
        api = self._consent_api(ctx)
        current = await self._caller.mutate(partial(self._consent_request_now, api, request, ctx), ctx)
        self._consent.confirm_unchanged(current, state, principal)
        consent = consent_for(
            decision,
            binding_digest=state.binding_digest,
            principal=principal,
            client=ctx.client,
            decided_at=self._consent.decided_at(),
        )
        result: object = await self._caller.mutate(partial(api.deep_consent, consent, ctx), ctx)
        if not isinstance(result, DeepConsentResult) or result.binding_digest != state.binding_digest:
            raise internal_error("engine recorded a consent for another request")
        expected = "CONSENTED" if decision == "consent" else "DECLINED"
        if result.status != expected:
            raise internal_error("engine recorded another decision than the one given")
        if decision != "consent":
            raise declined_refusal()
        # A refusal of this start (stale, consumed, mismatched) passes through: the form is never re-sent here.
        handle: object = await self._caller.mutate(partial(self.engine.audit_start, request, ctx), ctx)
        return handle

    async def _status(self, call: ToolCall) -> types.CallToolResult:
        request = call.request
        request = _expect(request, StatusRequest)
        call.audit_id = request.audit_id
        ctx = self._ctx(call, extra_s=request.wait_s)
        return self._shape(call, await self._wait(call, request.audit_id, request.wait_s, ctx))

    async def _cancel(self, call: ToolCall) -> types.CallToolResult:
        request = call.request
        request = _expect(request, CancelRequest)
        call.audit_id = request.audit_id
        ctx = self._ctx(call)
        result = await self._caller.mutate(partial(self.engine.cancel, request.audit_id, request.reason, ctx), ctx)
        return self._shape(call, result)

    async def _confirm(self, call: ToolCall) -> types.CallToolResult:
        request = await self._scoped(call.request, {("witness_path",): True})
        request = _expect(request, ConfirmRequest)
        ctx = self._ctx(call, extra_s=request.wait_s)
        handle = await self._caller.mutate(partial(self.engine.confirm_start, request, ctx), ctx)
        if not isinstance(handle, AuditHandle) or handle.kind is not AuditKind.CONFIRMATION:
            raise internal_error("engine returned an unexpected confirmation handle")
        call.audit_id = handle.audit_id
        audit = await self._wait(call, handle.audit_id, request.wait_s, ctx)
        if audit.kind is not AuditKind.CONFIRMATION:
            raise internal_error("engine returned a non-confirmation run for boundary_confirm")
        return self._shape(call, confirm_result_from(audit))

    async def _diff(self, call: ToolCall) -> types.CallToolResult:
        request = await self._scoped(call.request, {("base", "packet_path"): True, ("target_path",): True})
        request = _expect(request, DiffRequest)
        ctx = self._ctx(call)
        return self._shape(call, await self._caller.read(partial(self.engine.diff, request, ctx), ctx))

    async def _evidence(self, call: ToolCall) -> types.CallToolResult:
        request = await self._scoped(call.request, {("output_dir",): False})
        request = _expect(request, EvidenceRequest)
        ctx = self._ctx(call)
        return self._shape(call, await self._caller.mutate(partial(self.engine.evidence_build, request, ctx), ctx))

    async def _verify(self, call: ToolCall) -> types.CallToolResult:
        request = await self._scoped(call.request, {("packet_path",): True, ("witness_path",): True})
        request = _expect(request, VerifyRequest)
        ctx = self._ctx(call)
        return self._shape(call, await self._caller.read(partial(self.engine.verify, request, ctx), ctx))

    async def _get(self, call: ToolCall) -> types.CallToolResult:
        request = call.request
        request = _expect(request, GetRequest)
        limit = min(request.max_bytes, MAX_GET_PAGE_BYTES)
        if limit != request.max_bytes:
            request = request.model_copy(update={"max_bytes": limit})
        ctx = self._ctx(call)
        result = await self._caller.read(partial(self.engine.get, request, ctx), ctx)
        if not isinstance(result, GetResult) or result.id != request.id:
            raise internal_error("engine returned a page for another object")
        if json_size(result.content) > limit:
            raise internal_error("engine page exceeds max_bytes")
        uri = result.resource_uri or _GET_RESOURCE[result.kind].format(id=result.id)
        if result.resource_uri is None and result.kind in _GET_RESOURCE:
            result = result.model_copy(update={"resource_uri": uri})
        return self._shape(call, result, extra_links=(uri,))

    # ----------------------------------------------------------------------------------------
    # Human approval
    # ----------------------------------------------------------------------------------------
    async def _spec_approve(self, call: ToolCall) -> types.CallToolResult | types.InputRequiredResult:
        request = call.request
        request = _expect(request, SpecApproveRequest)
        rctx, params = call.rctx, call.params
        principal = self.settings.current_principal()
        client = client_info_of(rctx)
        capabilities = rctx.session.client_capabilities
        ctx = self._ctx(call)
        if params.request_state is not None or params.input_responses:
            if not self._approval.can_elicit(capabilities, rctx.protocol_version):
                raise BoundaryError(ErrorCode.INVALID_ARGUMENT, INVALID_STATE_MESSAGE, fields=["requestState"])
            # Verified first (MAC, times, principal, spec, nonce); only then is the current request
            # recomputed through the engine and compared with what the human was shown.
            decision = await self._caller.read(
                partial(
                    self._approval.complete,
                    params.input_responses,
                    params.request_state,
                    spec_id=request.spec_id,
                    principal=principal,
                    client=client,
                    current=partial(self._approval_request_now, request, ctx),
                    requested_ids=request.requirement_ids,
                ),
                ctx,
            )
            return await self._record(call, request.spec_id, decision, ctx)
        approval_request = await self._caller.read(partial(self._approval_request_now, request, ctx), ctx)
        if self._approval.can_elicit(capabilities, rctx.protocol_version):
            outcome = self._approval.request(
                approval_request,
                capabilities,
                principal=principal,
                protocol_version=rctx.protocol_version,
                requested_ids=request.requirement_ids,
            )
            if isinstance(outcome, BoundaryError):
                raise outcome
            return outcome
        # Display-unsafe text is refused before any other branch: no form, no state, nothing recorded.
        shown = self._approval.presentation(approval_request)
        if (
            self._approval.elicitation_allowed
            and rctx.protocol_version not in MODERN_PROTOCOL_VERSIONS
            and declares_form_elicitation(capabilities)
            and rctx.session.can_send_request
        ):
            decision = await self._legacy_elicit(
                call, request=request, approval_request=approval_request, shown=shown, principal=principal, ctx=ctx
            )
            return await self._record(call, request.spec_id, decision, ctx)
        raise self._approval.fallback(
            request.spec_id, "this host cannot ask the user for approval here; the user approves in a terminal"
        )

    def _approval_request_now(self, request: SpecApproveRequest, ctx: CallContext) -> ApprovalRequest:
        """The engine's current ``ApprovalRequest`` for the call's arguments (runs in a worker thread)."""
        current = self.engine.spec_approval_request(request.spec_id, request.requirement_ids, ctx)
        if not isinstance(current, ApprovalRequest) or current.spec_id != request.spec_id:
            raise internal_error("engine returned an approval request for another spec")
        return current

    async def _legacy_elicit(
        self,
        call: ToolCall,
        *,
        request: SpecApproveRequest,
        approval_request: ApprovalRequest,
        shown: Presentation,
        principal: Principal,
        ctx: CallContext,
    ) -> HumanApproval | None:
        """2025-11-25 path: ask during this call with the SDK's server-to-client elicitation.

        ``shown`` is the exact, display-safe form. After the answer the request is recomputed and
        must still be display-safe and unchanged (binding digest, requirement IDs, exact form), as
        on the 2026-07-28 retry; otherwise nothing is recorded.
        """
        try:
            with anyio.fail_after(self.settings.elicitation_timeout_s):
                answer = await call.rctx.session.elicit_form(
                    shown.message, shown.requested_schema, related_request_id=call.rctx.request_id
                )
        except (MCPError, NoBackChannelError, TimeoutError, ValidationError):
            raise self._approval.fallback(
                approval_request.spec_id, "the host returned no approval answer; nothing was recorded"
            ) from None
        current = await self._caller.read(partial(self._approval_request_now, request, ctx), ctx)
        self._approval.confirm_unchanged(
            current,
            spec_id=approval_request.spec_id,
            binding_digest=approval_request.binding_digest,
            requirement_ids=approval_request.requirement_ids,
            presentation_digest=shown.digest,
            state_field=False,
        )
        return decision_from_elicitation(
            answer,
            spec_id=approval_request.spec_id,
            binding_digest=approval_request.binding_digest,
            requirement_ids=approval_request.requirement_ids,
            principal=principal,
            client=client_info_of(call.rctx),
            decided_at=datetime.fromtimestamp(self.settings.clock(), tz=UTC),
        )

    async def _record(
        self, call: ToolCall, spec_id: str, decision: HumanApproval | None, ctx: CallContext
    ) -> types.CallToolResult:
        if decision is None:
            raise self._approval.fallback(spec_id, "the approval form was dismissed; nothing was recorded")
        result = await self._caller.mutate(partial(self.engine.spec_approve, decision, ctx), ctx)
        if not isinstance(result, SpecApproveResult) or result.spec_id != spec_id:
            raise internal_error("engine recorded an approval for another spec")
        if result.channel is None:
            result = result.model_copy(update={"channel": decision.channel})
        return self._shape(call, result)


_M = TypeVar("_M", bound=BaseModel)


_MRTR_TOOLS: Final = frozenset({"boundary_spec_approve", "boundary_audit"})
"""The tools that take multi round-trip input: spec approval, and deep-mode consent inside an audit."""


def _reject_stray_inputs(tool: str, params: types.CallToolRequestParams) -> None:
    """Only ``boundary_spec_approve`` and ``boundary_audit`` take input responses or request state."""
    if tool not in _MRTR_TOOLS and (params.input_responses or params.request_state):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"{tool} takes no input responses")


def _expect(value: BaseModel, cls: type[_M]) -> _M:
    """``value`` narrowed to ``cls`` (an internal error if the dispatcher wired a wrong model)."""
    if not isinstance(value, cls):
        raise internal_error("request model does not match the tool")
    return value


def _outcome(result: types.CallToolResult | types.InputRequiredResult) -> str:
    if isinstance(result, types.InputRequiredResult):
        return "INPUT_REQUIRED"
    structured = result.structured_content
    if isinstance(structured, dict):
        status = structured.get("status")
        if isinstance(status, str):
            return status
    return "OK"


__all__ = ["ToolCall", "ToolService"]
