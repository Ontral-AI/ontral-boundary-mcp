"""``Boundary``: the Python API over the same ``Engine`` the CLI and the MCP server use.

    from ontral_boundary.api import Boundary

    with Boundary(root="envs") as boundary:
        report = boundary.inspect("reservation-lab")
        result = boundary.audit("reservation-lab", mode="quick")

Every method returns a BM-00 record and raises only ``BoundaryError`` with a catalogued code
(invalid arguments are ``INVALID_ARGUMENT`` naming the fields, never echoing values). Spec approval
is deliberately absent: a human approves through the terminal (``boundary spec approve``) or the MCP
host's elicitation, never through a script (API-001).

Authority comes only from the constructor's arguments (the equivalent of command-line flags) and
the user config file in ``config`` (the config directory, default ``<user config dir>/ontral-boundary``).
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Final, Literal, TypeVar

from pydantic import BaseModel, ValidationError

from ontral_boundary.contracts.engine import (
    WAIT_MAX_S,
    AuditRequest,
    CallContext,
    CancelResult,
    ConfirmRequest,
    ConfirmResult,
    DiffBaseRef,
    DiffRequest,
    EvidenceBuildResult,
    EvidenceRequest,
    GetRequest,
    GetResult,
    InspectRequest,
    InspectResult,
    SpecDraftRequest,
    SpecDraftResult,
    SpecValidateRequest,
    SpecValidateResult,
    VerifyRequest,
    VerifyResult,
    confirm_result_from,
)
from ontral_boundary.contracts.enums import TERMINAL_AUDIT_STATUSES, AuditMode, RedactionPolicy, Surface
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode, invalid_argument_from
from ontral_boundary.contracts.records import AuditResult, Budget, DiffResult

_M = TypeVar("_M", bound=BaseModel)
DEFAULT_WAIT_BOUND_S: Final = 4 * 3600.0
WAIT_SLICE_S: Final = 2.0


def _request(model: type[_M], **fields: Any) -> _M:
    try:
        return model.model_validate({k: v for k, v in fields.items() if v is not None})
    except ValidationError as exc:
        raise invalid_argument_from(exc, what=f"{model.__name__} arguments") from None


def _is_path(value: str) -> bool:
    return not (value.startswith(("env_", "aud_")) and "/" not in value and "\\" not in value)


class Boundary:
    """Synchronous facade over ``EngineAPI`` (one composed engine per instance).

    ``root``: the approved root (``--root``); ``state_dir``: ``--state-dir`` (default
    ``<root>/.boundary``); ``config``: the user config directory (``--config-dir``). Construction
    composes the real engine and runs the recovery sweep; it raises ``BoundaryError`` (for
    example INVALID_ARGUMENT for an invalid user config or a broad root without
    ``allow_broad_root``).
    """

    def __init__(
        self,
        root: str = ".",
        state_dir: str | None = None,
        config: str | None = None,
        *,
        allow_broad_root: bool = False,
        offline: bool = False,
        docker_search_path: str | None = None,
    ) -> None:
        from ontral_boundary.app.compose import AppSettings, compose  # noqa: PLC0415

        self._composition = compose(
            AppSettings(
                roots=(root,),
                state_dir=state_dir,
                config_dir=config,
                allow_broad_root=allow_broad_root,
                offline=offline,
                docker_search_path=docker_search_path,
                surface=Surface.API,
            )
        )
        self.engine = self._composition.engine

    # ------------------------------------------------------------------ plumbing
    def _ctx(self) -> CallContext:
        return self._composition.context(Surface.API)

    def _environment_id(self, path_or_id: str, ctx: CallContext) -> str:
        if not _is_path(path_or_id):
            return path_or_id
        return self.engine.inspect(InspectRequest(path=path_or_id), ctx).environment_id

    def _wait(self, audit_id: str, ctx: CallContext, bound_s: float, wait: Callable[..., AuditResult]) -> AuditResult:
        deadline = time.monotonic() + bound_s
        while True:
            remaining = deadline - time.monotonic()
            result = wait(audit_id, min(WAIT_MAX_S, max(0.0, remaining)), ctx)
            if result.status in TERMINAL_AUDIT_STATUSES or remaining <= 0:
                return result

    # ------------------------------------------------------------------ EngineAPI mirror
    def inspect(
        self, path: str = ".", *, adapter: str = "auto", include_files: bool = False, max_items: int = 100
    ) -> InspectResult:
        """Read-only inspection (never needs Docker)."""
        req = _request(InspectRequest, path=path, adapter=adapter, include_files=include_files, max_items=max_items)
        return self.engine.inspect(req, self._ctx())

    def spec_draft(self, path_or_environment_id: str, focus: Sequence[str] = ("all",)) -> SpecDraftResult:
        """A non-authoritative draft spec (status DRAFT) for an environment path or ID."""
        ctx = self._ctx()
        req = _request(
            SpecDraftRequest, environment_id=self._environment_id(path_or_environment_id, ctx), focus=tuple(focus)
        )
        return self.engine.spec_draft(req, ctx)

    def spec_validate(self, path_or_environment_id: str, spec_path: str = "boundary.spec.toml") -> SpecValidateResult:
        """Validate the environment's spec: status, issues and oracle coverage."""
        ctx = self._ctx()
        req = _request(
            SpecValidateRequest, environment_id=self._environment_id(path_or_environment_id, ctx), spec_path=spec_path
        )
        return self.engine.spec_validate(req, ctx)

    def audit(  # noqa: PLR0917 - the documented API: audit(path, mode, checks, budget, offline, wait)
        self,
        path: str = ".",
        mode: AuditMode | Literal["quick", "standard", "deep"] = AuditMode.QUICK,
        checks: Sequence[str] | None = None,
        budget: Budget | Mapping[str, Any] | None = None,
        offline: bool = False,
        wait: bool = True,
        *,
        idempotency_key: str | None = None,
        wait_bound_s: float = DEFAULT_WAIT_BOUND_S,
    ) -> AuditResult:
        """Inspect ``path`` (or use an environment ID) and audit it.

        With ``wait`` the call returns the terminal result, or the current RUNNING result once
        ``wait_bound_s`` passes (waiting never cancels). Without it, the first status: the audit
        keeps running on this object's threads until it ends or :meth:`close` cancels it.
        """
        ctx = self._ctx()
        req = _request(
            AuditRequest,
            environment_id=self._environment_id(path, ctx),
            mode=mode,
            checks=tuple(checks) if checks is not None else None,
            budget=budget,
            offline=offline,
            wait_s=0,
            idempotency_key=idempotency_key,
        )
        handle = self.engine.audit_start(req, ctx)
        if not wait:
            return self.engine.audit_status(handle.audit_id, ctx)
        return self._wait(handle.audit_id, ctx, wait_bound_s, self.engine.audit_wait)

    def status(self, audit_id: str) -> AuditResult:
        """The current result of an audit or confirmation run."""
        return self.engine.audit_status(audit_id, self._ctx())

    def cancel(self, audit_id: str, reason: str | None = None) -> CancelResult:
        """Idempotent cancellation (partial evidence kept, never PASS)."""
        return self.engine.cancel(audit_id, reason, self._ctx())

    def confirm(
        self,
        finding_id: str | None = None,
        *,
        witness_id: str | None = None,
        witness_path: str | None = None,
        reproductions: int = 3,
        include_controls: bool = True,
        wait: bool = True,
        against: Literal["same", "current"] = "same",
        environment: str | None = None,
        wait_bound_s: float = DEFAULT_WAIT_BOUND_S,
    ) -> ConfirmResult:
        """Confirm a finding or replay a witness on fresh state (BM-11).

        ``against="current"`` with ``environment`` (a path) replays a witness on another version;
        the interim for OCR-BM11-1 (``ConfirmRequest`` has no field for it yet).
        """
        ctx = self._ctx()
        req = _request(
            ConfirmRequest,
            finding_id=finding_id,
            witness_id=witness_id,
            witness_path=witness_path,
            reproductions=reproductions,
            include_controls=include_controls,
            wait_s=0,
        )
        if against == "current" or environment is not None:
            handle = self.engine.confirm_replay(req, ctx, against=against, environment_path=environment)
        else:
            handle = self.engine.confirm_start(req, ctx)
        if not wait:
            return confirm_result_from(self.engine.audit_status(handle.audit_id, ctx))
        return confirm_result_from(self._wait(handle.audit_id, ctx, wait_bound_s, self.engine.audit_wait))

    def diff(self, base: str, target: str | None = None) -> DiffResult:
        """Which evidence a change invalidates. ``base``: an audit ID, environment ID or packet path."""
        if base.startswith("aud_"):
            ref = _request(DiffBaseRef, audit_id=base)
        elif base.startswith("env_"):
            ref = _request(DiffBaseRef, environment_id=base)
        else:
            ref = _request(DiffBaseRef, packet_path=base)
        if target is not None and target.startswith("env_"):
            req = _request(DiffRequest, base=ref, target_environment_id=target)
        else:
            req = _request(DiffRequest, base=ref, target_path=target)
        return self.engine.diff(req, self._ctx())

    def evidence(
        self,
        audit_id: str,
        formats: Sequence[str] = ("json", "markdown"),
        redaction: RedactionPolicy | str = RedactionPolicy.DEFAULT,
        output_dir: str | None = None,
        sign: bool = False,
    ) -> EvidenceBuildResult:
        """Write a Boundary Evidence Format v1 packet for a finished audit."""
        req = _request(
            EvidenceRequest,
            audit_id=audit_id,
            formats=tuple(formats),
            redaction=redaction,
            output_dir=output_dir,
            sign=sign,
        )
        return self.engine.evidence_build(req, self._ctx())

    def verify(
        self,
        packet_path: str | None = None,
        *,
        packet_id: str | None = None,
        witness_path: str | None = None,
        check_environment: bool = False,
    ) -> VerifyResult:
        """Verify a packet or witness (integrity and, optionally, environment match)."""
        req = _request(
            VerifyRequest,
            packet_path=packet_path,
            packet_id=packet_id,
            witness_path=witness_path,
            check_environment=check_environment,
        )
        return self.engine.verify(req, self._ctx())

    def get(self, id: str, section: str | None = None, cursor: str | None = None, max_bytes: int = 16000) -> GetResult:
        """Paged read of any Boundary record by ID."""
        req = _request(GetRequest, id=id, section=section, cursor=cursor, max_bytes=max_bytes)
        return self.engine.get(req, self._ctx())

    # ------------------------------------------------------------------ lifecycle
    def close(self) -> None:
        """Cancel the audits this object started that are still running, wait until each is terminal,
        then release their snapshots (``Engine.close``; also run by ``__exit__``).

        An audit started with ``wait=False`` therefore never outlives the object as an ownerless
        RUNNING record, and its snapshot is never removed while it runs.
        """
        self.engine.close()

    def __enter__(self) -> Boundary:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


__all__ = ["Boundary", "BoundaryError", "ErrorCode"]
