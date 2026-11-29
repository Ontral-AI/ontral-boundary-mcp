"""Engine calls from MCP handlers: ``CallContext`` construction and off-loop execution.

Every ``CallContext`` is built here from startup settings and transport facts only: the principal
from settings (or the transport's principal provider), the approved roots and user authority from
settings, the host's self-reported client info for the record, ``surface = mcp`` and a fresh
cancel token. Nothing comes from tool arguments or request ``_meta``.

Engine methods are synchronous and may block, so they run in worker threads
(``anyio.to_thread``). Read-only calls may be abandoned when the host cancels the request or the
time limit passes; mutating calls (``audit_start``, ``confirm_start``, ``cancel``,
``spec_approve``, ``spec_draft``, ``evidence_build``, ``inspect``) always run to completion so the
engine's state is never left ambiguous, and the result of a cancelled request is simply not sent.
"""

from __future__ import annotations

import logging
import time
import traceback
from collections.abc import Callable
from typing import Any, Final, TypeVar

import anyio
import anyio.to_thread
from mcp.server.context import ServerRequestContext

from ontral_boundary.contracts.engine import CallContext, CancelToken, ClientInfo, EngineAPI
from ontral_boundary.contracts.enums import Surface
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode, sanitize_text, wrap_exception
from ontral_boundary.contracts.redaction import mask_credentials

from .settings import ServerSettings

logger = logging.getLogger("ontral_boundary.mcp_server")

_T = TypeVar("_T")
MAX_CLIENT_NAME: Final = 128
MAX_CLIENT_VERSION: Final = 64


def client_info_of(rctx: ServerRequestContext[Any, Any]) -> ClientInfo | None:
    """The host's self-reported identity (display and records only; never authority), or ``None``."""
    params = rctx.session.client_params
    if params is None:
        return None
    info = params.client_info
    name = sanitize_text(str(info.name or ""), MAX_CLIENT_NAME).strip()
    if not name:
        return None
    version = sanitize_text(str(info.version), MAX_CLIENT_VERSION).strip() if info.version else None
    return ClientInfo(name=name, version=version or None)


def log_unexpected(where: str, error: BoundaryError, exc: BaseException) -> None:
    """Record an unexpected failure locally: type and masked traceback, keyed by correlation ID."""
    detail = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    logger.error(
        "unexpected failure in %s (correlation %s): %s",
        where,
        error.correlation_id,
        mask_credentials(detail).text,
    )


class EngineCaller:
    """Builds call contexts and runs engine methods off the event loop with explicit limits."""

    def __init__(self, engine: EngineAPI, settings: ServerSettings) -> None:
        self.engine = engine
        self.settings = settings

    def context(self, rctx: ServerRequestContext[Any, Any] | None, *, extra_s: float = 0.0) -> CallContext:
        """A fresh ``CallContext`` whose deadline is the call time limit plus ``extra_s`` seconds."""
        return CallContext(
            principal=self.settings.current_principal(),
            roots=self.settings.roots,
            authority=self.settings.authority,
            deadline=time.monotonic() + self.settings.engine_call_timeout_s + max(0.0, extra_s),
            cancel=CancelToken(),
            surface=Surface.MCP,
            client=None if rctx is None else client_info_of(rctx),
        )

    async def read(self, fn: Callable[[], _T], ctx: CallContext, *, timeout_s: float | None = None) -> _T:
        """Run a read-only engine call; abandoned on host cancellation or after the time limit.

        On timeout the call's cancel token is set (so the engine can stop) and
        ``BoundaryError(INTERNAL_ERROR)`` is raised. Engine ``BoundaryError`` propagates unchanged.
        """
        limit = self.settings.engine_call_timeout_s if timeout_s is None else timeout_s
        try:
            with anyio.fail_after(limit):
                return await anyio.to_thread.run_sync(fn, abandon_on_cancel=True)
        except TimeoutError:
            ctx.cancel.cancel("engine call time limit")
            raise BoundaryError(ErrorCode.INTERNAL_ERROR, "engine call time limit") from None
        except anyio.get_cancelled_exc_class():
            ctx.cancel.cancel("host cancelled the request")
            raise

    async def mutate(self, fn: Callable[[], _T], ctx: CallContext) -> _T:
        """Run a state-changing engine call to completion (host cancellation waits for it)."""
        try:
            return await anyio.to_thread.run_sync(fn)
        except anyio.get_cancelled_exc_class():
            ctx.cancel.cancel("host cancelled the request")
            raise


def as_boundary_error(where: str, exc: Exception) -> BoundaryError:
    """``exc`` itself when it is a ``BoundaryError``; otherwise INTERNAL_ERROR, logged locally."""
    if isinstance(exc, BoundaryError):
        return exc
    wrapped = wrap_exception(exc)
    log_unexpected(where, wrapped, exc)
    return wrapped


__all__ = ["EngineCaller", "as_boundary_error", "client_info_of", "log_unexpected"]
