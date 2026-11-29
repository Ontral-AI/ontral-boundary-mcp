"""``ServerSettings``: everything the MCP server needs besides the engine, supplied at startup.

Authority comes only from here. The composition root (BM-15) builds the settings from the
command-line flags and the user config file: the approved roots (a BM-01 ``RootScope``), the
``AuthorityConfig``, the calling principal and, for deployments with several server instances, a
shared request-state key and a shared nonce store. No field is ever read from a tool argument,
a prompt argument, a resource URI, request ``_meta`` or a repository file.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

from ontral_boundary import __version__
from ontral_boundary.contracts.engine import AuthorityConfig, Principal
from ontral_boundary.workspace.scope import RootScope

if TYPE_CHECKING:
    from .approval import NonceStore

MIN_STATE_KEY_BYTES: Final = 32
MAX_WAIT_STEP_S: Final = 5.0
MAX_ENGINE_CALL_TIMEOUT_S: Final = 3600.0
MAX_ELICITATION_TIMEOUT_S: Final = 600.0


@dataclass(frozen=True, slots=True)
class ServerSettings:
    """Startup configuration for :func:`~ontral_boundary.mcp_server.server.build_server`.

    * ``roots``: the approved roots; every path argument is resolved inside them with BM-01's
      ``SafePath`` before the engine sees it.
    * ``authority``: user authority (budgets, offline, approval channels). Passed to the engine in
      every ``CallContext``; ``approval_channels`` also gates elicitation-based approval here.
    * ``principal``: who calls (the OS user on stdio). ``principal_provider``, when set, is called
      per request instead (BM-16 derives the principal from the verified access token).
    * ``request_state_key``: at least 32 random bytes for the MRTR request-state MAC. ``None``
      generates a process-local key in ``build_server``: state minted before a restart is then
      rejected (the human is asked again). A key that outlives the process or is shared between
      instances **must** come with a ``nonce_store`` that is just as persistent and shared;
      otherwise a used state could be replayed on another instance or after a restart within its
      ten-minute lifetime. Setting a key without a nonce store is refused (``ValueError``); every
      instance that shares the key must share the same nonce store.
    * ``nonce_store``: single-use record for request-state nonces. ``None`` (allowed only without
      a ``request_state_key``) uses a process-local in-memory store, which matches the
      process-local key.
    * ``clock``: wall-clock seconds for request-state expiry (tests inject a fake clock).
    * ``wait_step_s``: how often a bounded wait re-checks the audit and may emit progress.
    * ``engine_call_timeout_s``: hard limit for a single engine call outside bounded waits.
    * ``elicitation_timeout_s``: how long a legacy (2025-11-25) elicitation may wait for the human.

    Raises ``ValueError`` for a short key, a key without a nonce store or an out-of-range limit.
    """

    roots: RootScope
    authority: AuthorityConfig
    principal: Principal
    principal_provider: Callable[[], Principal] | None = None
    request_state_key: bytes | None = None
    nonce_store: NonceStore | None = None
    server_name: str = "ontral-boundary"
    server_version: str = __version__
    clock: Callable[[], float] = time.time
    wait_step_s: float = 1.0
    engine_call_timeout_s: float = 120.0
    elicitation_timeout_s: float = 600.0

    def __post_init__(self) -> None:
        if not isinstance(self.roots, RootScope):
            raise TypeError("roots must be a BM-01 RootScope built from startup flags")
        if self.request_state_key is not None and len(self.request_state_key) < MIN_STATE_KEY_BYTES:
            raise ValueError(f"request_state_key must be at least {MIN_STATE_KEY_BYTES} random bytes")
        if self.request_state_key is not None and self.nonce_store is None:
            raise ValueError(
                "a request_state_key that outlives the process needs a shared, persistent nonce_store; "
                "without one a used approval state could be replayed on another instance or after a restart"
            )
        if not 0.01 <= self.wait_step_s <= MAX_WAIT_STEP_S:
            raise ValueError(f"wait_step_s must be between 0.01 and {MAX_WAIT_STEP_S} seconds")
        if not 0.1 <= self.engine_call_timeout_s <= MAX_ENGINE_CALL_TIMEOUT_S:
            raise ValueError(f"engine_call_timeout_s must be between 0.1 and {MAX_ENGINE_CALL_TIMEOUT_S} seconds")
        if not 0.1 <= self.elicitation_timeout_s <= MAX_ELICITATION_TIMEOUT_S:
            raise ValueError(f"elicitation_timeout_s must be between 0.1 and {MAX_ELICITATION_TIMEOUT_S} seconds")
        if not self.server_name or len(self.server_name) > 64:
            raise ValueError("server_name must be 1 to 64 characters")

    def current_principal(self) -> Principal:
        """The principal for the current request: ``principal_provider()`` if set, else ``principal``."""
        if self.principal_provider is None:
            return self.principal
        principal = self.principal_provider()
        if not isinstance(principal, Principal):
            raise TypeError("principal_provider must return a Principal")
        return principal


__all__ = ["MIN_STATE_KEY_BYTES", "ServerSettings"]
