"""MRTR request state that every server sharing one state directory accepts (OCR-BM16-4 rule 4).

BM-14 signs its approval request state with ``ServerSettings.request_state_key`` and burns each
state's nonce in ``ServerSettings.nonce_store``. With the defaults both are process-local, so state
minted on one replica is refused on another (safe, but the human is asked again). For
``boundary mcp serve --http`` the composition root supplies both, derived from the shared state
directory and the store key, never from a repository or a request:

* :func:`request_state_key`: HMAC-SHA256 under BM-02's store key (``FileKeyProvider`` in the user
  config directory, which BM-02 refuses inside an approved root or the state directory) of a
  domain tag plus the resolved state directory. Replicas that open the same store with the same
  key get the same 32 bytes; another state directory or another store key gets a different one.
  The key is never written anywhere.
* :class:`StateNonceStore`: BM-14's ``NonceStore`` port over one SQLite file in the state
  directory (``<state>/mcp/request-state-nonces.sqlite3``). ``consume`` is one ``BEGIN IMMEDIATE``
  transaction (purge expired rows, refuse when full, insert under a primary key), so it returns
  True exactly once per nonce across threads, processes and restarts. Only the SHA-256 of a nonce
  is stored. Any SQLite error answers False (fail closed: the human is asked again).

The persistent nonce table BM-14 asked of BM-00/BM-02 (BM-14's OCR-1) supersedes this file once it
exists.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import sqlite3
import time
from collections.abc import Callable
from pathlib import Path
from typing import Final

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode

KEY_DOMAIN: Final = b"ontral-boundary-mcp-request-state-v1\x00"
NONCE_DIR: Final = "mcp"
NONCE_FILE: Final = "request-state-nonces.sqlite3"
MAX_NONCES: Final = 100_000
BUSY_TIMEOUT_S: Final = 30.0


def request_state_key(config_dir: Path, state_dir: Path) -> bytes:
    """The 32-byte request-state key shared by every server on ``state_dir`` (see the module docstring).

    Raises ``BoundaryError(STORE_INTEGRITY_ERROR)`` when the store key does not exist yet (the
    composition root opens the store, which creates it, before this is called).
    """
    from ontral_boundary.store.mac import FileKeyProvider  # noqa: PLC0415

    key = FileKeyProvider(config_dir).load()
    if key is None:
        raise BoundaryError(ErrorCode.STORE_INTEGRITY_ERROR, "the store key is missing; open the store first")
    where = os.fsencode(os.path.normcase(os.path.realpath(state_dir)))
    return bytes.fromhex(key.sign(KEY_DOMAIN + where))


class StateNonceStore:
    """BM-14 ``NonceStore`` backed by a SQLite file in the shared state directory (see the module docstring)."""

    def __init__(
        self, state_dir: Path, *, clock: Callable[[], float] = time.time, max_entries: int = MAX_NONCES
    ) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be positive")
        folder = Path(state_dir) / NONCE_DIR
        folder.mkdir(parents=True, exist_ok=True)
        self.path = folder / NONCE_FILE
        self._clock = clock
        self._max = max_entries
        with contextlib.closing(self._connect()) as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS nonces (digest TEXT PRIMARY KEY, expires_at REAL NOT NULL)")

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path, timeout=BUSY_TIMEOUT_S, isolation_level=None)

    def consume(self, nonce: str, expires_at: float) -> bool:
        """True exactly once per unexpired ``nonce`` (across threads, processes and restarts); else False."""
        if not nonce:
            return False
        digest = hashlib.sha256(nonce.encode("utf-8")).hexdigest()
        now = self._clock()
        try:
            with contextlib.closing(self._connect()) as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    conn.execute("DELETE FROM nonces WHERE expires_at <= ?", (now,))
                    (live,) = conn.execute("SELECT COUNT(*) FROM nonces").fetchone()
                    if live >= self._max:
                        conn.execute("COMMIT")
                        return False
                    conn.execute(
                        "INSERT INTO nonces (digest, expires_at) VALUES (?, ?)", (digest, max(float(expires_at), now))
                    )
                except sqlite3.IntegrityError:
                    conn.execute("ROLLBACK")
                    return False
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise
                conn.execute("COMMIT")
                return True
        except sqlite3.Error:
            return False


__all__ = ["KEY_DOMAIN", "NONCE_FILE", "StateNonceStore", "request_state_key"]
