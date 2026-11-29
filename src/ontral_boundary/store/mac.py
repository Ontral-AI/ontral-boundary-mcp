"""The store's MAC key and HMAC-SHA256 record authentication.

The key is 32 random bytes from :mod:`secrets`, kept in one user-only file (``store.key``)
that never lies inside an approved root or the state directory. Key material is held by
:class:`MacKey`, which signs and verifies but never exposes, prints, logs or pickles its bytes;
only a non-secret ``key_id`` (a domain-separated hash of the key) identifies it.

Where the key lives is injected through a :class:`KeyProvider`. :class:`FileKeyProvider` takes
an explicit key directory. The documented production location
(``<user config dir>/ontral-boundary/store.key``) is only *computed* by
:func:`default_key_dir`; nothing in this module creates it unless a caller explicitly asks a
provider for that directory to create a key.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import logging
import os
import secrets
import stat
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Final, NoReturn, Protocol, runtime_checkable

import platformdirs

from ontral_boundary.contracts.canonical import canonical_json
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode

from ._log import emit
from ._platform import is_link, make_private_dir, private_problems, restrict_to_user, write_private_file

APP_DIR_NAME: Final = "ontral-boundary"
KEY_FILE_NAME: Final = "store.key"
KEY_BYTES: Final = 32
MAC_DOMAIN: Final = b"ontral-boundary-record-mac-v1\x00"
_KEY_ID_DOMAIN: Final = b"ontral-boundary-store-key-id-v1\x00"
MAC_HEX_LENGTH: Final = 64


class MacKey:
    """An HMAC-SHA256 key. ``repr`` shows only ``key_id``; the bytes cannot be read back."""

    __slots__ = ("__key", "key_id")

    def __init__(self, key: bytes) -> None:
        if len(key) != KEY_BYTES:
            raise ValueError(f"a store key is exactly {KEY_BYTES} bytes")
        self.__key = key
        self.key_id: str = "key_" + hashlib.sha256(_KEY_ID_DOMAIN + key).hexdigest()[:16]

    @classmethod
    def generate(cls) -> MacKey:
        """A fresh random key from :func:`secrets.token_bytes`."""
        return cls(secrets.token_bytes(KEY_BYTES))

    def sign(self, data: bytes) -> str:
        """Lowercase hex HMAC-SHA256 of ``data``."""
        return hmac.new(self.__key, data, hashlib.sha256).hexdigest()

    def verify(self, data: bytes, mac: object) -> bool:
        """Constant-time check that ``mac`` is the HMAC of ``data`` (``False`` for any non-hex value)."""
        if not isinstance(mac, str) or len(mac) != MAC_HEX_LENGTH:
            return False
        return hmac.compare_digest(self.sign(data), mac)

    def __repr__(self) -> str:
        return f"MacKey(key_id={self.key_id})"

    __str__ = __repr__

    def __reduce__(self) -> NoReturn:
        raise TypeError("MacKey cannot be pickled or copied")


def mac_input(header: Mapping[str, Any], body: bytes) -> bytes:
    """The exact bytes a record MAC covers: domain tag, canonical header, NUL, record bytes.

    The header binds the record to its table, ID, schema version and indexed columns, so a
    valid row moved to another ID or table, or with an edited status column, fails.
    """
    return MAC_DOMAIN + canonical_json(dict(header)) + b"\x00" + body


@runtime_checkable
class KeyProvider(Protocol):
    """Where the store key comes from. Injected into ``Store.open``."""

    def location(self) -> Path:
        """Absolute path of the key file (checked against roots and the state directory)."""
        ...

    def load(self) -> MacKey | None:
        """The existing key, ``None`` when there is none; raises STORE_INTEGRITY_ERROR when unusable."""
        ...

    def create(self) -> MacKey:
        """Create and return a new key; returns the existing one if another process won a race."""
        ...


def _integrity(detail: str) -> BoundaryError:
    return BoundaryError(ErrorCode.STORE_INTEGRITY_ERROR, detail)


class FileKeyProvider:
    """Keeps ``store.key`` in an explicit directory. Constructing it touches nothing on disk."""

    def __init__(self, key_dir: str | os.PathLike[str]) -> None:
        self._dir = Path(os.path.abspath(os.fspath(key_dir)))

    @property
    def key_dir(self) -> Path:
        return self._dir

    def location(self) -> Path:
        return self._dir / KEY_FILE_NAME

    def load(self) -> MacKey | None:
        """Read the key after checking it is a user-only regular file in a user-only directory.

        Returns ``None`` when no key file exists. Raises STORE_INTEGRITY_ERROR for a link, a
        non-regular file, broader-than-user-only permissions on the file or its directory, or
        a file that is not exactly 32 bytes. Key bytes never appear in the error.
        """
        path = self.location()
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            return None
        if is_link(info) or not stat.S_ISREG(info.st_mode):
            raise _integrity("the MAC key path is not a regular file")
        problems = private_problems(path) + [f"key directory: {p}" for p in private_problems(self._dir)]
        if problems:
            emit(logging.ERROR, "store.key_permissions", problems=len(problems), first=problems[0])
            raise _integrity("the MAC key file is not user-only: " + "; ".join(problems[:3]))
        with open(path, "rb") as handle:
            data = handle.read(KEY_BYTES + 1)
        if len(data) != KEY_BYTES:
            raise _integrity("the MAC key file is malformed")
        return MacKey(data)

    def create(self) -> MacKey:
        """Create the key directory (user-only) and an exclusive, user-only key file.

        Parents of the key directory are created with default permissions; the key directory
        itself and the file are user-only from creation (an existing key directory with
        broader permissions is restricted to the user first; a linked one is refused). The new key is read back through
        :meth:`load`, so its permissions are verified before it is used.
        """
        os.makedirs(self._dir.parent, exist_ok=True)
        with contextlib.suppress(FileExistsError):
            make_private_dir(self._dir)
        if is_link(os.lstat(self._dir)):
            raise _integrity("the MAC key directory is a symlink or junction")
        if private_problems(self._dir):
            # A pre-existing key home (e.g. created by hand) is made user-only before a key
            # is written into it: others must not be able to replace or delete the key.
            restrict_to_user(self._dir)
            emit(logging.WARNING, "store.key_dir_restricted", problems_fixed=True)
        material = secrets.token_bytes(KEY_BYTES)
        key = MacKey(material)
        try:
            write_private_file(self.location(), material)
        except FileExistsError:
            existing = self.load()
            if existing is None:
                raise _integrity("the MAC key file vanished while it was being created") from None
            return existing
        loaded = self.load()
        del material
        if loaded is None or loaded.key_id != key.key_id:
            raise _integrity("the MAC key could not be read back after creation")
        emit(logging.INFO, "store.key_created", key_id=loaded.key_id)
        return loaded


def default_key_dir() -> Path:
    """The documented production key directory, ``<user config dir>/ontral-boundary``.

    Only computes the path (platformdirs never creates it here). Development runs and tests
    inject a :class:`FileKeyProvider` for a project-local directory instead.
    """
    return Path(platformdirs.user_config_dir(APP_DIR_NAME, appauthor=False, roaming=False))


def default_key_provider() -> FileKeyProvider:
    """A provider for :func:`default_key_dir` (the directory is created only by ``create()``)."""
    return FileKeyProvider(default_key_dir())


class KeyLocationError(BoundaryError):
    """The key file would lie inside an approved root or the state directory (refused)."""

    def __init__(self, what: str) -> None:
        super().__init__(
            ErrorCode.INVALID_ARGUMENT,
            f"the MAC key location lies inside {what}; keep the key home outside every approved root and "
            "the state directory",
        )


def _comparable(path: Path | str) -> str:
    """``realpath`` (junctions, symlinks and 8.3 names resolved) compared case-insensitively on Windows."""
    return os.path.normcase(os.path.realpath(os.fspath(path)))


def _inside(child: str, parent: str) -> bool:
    try:
        return os.path.commonpath([child, parent]) == parent
    except ValueError:  # different drives
        return False


def check_key_location(key_file: Path, *, state_dir: Path, approved_roots: Sequence[Path]) -> None:
    """Refuse a key file inside ``state_dir`` or any approved root (``KeyLocationError``).

    Paths are compared after ``realpath``, so a key directory reached through a junction or
    symlink into a root is refused as well; on Windows the comparison ignores case.
    """
    key = _comparable(key_file)
    if _inside(key, _comparable(state_dir)):
        raise KeyLocationError("the state directory")
    for root in approved_roots:
        if _inside(key, _comparable(root)):
            raise KeyLocationError("an approved root")
