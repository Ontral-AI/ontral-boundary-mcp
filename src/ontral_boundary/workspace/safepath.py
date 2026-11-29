"""``SafePath``: a user-supplied path resolved to a real path inside an approved root.

Resolution order (each step can only refuse):

1. Syntax: a non-empty string of at most 4,096 characters without NUL. On Windows also no
   device or extended-length prefix (``\\\\?\\``, ``\\\\.\\``), no UNC path, no drive-relative
   path (``C:x``), no alternate data stream (``x:stream``), no reserved device name (``CON``,
   ``NUL.txt``, ``COM1`` ...) and no component ending in a dot or space. These are refused
   before anything touches the filesystem, so a UNC path never reaches the network.
2. Containment: ``os.path.realpath`` of the path (relative paths are taken against the first
   root) must lie inside an approved root. ``realpath`` follows symlinks and, on Windows,
   junctions, and expands 8.3 short names and the on-disk case, so ``..``, symlink, junction and
   short-name escapes all end up outside and are refused with SCOPE_VIOLATION. The message
   names the path as given, never the resolved target.
3. Existence: a strict ``realpath`` must succeed when ``must_exist`` (NOT_FOUND otherwise); a
   symlink loop is INVALID_ARGUMENT with reason ``symlink loop``. The strict result is checked
   for containment again.
"""

from __future__ import annotations

import errno
import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode

from ._events import display, emit
from ._paths import IS_WINDOWS, real
from .scope import RootScope

MAX_PATH_CHARS: Final = 4096
_NUL: Final = chr(0)
_WINDOWS_LOOP_ERRORS: Final = frozenset({1921})  # ERROR_CANT_RESOLVE_FILENAME
_WINDOWS_INVALID_CHARS: Final = frozenset('<>"|?*')
_WINDOWS_RESERVED: Final = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$"}
    | {f"{prefix}{n}" for prefix in ("COM", "LPT") for n in "123456789"}
    | {f"{prefix}{chr(code)}" for prefix in ("COM", "LPT") for code in (0xB9, 0xB2, 0xB3)}
)


def _violation(requested: str, scope: RootScope, reason: str) -> BoundaryError:
    emit(logging.WARNING, "scope.violation", requested=display(requested), root_count=len(scope.roots), reason=reason)
    return BoundaryError(ErrorCode.SCOPE_VIOLATION, f"{display(requested)} ({reason})")


def _windows_reason(text: str) -> str | None:
    """Why a Windows path string is refused before any filesystem access, or ``None``."""
    unified = text.replace("/", "\\")
    if unified.startswith(("\\\\?\\", "\\\\.\\", "\\??\\")):
        return "device and extended-length paths are not accepted"
    if unified.startswith("\\\\"):
        return "UNC paths are not accepted"
    drive, rest = os.path.splitdrive(unified)
    if drive and not rest.startswith("\\"):
        return "drive-relative paths are not accepted"
    if ":" in rest:
        return "alternate data streams are not accepted"
    for part in rest.split("\\"):
        if part in ("", ".", ".."):
            continue
        if _WINDOWS_INVALID_CHARS.intersection(part):
            return "characters not allowed in Windows file names"
        if part.endswith((".", " ")):
            return "a name ending in a dot or space is not accepted"
        stem = part.split(".", 1)[0].rstrip(" ").upper()
        if stem in _WINDOWS_RESERVED:
            return "device names are not accepted"
    return None


def _syntax_error(text: object) -> str | None:
    if not isinstance(text, str) or not text:
        return "a path must be a non-empty string"
    if _NUL in text:
        return "a path must not contain NUL bytes"
    if len(text) > MAX_PATH_CHARS:
        return f"a path must be at most {MAX_PATH_CHARS} characters"
    return None


def _check_syntax(scope: RootScope, text: str) -> None:
    problem = _syntax_error(text)
    if problem is not None:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, problem)
    if IS_WINDOWS:
        reason = _windows_reason(text)
        if reason is not None:
            raise _violation(text, scope, reason)


def _is_loop(error: OSError) -> bool:
    return error.errno == errno.ELOOP or getattr(error, "winerror", None) in _WINDOWS_LOOP_ERRORS


@dataclass(frozen=True, slots=True)
class SafePath:
    """A real, absolute path inside an approved root (implements ``SafePathRef``).

    Construct only with :meth:`resolve`. Two SafePaths are equal when ``path`` and ``root`` are.
    ``requested`` is the string the caller gave; use it, not ``path``, in messages.
    """

    path: Path
    root: Path
    requested: str = field(compare=False)
    scope: RootScope = field(compare=False, repr=False)

    @property
    def rel_path(self) -> str:
        """POSIX path relative to ``root`` (``.`` for the root itself)."""
        relative = self.path.relative_to(self.root).as_posix()
        return relative or "."

    @classmethod
    def resolve(cls, scope: RootScope, user_path: str, *, must_exist: bool = True) -> SafePath:
        """Resolve ``user_path`` inside ``scope`` or raise ``BoundaryError``.

        Relative paths are taken against the first approved root. Raises INVALID_ARGUMENT for a
        malformed string or a symlink loop, SCOPE_VIOLATION for anything whose real path lies
        outside every root (and for Windows device, UNC, drive-relative and stream paths), and
        NOT_FOUND when ``must_exist`` and the path does not exist. Every SCOPE_VIOLATION logs a
        ``scope.violation`` WARNING event with the requested path, the root count and the reason.
        """
        _check_syntax(scope, user_path)
        base = str(scope.roots[0])
        return cls._resolve(
            scope, user_path, user_path if os.path.isabs(user_path) else os.path.join(base, user_path), must_exist
        )

    @classmethod
    def _resolve(cls, scope: RootScope, user_path: str, candidate: str, must_exist: bool) -> SafePath:
        try:
            lexical = real(candidate)
        except (OSError, ValueError) as exc:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"{display(user_path)} cannot be resolved") from exc
        root = scope.root_for(lexical)
        if root is None:
            raise _violation(user_path, scope, "outside every approved root")
        resolved = lexical
        try:
            resolved = real(candidate, strict=True)
        except (FileNotFoundError, NotADirectoryError) as exc:
            if must_exist:
                raise BoundaryError(ErrorCode.NOT_FOUND, f"{display(user_path)} does not exist") from exc
        except OSError as exc:
            if _is_loop(exc):
                raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"{display(user_path)} (symlink loop)") from exc
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"{display(user_path)} cannot be resolved") from exc
        root = scope.root_for(resolved)
        if root is None:
            raise _violation(user_path, scope, "outside every approved root")
        return cls(Path(resolved), root, user_path, scope)

    def join(self, relative: str, *, must_exist: bool = True) -> SafePath:
        """Resolve ``relative`` below this path, with every check of :meth:`resolve`."""
        _check_syntax(self.scope, relative)
        return SafePath._resolve(self.scope, relative, os.path.join(str(self.path), relative), must_exist)
