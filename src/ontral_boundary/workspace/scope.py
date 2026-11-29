"""Approved roots: ``RootScope``, fixed at process start from CLI flags and the user config.

Authority comes only from the command line and the user-level config file. Nothing in this
module reads repository files; ``repo_config.check_repository_config`` reports (and ignores)
authority keys that a repository tries to set.
"""

from __future__ import annotations

import logging
import os
import tomllib
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Final

from pydantic import ValidationError

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode, invalid_argument_from
from ontral_boundary.contracts.records import LimitsConfig, UserConfig

from ._events import display, emit
from ._paths import canonical, is_filesystem_root, is_within, real

EXIT_USAGE_ERROR: Final = 2
"""CLI exit code for usage or input errors (docs/pack/contracts/06_CLI_REFERENCE.md)."""
MAX_ROOTS: Final = 64
MAX_CONFIG_BYTES: Final = 1024 * 1024
STATE_DIR_NAME: Final = ".boundary"
ALLOW_BROAD_HINT: Final = (
    "pass --allow-broad-root (or set [scope] allow_broad_root = true in the user config file) to approve it"
)


class BroadRootError(BoundaryError):
    """A root is the filesystem root, a drive root, the home directory or a parent of it.

    ``exit_code`` is the CLI's usage-error code; the message explains ``--allow-broad-root``.
    """

    exit_code: int = EXIT_USAGE_ERROR

    def __init__(self, given: str, reason: str) -> None:
        super().__init__(
            ErrorCode.INVALID_ARGUMENT, f"refusing broad root {display(given)} ({reason}); {ALLOW_BROAD_HINT}"
        )
        self.given = given
        self.reason = reason


@dataclass(frozen=True, slots=True)
class Mount:
    """An extra read-only mount from user authority: host ``source``, container ``target``."""

    source: Path
    target: str
    read_only: bool = True


@dataclass(frozen=True, slots=True)
class WalkLimits:
    """Bounds for walks and parsed reads; defaults match the ``[limits]`` table of the user config."""

    max_files: int = 50_000
    max_total_bytes: int = 4 * 1024**3
    max_depth: int = 64
    max_file_bytes_parsed: int = 1024 * 1024

    def __post_init__(self) -> None:
        for name in ("max_files", "max_total_bytes", "max_depth", "max_file_bytes_parsed"):
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be at least 1")

    @classmethod
    def from_config(cls, limits: LimitsConfig | None) -> WalkLimits:
        """Defaults overridden by every value the user config sets."""
        default = cls()
        if limits is None:
            return default
        return cls(
            max_files=limits.max_files or default.max_files,
            max_total_bytes=limits.max_total_bytes or default.max_total_bytes,
            max_depth=limits.max_depth or default.max_depth,
            max_file_bytes_parsed=limits.max_file_bytes_parsed or default.max_file_bytes_parsed,
        )


def _home() -> str:
    try:
        return real(str(Path.home()))
    except (OSError, RuntimeError):  # pragma: no cover - no resolvable home directory
        return ""


def _broad_reason(root: str) -> str | None:
    if is_filesystem_root(root):
        return "a filesystem or drive root"
    home = _home()
    if home and canonical(root) == home:
        return "the home directory"
    if home and is_within(home, root):
        return "a parent of the home directory"
    return None


def _resolve_root(given: str | os.PathLike[str], allow_broad: bool, what: str) -> tuple[Path, str | None]:
    text = os.fspath(given)
    if not text or "\x00" in text:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"{what} must be a non-empty path without NUL bytes")
    try:
        resolved = real(os.path.expanduser(text), strict=True)
    except (OSError, ValueError) as exc:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"{what} {display(text)} does not exist") from exc
    if not os.path.isdir(resolved):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"{what} {display(text)} is not a directory")
    reason = _broad_reason(resolved)
    if reason is not None and not allow_broad:
        raise BroadRootError(text, reason)
    return Path(resolved), reason


@dataclass(frozen=True, slots=True)
class RootScope:
    """The approved roots for the life of the process (implements ``RootScopeRef``).

    ``roots`` are real, absolute directories; relative user paths resolve against the first.
    ``state_dir`` is Boundary's state directory (default ``<first root>/.boundary``); snapshots
    may only be created below ``state_tmp``. The scope is frozen: nothing can add a root later.
    """

    roots: tuple[Path, ...]
    state_dir: Path
    mounts: tuple[Mount, ...] = ()
    allow_broad: bool = False

    @classmethod
    def from_settings(
        cls,
        roots: Sequence[str | os.PathLike[str]],
        extra_mounts: Sequence[Mount] = (),
        allow_broad: bool = False,
        *,
        state_dir: str | os.PathLike[str] | None = None,
    ) -> RootScope:
        """Resolve every root with ``realpath`` and refuse broad ones unless ``allow_broad``.

        Raises ``BoundaryError(INVALID_ARGUMENT)`` for no roots, more than 64, a missing or
        non-directory root, and ``BroadRootError`` for ``/``, a drive root, the home directory
        or one of its parents. With ``allow_broad`` such a root is accepted and a
        ``scope.broad_root_allowed`` WARNING event is logged.
        """
        if not roots:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "at least one approved root is required")
        if len(roots) > MAX_ROOTS:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"at most {MAX_ROOTS} approved roots are supported")
        resolved: list[Path] = []
        for given in roots:
            root, reason = _resolve_root(given, allow_broad, "approved root")
            if reason is not None:
                emit(logging.WARNING, "scope.broad_root_allowed", root=display(str(root)), reason=reason)
            if root not in resolved:
                resolved.append(root)
        mounts: list[Mount] = []
        for mount in extra_mounts:
            source, reason = _resolve_root(mount.source, allow_broad, "mount source")
            if reason is not None:
                emit(logging.WARNING, "scope.broad_root_allowed", root=display(str(source)), reason=reason)
            target = PurePosixPath(mount.target)
            if not target.is_absolute() or ".." in target.parts or "\x00" in mount.target:
                raise BoundaryError(
                    ErrorCode.INVALID_ARGUMENT, f"mount target {display(mount.target)} must be absolute"
                )
            mounts.append(Mount(source, str(target), mount.read_only))
        state = real(os.path.expanduser(os.fspath(state_dir))) if state_dir is not None else None
        return cls(
            roots=tuple(resolved),
            mounts=tuple(mounts),
            state_dir=Path(state) if state is not None else resolved[0] / STATE_DIR_NAME,
            allow_broad=allow_broad,
        )

    @property
    def state_tmp(self) -> Path:
        """Directory below which snapshots are created (``<state_dir>/tmp``)."""
        return self.state_dir / "tmp"

    def root_for(self, real_path: str | os.PathLike[str]) -> Path | None:
        """The approved root containing the already-real ``real_path``, or ``None``."""
        text = os.fspath(real_path)
        for root in self.roots:
            if is_within(text, str(root)):
                return root
        return None

    def contains(self, real_path: str | os.PathLike[str]) -> bool:
        """True when the already-real ``real_path`` lies inside an approved root."""
        return self.root_for(real_path) is not None

    def describe(self) -> dict[str, object]:
        """JSON-ready scope dump (roots, mounts, state directory, broad-root flag)."""
        return {
            "roots": [str(root) for root in self.roots],
            "mounts": [{"source": str(m.source), "target": m.target, "read_only": m.read_only} for m in self.mounts],
            "state_dir": str(self.state_dir),
            "allow_broad": self.allow_broad,
        }


def load_user_config(path: str | os.PathLike[str]) -> UserConfig | None:
    """Read and validate the user config file; ``None`` when it does not exist.

    The file is user authority, but it is still read with a 1 MiB cap. Invalid TOML or unknown
    keys raise ``BoundaryError(INVALID_ARGUMENT)`` without echoing values.
    """
    location = Path(path)
    try:
        with location.open("rb") as handle:
            data = handle.read(MAX_CONFIG_BYTES + 1)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "the user config file cannot be read") from exc
    if len(data) > MAX_CONFIG_BYTES:
        raise BoundaryError(ErrorCode.INPUT_TOO_LARGE, "the user config file is larger than 1 MiB")
    try:
        parsed = tomllib.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "the user config file is not valid UTF-8 TOML") from exc
    try:
        return UserConfig.model_validate(parsed)
    except ValidationError as exc:
        raise invalid_argument_from(exc, what="user config") from None


def scope_from_config(
    cli_roots: Iterable[str | os.PathLike[str]],
    config: UserConfig | None,
    *,
    allow_broad_root: bool = False,
    extra_mounts: Sequence[Mount] = (),
    state_dir: str | os.PathLike[str] | None = None,
) -> RootScope:
    """``RootScope`` from the ``--root`` flags plus ``[scope] extra_roots`` of the user config.

    ``--allow-broad-root`` or ``[scope] allow_broad_root = true`` approves broad roots. No other
    source can add a root.
    """
    scope_config = config.scope if config is not None else None
    roots = [*cli_roots, *(scope_config.extra_roots if scope_config is not None else ())]
    allow = allow_broad_root or (scope_config is not None and scope_config.allow_broad_root)
    return RootScope.from_settings(roots, extra_mounts, allow, state_dir=state_dir)


def walk_limits_from_config(config: UserConfig | None) -> WalkLimits:
    """``WalkLimits`` defaults overridden by the ``[limits]`` table of the user config."""
    return WalkLimits.from_config(config.limits if config is not None else None)
