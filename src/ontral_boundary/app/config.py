"""User configuration: the only source of authority besides command-line flags.

Authority (approved roots, budget ceilings, build network, model use, approval channels, signing
keys) comes from two places only:

* the user config file ``<config dir>/config.toml``, where ``<config dir>`` is
  ``<user config dir>/ontral-boundary`` (BM-02's ``default_key_dir``) or the ``--config-dir`` flag;
* command-line flags (``--root``, ``--allow-broad-root``, ``--state-dir``, ``--offline``).

Repository files named ``boundary.toml`` or ``.boundary/config.toml`` are never read for
authority: :func:`repository_config_warnings` lists the keys they try to set (through BM-01's
``check_repository_config``) so the surface can warn, and nothing else happens with them.

The execution backend's probe and canary pins (BM-05 ``BackendConfig.probe_image``,
``probe_provenance``, ``canary_image``, ``canary_provenance``, ``canary_port``) have no field in
BM-00's ``UserConfig`` yet. Until they do (owner-change request OCR-BM15-1 to BM-00), they are
read from a second user-level file in the same directory, ``<config dir>/backend.toml``, with
the closed tables ``[probe]`` and ``[canary]``. That file is user authority too; it is never read
from a repository, an environment, a spec or a tool argument (OCR-BM05-14).

The ``[remote]`` table of ``config.toml`` is kept raw (:attr:`EffectiveConfig.remote`) and is not
passed through ``UserConfig`` validation: ``UserConfig.remote`` cannot hold the nested
``[remote.principals.<sub>]`` tables (OCR-BM16-3, deferred by BM-00), so the transport plugin
validates the whole table, and only when ``boundary mcp serve`` is asked for it. It comes from the
user config file only, never from a repository (CONFIG-AUTHORITY-001).

Failure behavior: an unreadable, oversized, non-TOML or schema-invalid file raises
:class:`ConfigError` (``INVALID_ARGUMENT``) naming the offending keys and the schema message,
never their values. Nothing is partly applied.
"""

from __future__ import annotations

import os
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Any, Final, Literal

from pydantic import Field, StringConstraints, ValidationError

from ontral_boundary.contracts._base import FrozenModel
from ontral_boundary.contracts.engine import AuthorityConfig
from ontral_boundary.contracts.enums import ApprovalChannel, AuditMode
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode, invalid_argument_from
from ontral_boundary.contracts.records import Budget, UserConfig

CONFIG_FILE_NAME: Final = "config.toml"
BACKEND_FILE_NAME: Final = "backend.toml"
MAX_CONFIG_BYTES: Final = 1024 * 1024
REPOSITORY_CONFIG_NAMES: Final = ("boundary.toml", ".boundary/config.toml")
PinnedImage = Annotated[
    str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9._/:-]{0,254}@sha256:[0-9a-f]{64}$", max_length=330)
]
Provenance = Annotated[str, StringConstraints(min_length=1, max_length=280)]


class ConfigError(BoundaryError):
    """Invalid user configuration (exit code 2). The message names keys, never values."""

    def __init__(self, message: str, *, fields: Sequence[str] = ()) -> None:
        super().__init__(ErrorCode.INVALID_ARGUMENT, message, fields=list(fields))


class ProbePin(FrozenModel):
    """``[probe]`` of ``backend.toml``: the owner-provided image for in-namespace reachability probes."""

    image: PinnedImage
    provenance: Provenance


class CanaryPin(FrozenModel):
    """``[canary]`` of ``backend.toml``: the owner-provided sealed outside canary."""

    image: PinnedImage
    provenance: Provenance
    port: Annotated[int, Field(ge=1, le=65535)] | None = None


class BackendPins(FrozenModel):
    """The closed schema of ``backend.toml`` (interim home of BM-05's probe and canary pins)."""

    schema_version: Literal["boundary.backend.v1"] = "boundary.backend.v1"
    probe: ProbePin | None = None
    canary: CanaryPin | None = None


@dataclass(frozen=True)
class EffectiveConfig:
    """What the composition root applies: user config, backend pins and the derived authority.

    ``warnings`` are human-readable notes (never values) for the surface to print, for example the
    repository config keys that were ignored.
    """

    config_dir: Path
    config_path: Path
    user: UserConfig | None
    pins: BackendPins
    authority: AuthorityConfig
    warnings: tuple[str, ...] = ()
    remote: Mapping[str, Any] | None = None
    """The raw ``[remote]`` table of the user config file (validated by the transport plugin only)."""

    def dump(self) -> dict[str, object]:
        """JSON-ready effective configuration (no secrets: provider keys are env var *names*).

        Of ``[remote]`` only the top-level key names are shown (never subjects or values).
        """
        return {
            "config_path": str(self.config_path),
            "config_present": self.user is not None,
            "user_config": None if self.user is None else self.user.model_dump(mode="json", exclude_none=True),
            "backend_pins": self.pins.model_dump(mode="json", exclude_none=True),
            "authority": self.authority.model_dump(mode="json"),
            "remote_keys": None if self.remote is None else sorted(str(key) for key in self.remote),
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class Flags:
    """Authority-bearing command-line flags (``--offline``; roots are handled by the scope)."""

    offline: bool = False
    extra_warnings: tuple[str, ...] = field(default=())


def default_config_dir() -> Path:
    """``<user config dir>/ontral-boundary`` (the same directory BM-02 keeps the store key in)."""
    from ontral_boundary.store.mac import default_key_dir  # noqa: PLC0415 - keep --help imports light

    return default_key_dir()


def resolve_config_dir(flag: str | os.PathLike[str] | None) -> Path:
    """The ``--config-dir`` flag (``~`` expanded, made absolute) or :func:`default_config_dir`."""
    if flag is None:
        return default_config_dir()
    return Path(os.path.abspath(os.path.expanduser(os.fspath(flag))))


def _read_toml(path: Path, what: str) -> dict[str, object] | None:
    """Parse ``path`` (at most 1 MiB, UTF-8 TOML); ``None`` when it does not exist."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ConfigError(f"{what} cannot be read") from exc
    if path.is_symlink() or not path.is_file():
        raise ConfigError(f"{what} is not a regular file")
    if info.st_size > MAX_CONFIG_BYTES:
        raise ConfigError(f"{what} is larger than 1 MiB")
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_CONFIG_BYTES + 1)
    except OSError as exc:
        raise ConfigError(f"{what} cannot be read") from exc
    if len(data) > MAX_CONFIG_BYTES:
        raise ConfigError(f"{what} is larger than 1 MiB")
    try:
        return tomllib.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"{what} is not valid UTF-8 TOML") from exc


def _validated(model: type[FrozenModel], data: Mapping[str, object], what: str) -> FrozenModel:
    try:
        return model.model_validate(dict(data))
    except ValidationError as exc:
        error = invalid_argument_from(exc, what=what)
        raise ConfigError(error.detail, fields=error.fields) from None


def _split_remote(data: dict[str, object]) -> tuple[dict[str, object], Mapping[str, Any] | None]:
    """``data`` without ``remote``, and the raw ``[remote]`` table (``ConfigError`` when not a table)."""
    if "remote" not in data:
        return data, None
    rest = dict(data)
    raw = rest.pop("remote")
    if not isinstance(raw, dict):
        raise ConfigError("[remote] must be a table", fields=["remote"])
    return rest, raw


def load_user_config(path: Path) -> tuple[UserConfig | None, Mapping[str, Any] | None]:
    """The validated ``UserConfig`` at ``path`` and its raw ``[remote]`` table (``(None, None)`` when absent).

    ``[remote]`` is split off before validation (see the module docstring). Raises
    :class:`ConfigError` for an unreadable, oversized, non-TOML or schema-invalid file; the message
    lists the offending keys and the schema message (``schemas/user_config.schema.json`` is
    generated from the same model).
    """
    data = _read_toml(path, "the user config file")
    if data is None:
        return None, None
    rest, remote = _split_remote(data)
    validated = _validated(UserConfig, rest, "user config")
    assert isinstance(validated, UserConfig)  # noqa: S101 - narrowing for mypy
    return validated, remote


def load_user_config_file(path: Path) -> UserConfig | None:
    """The validated ``UserConfig`` at ``path``, or ``None`` when the file does not exist.

    Same rules as :func:`load_user_config`; the raw ``[remote]`` table is not part of the result.
    """
    return load_user_config(path)[0]


def load_backend_pins(path: Path) -> BackendPins:
    """The validated ``backend.toml`` at ``path`` (empty pins when absent); raises :class:`ConfigError`."""
    data = _read_toml(path, "the backend pin file")
    if data is None:
        return BackendPins()
    validated = _validated(BackendPins, data, "backend pins")
    assert isinstance(validated, BackendPins)  # noqa: S101 - narrowing for mypy
    return validated


def authority_from(config: UserConfig | None, flags: Flags) -> AuthorityConfig:
    """``AuthorityConfig`` from the user config and the flags only (never from repository text).

    Defaults when a key is absent: build network ``allow`` (``deny`` when ``--offline``), the
    mode defaults of BM-08 (no override), no ceiling override, model audits disabled, both human
    approval channels, concurrency 2.
    """
    budgets: dict[AuditMode, Budget] = {}
    ceiling = Budget()
    build_network: Literal["allow", "deny"] = "allow"
    concurrency = 2
    channels: tuple[ApprovalChannel, ...] = (ApprovalChannel.MCP_ELICITATION, ApprovalChannel.CLI_TTY)
    model_enabled = False
    provider: str | None = None
    consent: Literal["per_audit", "waived"] = "per_audit"
    if config is not None:
        if config.budgets is not None:
            budgets = {
                mode: budget
                for mode, budget in (
                    (AuditMode.QUICK, config.budgets.quick),
                    (AuditMode.STANDARD, config.budgets.standard),
                    (AuditMode.DEEP, config.budgets.deep),
                )
                if budget is not None
            }
            if config.budgets.max is not None:
                ceiling = config.budgets.max
        if config.execution is not None:
            if config.execution.build_network is not None:
                build_network = config.execution.build_network
            if config.execution.max_concurrency is not None:
                concurrency = config.execution.max_concurrency
        if config.approval is not None:
            channels = tuple(dict.fromkeys(config.approval.channels))
        if config.model_audit is not None:
            model_enabled = config.model_audit.enabled and config.model_audit.provider is not None
            provider = config.model_audit.provider if model_enabled else None
            if config.model_audit.require_consent is not None:
                consent = config.model_audit.require_consent
    if flags.offline:
        build_network = "deny"
    return AuthorityConfig(
        offline=flags.offline,
        build_network=build_network,
        budget_defaults=budgets,
        budget_ceiling=ceiling,
        model_audit_enabled=model_enabled,
        model_provider=provider,
        model_consent=consent,
        approval_channels=channels,
        max_concurrency=concurrency,
    )


def load_effective_config(config_dir: Path, flags: Flags | None = None) -> EffectiveConfig:
    """Load ``config.toml`` and ``backend.toml`` from ``config_dir`` and derive the authority.

    Raises :class:`ConfigError` (exit 2, no partial startup) when either file is invalid.
    """
    given = flags or Flags()
    config_path = config_dir / CONFIG_FILE_NAME
    user, remote = load_user_config(config_path)
    pins = load_backend_pins(config_dir / BACKEND_FILE_NAME)
    return EffectiveConfig(
        config_dir=config_dir,
        config_path=config_path,
        user=user,
        pins=pins,
        authority=authority_from(user, given),
        warnings=tuple(given.extra_warnings),
        remote=remote,
    )


def repository_config_warnings(environment_root: Path, scope: object) -> tuple[str, ...]:
    """Warnings for every key that repository config files under ``environment_root`` try to set.

    Uses BM-01's ``check_repository_config`` (which also logs each key). The files are never
    applied; each warning names the file kind and the dotted key, never a value. ``scope`` is the
    session's BM-01 ``RootScope``; a root outside it yields no warnings (inspection refuses it).
    """
    from ontral_boundary.workspace.repo_config import check_repository_config  # noqa: PLC0415
    from ontral_boundary.workspace.safepath import SafePath  # noqa: PLC0415

    try:
        root = SafePath.resolve(scope, str(environment_root))  # type: ignore[arg-type]
    except BoundaryError:
        return ()
    keys = check_repository_config(root)
    return tuple(
        f"repository config key ignored (authority comes only from user config and flags): {key}" for key in keys
    )


__all__ = [
    "BACKEND_FILE_NAME",
    "CONFIG_FILE_NAME",
    "REPOSITORY_CONFIG_NAMES",
    "BackendPins",
    "CanaryPin",
    "ConfigError",
    "EffectiveConfig",
    "Flags",
    "ProbePin",
    "authority_from",
    "default_config_dir",
    "load_backend_pins",
    "load_effective_config",
    "load_user_config",
    "load_user_config_file",
    "repository_config_warnings",
    "resolve_config_dir",
]
