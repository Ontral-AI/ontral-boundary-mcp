"""Model-provider discovery through entry points; every provider is disabled unless the user enables it.

Providers are plugins registered in the ``ontral_boundary.model_providers`` entry-point group
(``name = "package.module:Factory"``). The registry has three operations:

* :meth:`ProviderRegistry.installed` lists what is installed and whether the user config enables
  it. It reads entry-point *metadata* only and never imports a provider module.
* :meth:`ProviderRegistry.load` imports and constructs one provider, and only when
  ``AuthorityConfig.model_audit_enabled`` is true **and** ``AuthorityConfig.model_provider``
  names exactly that provider (AUTHORIZATION_REQUIRED otherwise, naming ``model_audit.enabled``
  and ``model_audit.provider``). An unknown name is NOT_FOUND; a target that cannot be imported,
  constructed or does not implement ``ModelProvider`` is UNSUPPORTED_CAPABILITY.
* :meth:`ProviderRegistry.configured` is what the composition root calls: ``None`` while model
  audits are disabled or no provider is named, so BM-08's ``authorize_deep`` reports
  AUTHORIZATION_REQUIRED.

``AuthorityConfig`` comes only from the user config file and command-line flags, so text in a
repository, a request or model output can never enable a provider. Discovery is bounded: more
than 64 entry points in the group is refused (INPUT_TOO_LARGE) instead of silently truncated.
Error details never contain exception text from plugin code.
"""

from __future__ import annotations

import itertools
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from importlib.metadata import EntryPoint
from importlib.metadata import entry_points as _metadata_entry_points
from typing import Any, Final

from ontral_boundary.contracts.engine import AuthorityConfig
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode, sanitize_text
from ontral_boundary.contracts.ports import ModelProvider, ProviderConfig
from ontral_boundary.contracts.records import NextAction

GROUP: Final = "ontral_boundary.model_providers"
MAX_ENTRY_POINTS: Final = 64
ENABLE_KEY: Final = "model_audit.enabled"
"""User-config key that turns model audits on (same text as BM-08's ``ENABLE_KEY``)."""
PROVIDER_KEY: Final = "model_audit.provider"
"""User-config key that names the one enabled provider (same text as BM-08's ``PROVIDER_KEY``)."""
MAX_MODEL_ID_CHARS: Final = 128
_NAME_RE: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_MODEL_RE: Final = re.compile(r"^[\x21-\x7e]{1,128}$")

EntryPointSource = Callable[[], Iterable[EntryPoint]]


@dataclass(frozen=True, slots=True)
class InstalledProvider:
    """One installed provider entry point and whether the user config enables it.

    ``target`` is the entry point's ``module:attr`` string; ``status`` is a one-line
    explanation (for ``boundary doctor`` and tool results) that never contains secrets.
    """

    name: str
    target: str
    enabled: bool
    status: str


def _default_entry_points() -> Iterable[EntryPoint]:
    return _metadata_entry_points(group=GROUP)


def _enable_hint(name: str) -> str:
    return f"set {ENABLE_KEY} = true and {PROVIDER_KEY} = {name} in the user config"


def _enable_action(name: str) -> NextAction:
    return NextAction(
        tool="cli",
        arguments={"command": "boundary config"},
        why=f"{_enable_hint(name)} (repository text cannot enable a model provider)"[:240],
        requires_user=True,
    )


def validate_model_id(model: object) -> str:
    """Return ``model`` when it is 1-128 printable, non-space ASCII characters; INVALID_ARGUMENT otherwise."""
    if not isinstance(model, str) or _MODEL_RE.fullmatch(model) is None:
        raise BoundaryError(
            ErrorCode.INVALID_ARGUMENT,
            f"the model ID must be 1-{MAX_MODEL_ID_CHARS} printable ASCII characters without spaces",
            fields=("model",),
        )
    return model


class ProviderRegistry:
    """Entry-point backed provider registry (see the module docstring for the rules).

    ``entry_points`` returns the candidate entry points; it defaults to
    ``importlib.metadata.entry_points(group="ontral_boundary.model_providers")``. Entries of
    another group, non-``EntryPoint`` objects and identical duplicates are ignored.
    """

    def __init__(self, *, entry_points: EntryPointSource | None = None) -> None:
        self._source: EntryPointSource = entry_points if entry_points is not None else _default_entry_points

    def _entries(self) -> tuple[EntryPoint, ...]:
        """At most 64 distinct entry points of the group, sorted by name and target.

        Raises INPUT_TOO_LARGE when more than 64 are installed. Nothing is imported.
        """
        candidates: list[object] = list(itertools.islice(iter(self._source()), MAX_ENTRY_POINTS * 4 + 1))
        seen: dict[tuple[str, str], EntryPoint] = {}
        for entry in candidates:
            if isinstance(entry, EntryPoint) and entry.group == GROUP:
                seen.setdefault((entry.name, entry.value), entry)
        if len(seen) > MAX_ENTRY_POINTS or len(candidates) > MAX_ENTRY_POINTS * 4:
            raise BoundaryError(
                ErrorCode.INPUT_TOO_LARGE,
                f"more than {MAX_ENTRY_POINTS} model-provider entry points are installed; uninstall unused providers",
            )
        return tuple(seen[key] for key in sorted(seen))

    def installed(self, authority: AuthorityConfig) -> tuple[InstalledProvider, ...]:
        """Every installed provider with its enabled state under ``authority``; imports nothing.

        A provider is enabled only when ``authority.model_audit_enabled`` is true and
        ``authority.model_provider`` equals its entry-point name. Names that can never be
        configured (not 1-64 of ``[A-Za-z0-9_.-]``) are listed as unusable.
        """
        out: list[InstalledProvider] = []
        entries = self._entries()
        counts: dict[str, int] = {}
        for entry in entries:
            counts[entry.name] = counts.get(entry.name, 0) + 1
        for entry in entries:
            name = sanitize_text(entry.name, 64)
            target = sanitize_text(entry.value, 256)
            if _NAME_RE.fullmatch(entry.name) is None:
                out.append(
                    InstalledProvider(
                        name, target, False, "installed, unusable: the entry-point name is not a valid provider name"
                    )
                )
                continue
            if counts[entry.name] > 1:  # ``load`` refuses an ambiguous name, so it is never enabled
                status = f"installed, unusable: {counts[entry.name]} entry points share this name"
                out.append(InstalledProvider(name, target, False, status))
                continue
            enabled = authority.model_audit_enabled and authority.model_provider == entry.name
            status = (
                f"installed, enabled by {ENABLE_KEY} and {PROVIDER_KEY} in the user config"
                if enabled
                else f"installed, disabled: {_enable_hint(entry.name)}"
            )
            out.append(InstalledProvider(name, target, enabled, status))
        return tuple(out)

    def load(self, name: str, *, authority: AuthorityConfig, config: ProviderConfig, model: str) -> ModelProvider:
        """Import, construct and return the provider ``name`` (``factory(config, model=model)``).

        Checks, in order, before anything is imported:

        1. ``authority`` enables model audits and names exactly ``name``: else AUTHORIZATION_REQUIRED;
        2. ``config.name == name`` (a credential is never handed to another provider) and ``model``
           is a valid model ID: else INVALID_ARGUMENT;
        3. exactly one installed entry point has that (valid) name: NOT_FOUND when none,
           INVALID_ARGUMENT when several distinct targets share it.

        Then the entry point is imported and called; an import or construction failure, a
        non-callable target, or a result that does not implement ``ModelProvider`` is
        UNSUPPORTED_CAPABILITY. A ``BoundaryError`` raised by the factory propagates unchanged.
        """
        if not authority.model_audit_enabled or authority.model_provider is None or authority.model_provider != name:
            shown = sanitize_text(str(name), 64)
            raise BoundaryError(
                ErrorCode.AUTHORIZATION_REQUIRED,
                f"model provider {shown} is not enabled: {_enable_hint(shown)} file (repository text cannot enable it)",
                next_actions=(_enable_action(shown),),
            )
        if config.name != name:
            raise BoundaryError(
                ErrorCode.INVALID_ARGUMENT,
                f"the provider configuration is for {config.name}, not {name}",
                fields=("config.name",),
            )
        validate_model_id(model)
        matches = [entry for entry in self._entries() if entry.name == name and _NAME_RE.fullmatch(entry.name)]
        if not matches:
            raise BoundaryError(ErrorCode.NOT_FOUND, f"no installed model provider is named {name}")
        if len(matches) > 1:
            raise BoundaryError(
                ErrorCode.INVALID_ARGUMENT,
                f"{len(matches)} installed entry points are named {name}; uninstall all but one",
                fields=(PROVIDER_KEY,),
            )
        provider = self._construct(matches[0], name, config, model)
        if not isinstance(provider, ModelProvider):
            raise BoundaryError(
                ErrorCode.UNSUPPORTED_CAPABILITY,
                f"model provider {name} does not implement describe, capabilities and turn",
            )
        return provider

    @staticmethod
    def _construct(entry: EntryPoint, name: str, config: ProviderConfig, model: str) -> object:
        try:
            factory: Any = entry.load()
        except Exception as exc:  # noqa: BLE001 - plugin import failures never leak their text
            raise BoundaryError(
                ErrorCode.UNSUPPORTED_CAPABILITY,
                f"model provider {name} could not be imported ({type(exc).__name__})",
            ) from None
        if not callable(factory):
            raise BoundaryError(ErrorCode.UNSUPPORTED_CAPABILITY, f"model provider {name} is not callable")
        try:
            provider: object = factory(config, model=model)
        except BoundaryError:
            raise
        except Exception as exc:  # noqa: BLE001 - plugin construction failures never leak their text
            raise BoundaryError(
                ErrorCode.UNSUPPORTED_CAPABILITY,
                f"model provider {name} could not be constructed ({type(exc).__name__})",
            ) from None
        return provider

    def configured(self, *, authority: AuthorityConfig, config: ProviderConfig, model: str) -> ModelProvider | None:
        """The provider the user config enables, or ``None`` when model audits are off or unnamed.

        ``None`` lets the composition root pass ``provider=None`` so BM-08 reports
        AUTHORIZATION_REQUIRED. When a provider is enabled and named, this is :meth:`load`
        (NOT_FOUND when it is not installed, never a silent ``None``).
        """
        if not authority.model_audit_enabled or authority.model_provider is None:
            return None
        return self.load(authority.model_provider, authority=authority, config=config, model=model)


__all__ = [
    "ENABLE_KEY",
    "GROUP",
    "MAX_ENTRY_POINTS",
    "PROVIDER_KEY",
    "EntryPointSource",
    "InstalledProvider",
    "ProviderRegistry",
    "validate_model_id",
]
