"""Entry-point targets for the AUDIT-PROVIDER-001 registry tests (imported only by ``EntryPoint.load``).

* ``TestProvider(config, *, model)`` is a minimal scripted ``ModelProvider`` that records every
  construction in ``CONSTRUCTED`` so a test can prove the registry built it (or did not).
* ``NotAProvider`` constructs fine but lacks the ``ModelProvider`` methods.
* ``exploding_factory`` raises an exception whose text looks like a credential, so a test can
  prove the registry never echoes plugin exception text.
* ``NOT_CALLABLE`` is a target that cannot be called.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final

from ontral_boundary.contracts.ports import (
    Message,
    ModelParams,
    ModelTurn,
    ProviderCapabilities,
    ProviderConfig,
    ProviderIdentity,
    ToolSpec,
    TurnLimits,
    Usage,
)

CONSTRUCTED: list[tuple[str, str]] = []
"""``(config.name, model)`` of every ``TestProvider`` built in this process."""
EXPLODING_TEXT: Final = "factory failed with sk-bm09-plugin-secret-0000"
NOT_CALLABLE: Final = 42


class TestProvider:
    """Scripted provider: every turn answers ``"scripted"`` with 3 input and 2 output tokens."""

    __test__ = False  # not a pytest test class

    def __init__(self, config: ProviderConfig, *, model: str) -> None:
        self.config = config
        self.model = model
        self.turns = 0
        CONSTRUCTED.append((config.name, model))

    def describe(self) -> ProviderIdentity:
        return ProviderIdentity(provider=self.config.name, model_id=self.model, parameters={"scripted": True})

    def capabilities(self) -> ProviderCapabilities:
        return ProviderCapabilities(supports_tools=True, reports_usage=True)

    def turn(
        self, messages: Sequence[Message], tools: Sequence[ToolSpec], params: ModelParams, limits: TurnLimits
    ) -> ModelTurn:
        self.turns += 1
        return ModelTurn(content="scripted", usage=Usage(input_tokens=3, output_tokens=2))


class NotAProvider:
    """Accepts the factory signature but implements none of ``describe``/``capabilities``/``turn``."""

    def __init__(self, config: ProviderConfig, *, model: str) -> None:
        self.config = config
        self.model = model


def exploding_factory(config: ProviderConfig, *, model: str) -> TestProvider:
    """A factory that always fails with credential-looking exception text."""
    raise RuntimeError(EXPLODING_TEXT)
