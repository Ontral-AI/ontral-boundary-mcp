"""BM-09: optional model-provider plugins for deep-mode audits (disabled by default).

* :mod:`.registry` discovers providers through the ``ontral_boundary.model_providers``
  entry-point group. Listing reads entry-point metadata only; a provider module is imported
  only by ``ProviderRegistry.load`` after the user config (``AuthorityConfig``) enabled model
  audits and named that provider. Repository text can never enable a provider.
* :mod:`.openai_compatible` talks to OpenAI-compatible chat-completions endpoints with the
  standard library only.
* :mod:`.anthropic_provider` uses the ``anthropic`` SDK, imported lazily when the provider is
  constructed (``providers-anthropic`` extra).

This package imports nothing at import time; import from the submodules. No module here
imports a vendor SDK at import time.
"""

__all__: list[str] = []
