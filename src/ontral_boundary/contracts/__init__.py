"""Shared contracts of Ontral Boundary MCP (owned by BM-00, frozen at ``CONTRACTS_READY``).

Import from the submodules, for example ``from ontral_boundary.contracts.errors import
BoundaryError``. This package module imports nothing so that importing it stays cheap, and
``contracts.fakes`` (test doubles) is never imported implicitly.

Submodules: ``enums``, ``ids``, ``canonical``, ``records``, ``errors``, ``engine``, ``ports``,
``verdicts``, ``redaction``, ``consent``, ``probes``, ``paths``, ``schemas`` (schema generation) and
``fakes`` (tests only).
"""

__all__: list[str] = []
