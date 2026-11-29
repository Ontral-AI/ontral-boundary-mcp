# Contracts

Frozen by BM-00 at `CONTRACTS_READY`. Every module builds against these and nothing else.

| Document | Content |
| --- | --- |
| [01 — Domain model](01_DOMAIN_MODEL.md) | IDs, verdicts, evidence levels, outcomes, finding taxonomy, overall statements, diff decisions |
| [02 — EngineAPI](02_ENGINE_API.md) | The protocol all surfaces call; mapping to tools and CLI |
| [03 — Error model](03_ERROR_MODEL.md) | 18 error codes with retryability and next actions (generated from the catalog) |
| [04 — Adapter and backend interfaces](04_ADAPTER_INTERFACES.md) | Adapter, backend, strategy, confirmer, exporter and provider protocols with capability flags |
| [05 — Identity and canonicalization](05_IDENTITY_AND_CANONICALIZATION.md) | Canonical JSON, environment and spec identity, content IDs, handles |
| [06 — CLI reference](06_CLI_REFERENCE.md) | Every `boundary` command (generated) |
| [error_codes.json](error_codes.json), [cli.json](cli.json) | Machine-readable sources used by QA |

Public JSON Schemas live in [schemas/](../schemas/README.md); MCP tool, resource and prompt catalogs in [mcp/](../mcp/TOOL_CATALOG.md).

## Change process after freezing

1. A module files an owner-change request with the failing use case.
2. The reviewer session approves or rejects; BM-00's owner makes the change.
3. Additive optional fields bump the schema minor version; anything else creates a new major schema version with a migration note.
4. CI regenerates schemas from models and fails on drift.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
