# Release gates

The gate set was chosen from the candidates in the task prompt; the authoritative, generated list with direct cases and profiles is the [gate catalog](../validation/01_GATE_CATALOG.md). 18 gates in total.

| Gate | Kind | Inherits | Purpose | Direct cases |
| --- | --- | --- | --- | ---: |
| `CONTRACTS_READY` | engineering | — | Contracts frozen | 12 |
| `CORE_ENGINE_READY` | engineering | CONTRACTS_READY | Scope, store, spec | 36 |
| `REFERENCE_ADAPTER_READY` | engineering | CORE_ENGINE_READY | Harbor adapter, Docker backend, inspection | 38 |
| `AUDIT_ENGINE_READY` | engineering | REFERENCE_ADAPTER_READY | Oracle, reward channel, audit lifecycle | 30 |
| `REWARD_AUDIT_READY` | engineering | AUDIT_ENGINE_READY | Deterministic integrity strategies | 16 |
| `CONFORMANCE_READY` | engineering | AUDIT_ENGINE_READY | Runtime conformance checks | 13 |
| `CONFIRMATION_READY` | engineering | REWARD_AUDIT_READY, CONFORMANCE_READY | Confirmation and witnesses | 13 |
| `EVIDENCE_READY` | engineering | CONFIRMATION_READY | Evidence format and reports | 13 |
| `DIFF_READY` | engineering | REFERENCE_ADAPTER_READY | BoundaryDiff | 12 |
| `MCP_SERVER_READY` | engineering | CONTRACTS_READY | MCP server on the EngineAPI | 28 |
| `REFERENCE_DEMO_READY` | engineering | EVIDENCE_READY, DIFF_READY, MCP_SERVER_READY | End-to-end demo and benchmark | 27 |
| `MODEL_AUDIT_READY` | engineering | REWARD_AUDIT_READY | Deep mode with a real provider (optional for v0.1) | 1 |
| `MCP_CLIENT_COMPAT_READY` | engineering | MCP_SERVER_READY | Real hosts tested and documented | 4 |
| `OSS_BETA_READY` | engineering | REFERENCE_DEMO_READY, MCP_CLIENT_COMPAT_READY | **v0.1.0** | 8 |
| `REGISTRY_READY` | engineering | OSS_BETA_READY | Registry metadata valid | 1 |
| `REMOTE_MODE_READY` | engineering | MCP_SERVER_READY | Remote mode (v0.3) | 12 |
| `REALITY_TEST_VALIDATED` | external | OSS_BETA_READY | 30-day reality test by an outside evaluator | 1 |
| `EXTERNAL_PRODUCER_VALIDATED` | external | REALITY_TEST_VALIDATED | External producer on unseen tasks | 1 |

Rules: a case counts only as PASS under its declared evidence profile on the same commit; inherited gates must hold; no external gate is inferred from tests; no user, customer or adoption claim is made from engineering gates.

Security rules for releases: `OSS_BETA_READY` includes an SDK advisory assessment for the exact `mcp` version in `uv.lock` (REL-SECURITY-001). `REMOTE_MODE_READY` is never granted because HTTP requests work: every BM-16 authorization case (wrong or missing audience, wrong issuer, expired or not-yet-valid tokens, missing scope, cross-principal handles, no passthrough, and the end-to-end valid-token and wrong-resource checks) must pass on the resolved SDK version. An unresolved authorization failure blocks remote release; keeping remote mode disabled is the accepted fail-closed outcome, and v0.1.0 (stdio only) does not depend on it.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
