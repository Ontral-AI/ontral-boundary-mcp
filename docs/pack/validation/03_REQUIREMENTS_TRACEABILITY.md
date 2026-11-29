# Requirements traceability

Where each requirement of the task brief is satisfied in this pack.

| Brief requirement | Where |
| --- | --- |
| Research current MCP from primary sources | [research/01](../research/01_MCP_2026_TECHNICAL_BASELINE.md) |
| Why install instead of asking Claude or Codex | [product/01](../product/01_WHY_BOUNDARY_MCP_EXISTS.md) |
| Core definition, UX, primary user | [architecture/01](../architecture/01_PRODUCT_ARCHITECTURE.md), [product/01](../product/01_WHY_BOUNDARY_MCP_EXISTS.md) |
| MCP is the interface, not the engine | [architecture/01](../architecture/01_PRODUCT_ARCHITECTURE.md), [architecture/04](../architecture/04_CORE_ENGINE.md), [contracts/02](../contracts/02_ENGINE_API.md) |
| Workflows A to I | [architecture/01](../architecture/01_PRODUCT_ARCHITECTURE.md) workflow table; modules BM-03 to BM-13 |
| Tool surface with full contracts | [mcp/TOOL_CATALOG](../mcp/TOOL_CATALOG.md), [schemas/tools](../schemas/README.md) |
| Anti-misuse result fields | [architecture/05](../architecture/05_MCP_INTERFACE.md) result shape; catalog `limits`, `next_actions` |
| Resources, prompts | [mcp/RESOURCE_CATALOG](../mcp/RESOURCE_CATALOG.md), [mcp/PROMPT_CATALOG](../mcp/PROMPT_CATALOG.md) |
| Long-running audits, Tasks and fallback | [architecture/05](../architecture/05_MCP_INTERFACE.md), BM-14 |
| Stateless model with explicit IDs | [contracts/01](../contracts/01_DOMAIN_MODEL.md), BM-02, BM-14 |
| Local-first; remote mode with standard authorization | [architecture/16](../architecture/16_OPERATIONAL_QUALITIES.md), BM-16 |
| Security, filesystem, execution, network safety | [architecture/03](../architecture/03_TRUST_MODEL.md), [architecture/13](../architecture/13_EXECUTION_AND_ISOLATION.md), [architecture/14](../architecture/14_SECURITY.md) |
| Optional pluggable model use with provenance | BM-09, [architecture/07](../architecture/07_AUDIT_ENGINE.md) |
| Independent task outcome, NO_INDEPENDENT_ORACLE | [architecture/08](../architecture/08_ORACLE_AND_REWARD.md), BM-07 |
| One first-class adapter plus adapter interface | [research/02](../research/02_ENVIRONMENT_FORMATS.md), [architecture/06](../architecture/06_ENVIRONMENT_ADAPTERS.md), [contracts/04](../contracts/04_ADAPTER_INTERFACES.md) |
| Finding taxonomy, evidence levels | [contracts/01](../contracts/01_DOMAIN_MODEL.md), [architecture/09](../architecture/09_CONFIRMATION.md) |
| Audit modes by capability and budget; budgets; cancellation; reproducibility | [architecture/07](../architecture/07_AUDIT_ENGINE.md), BM-08 |
| Witness schema, evidence format, signatures | [architecture/10](../architecture/10_WITNESS_AND_EVIDENCE.md), [schemas](../schemas/README.md) |
| Conservative BoundaryDiff | [architecture/11](../architecture/11_BOUNDARY_DIFF.md), BM-12 |
| OSS UX, CLI, offline mode | [templates/repo/README](../templates/repo/README.md), [contracts/06](../contracts/06_CLI_REFERENCE.md) |
| Client compatibility | [mcp/CLIENT_COMPATIBILITY](../mcp/CLIENT_COMPATIBILITY.md) |
| Registry distribution (not published) | [release/REGISTRY_DISTRIBUTION](../release/REGISTRY_DISTRIBUTION.md), [release/server.json](../release/server.json) |
| Open-source strategy, star test | [product/02](../product/02_OPEN_SOURCE_STRATEGY.md) |
| Flagship demo; benchmark | [examples/reservation-lab](../examples/reservation-lab/LAB_DESIGN.md), [benchmark](../examples/benchmark/BENCHMARK_DESIGN.md), BM-17 |
| Ecosystem positioning | [product/03](../product/03_ECOSYSTEM_POSITIONING.md) |
| Module set (12 to 20) and V4 map | [modules](../modules/README.md), [migration](../migration/V4_TO_MCP_MAP.md) |
| Three files per module with required sections | `modules/*/`; checked by QA |
| 180 to 300 meaningful cases including the named examples | [gate catalog](01_GATE_CATALOG.md); checked by QA |
| Language and SDK decision | [architecture/02](../architecture/02_LANGUAGE_AND_SDK_DECISION.md) |
| Dependency discipline, storage, performance, errors, observability, privacy, license | [architecture/16](../architecture/16_OPERATIONAL_QUALITIES.md), [architecture/12](../architecture/12_STORAGE.md), [contracts/03](../contracts/03_ERROR_MODEL.md), [release/LICENSE_DECISION](../release/LICENSE_DECISION.md) |
| Repository docs | [templates/repo](../templates/repo/README.md) |
| Five-session, ten-session, supervisor decision | [orchestration](../orchestration/README.md) |
| Release gates, v0.1.0 scope, roadmap, quality bar | [release](../release/V0_1_0_SCOPE.md) |
| Agent experience, tool discovery, prompt-injection resistance, human authority, no "safe" claims, scientific discipline | [architecture/05](../architecture/05_MCP_INTERFACE.md), [mcp/TOOL_SELECTION_EVAL](../mcp/TOOL_SELECTION_EVAL.md), [architecture/03](../architecture/03_TRUST_MODEL.md), common worker rules |
| Future platform, metrics, reality test, kill criteria | [product/04](../product/04_FUTURE_PLATFORM_BOUNDARY.md), [product/06](../product/06_SUCCESS_METRICS_AND_REALITY_TEST.md), [product/05](../product/05_KILL_CRITERIA.md) |
| Five self-critique reviews | [02_SELF_CRITIQUE_REVIEWS](02_SELF_CRITIQUE_REVIEWS.md) |
| Documentation QA | [DOCUMENTATION_QA_REPORT](DOCUMENTATION_QA_REPORT.md) |
| Final report | [ONTRAL_BOUNDARY_MCP_FINAL_REPORT](../ONTRAL_BOUNDARY_MCP_FINAL_REPORT.md) |

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
