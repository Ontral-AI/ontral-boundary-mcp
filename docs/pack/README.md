# Ontral Boundary MCP — architecture and build pack

Generated 7 October 2026. Target protocol: MCP 2026-07-28. This pack designs a new open-source product; it is not Boundary V5 and does not modify the V4 pack.

> **Ontral Boundary MCP is an open-source, local-first environment-integrity server that lets AI coding agents audit an agentic RL or evaluation environment, distinguish target reward from independently checked task success, confirm environment defects on fresh state, verify selected isolation assumptions, determine what evidence a change invalidates, and produce portable evidence about the exact version tested.**

| | |
| --- | --- |
| Primary user | RL and agent-environment engineers in Claude Code, Codex or other MCP hosts |
| Install | `uvx ontral-boundary-mcp` (PyPI), then `claude mcp add boundary -- uvx ontral-boundary-mcp` |
| Language and SDK | Python 3.11+, official MCP Python SDK 2.x (`mcp>=2.3,<3`) |
| First environment format | Harbor task directories (Terminal-Bench 2) |
| Execution | Docker CLI backend; network denied by default; no untrusted code on the host |
| MCP surface | 12 tools, 12 resource templates, 4 prompts, 18 error codes |
| Modules | 19 (three files each), 266 acceptance cases (126 negative, 111 positive, 29 control) |
| Gates | 18; v0.1.0 = `OSS_BETA_READY` |
| Build profile | 3 builders + 1 reviewer + 1 integrator; no custom supervisor |

## Layout

| Folder | Content |
| --- | --- |
| [architecture/](architecture/01_PRODUCT_ARCHITECTURE.md) | Product architecture and the fifteen required architecture documents plus operational qualities |
| [product/](product/01_WHY_BOUNDARY_MCP_EXISTS.md) | Why it exists, OSS strategy, ecosystem, future platform hypotheses, kill criteria, metrics and reality test |
| [research/](research/01_MCP_2026_TECHNICAL_BASELINE.md) | MCP 2026 baseline, environment formats, input synthesis |
| [contracts/](contracts/README.md) | Domain model, EngineAPI, error model, adapter interfaces, identity, CLI reference |
| [mcp/](mcp/TOOL_CATALOG.md) | Tool, resource and prompt catalogs (Markdown and JSON), client compatibility, tool-selection evaluation |
| [modules/](modules/README.md) | 19 modules: architecture, standalone build prompt, acceptance |
| [orchestration/](orchestration/README.md) | Operating model, supervisor decision, critical path, five- and ten-session plans, role prompts |
| [validation/](validation/DOCUMENTATION_QA_REPORT.md) | Gate catalog, self-critique reviews, traceability, prompt manifest, QA report, package manifest |
| [examples/](examples/README.md) | Reservation Lab design and expectations, demo transcript, benchmark design, schema-valid examples |
| [schemas/](schemas/README.md) | Public JSON Schemas and per-tool schemas |
| [templates/](templates/repo/README.md) | Repository doc drafts, pyproject, user config, MCP config, CI sketch, module and report templates |
| [migration/](migration/V4_TO_MCP_MAP.md) | V4 to MCP module map and concept carryover |
| [release/](release/V0_1_0_SCOPE.md) | v0.1.0 scope, roadmap, gates, registry distribution, quality bar, license |

Key decisions: [DECISION_REGISTER.md](DECISION_REGISTER.md). Summary for decision-makers: [ONTRAL_BOUNDARY_MCP_FINAL_REPORT.md](ONTRAL_BOUNDARY_MCP_FINAL_REPORT.md).

---

[Pack overview](README.md) · [Start here](START_HERE.md) · [All files](FILE_INDEX.md)
