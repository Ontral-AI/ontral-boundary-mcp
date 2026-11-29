# Ontral Boundary MCP — final report

Architecture and build pack generated 7 October 2026. No product code was implemented; nothing was published. The supplied V4 pack was not modified.

## 1. One-sentence product definition

Ontral Boundary MCP is an open-source, local-first environment-integrity server that lets AI coding agents audit an agentic RL or evaluation environment, distinguish target reward from independently checked task success, confirm environment defects on fresh state, verify selected isolation assumptions, determine what evidence a change invalidates, and produce portable evidence about the exact version tested.

## 2. Why MCP is the right interface

The primary user already works inside an MCP host (Claude Code, Codex or similar). MCP lets that agent run Boundary's audit protocol instead of improvising one: tool descriptions steer selection, structured results carry permitted next actions and scoped limits, resources give depth without flooding context, and multi round-trip requests let the human approve requirements inside the host. MCP is only the interface: the same engine serves the CLI and the Python API, so Boundary is useful without MCP and testable without a host.

## 3. Why a generic coding agent is insufficient

A generic agent with a shell judges the task by its own reading, conflates "tests pass" with "task solved", runs once on whatever state exists, reports suspicions as facts, has no systematic shortcut search, no runtime isolation checks, no identity for what it tested, no change-scoped revalidation and no verifiable artifact, and lets UNKNOWN drift into PASS. Boundary supplies human-approved requirements, independent oracles, fresh-state repeated runs with controls, evidence levels with confirmation rules, marker-based isolation checks, version binding, conservative diffs and portable evidence. Whether this beats the baseline in practice is to be measured by an outside evaluator in the 30-day reality test; kill criterion K1 applies if it does not.

## 4. Primary user

RL and agent-environment engineers working in Claude Code, Codex or another MCP-capable coding agent in a local terminal and IDE workflow. Secondary: evaluation, post-training infrastructure, environment-vendor QA, benchmark maintainers, agent-framework developers and researchers.

## 5. Exact v0.1 workflow

`boundary_inspect` → `boundary_spec_validate` (or `boundary_spec_draft` and human approval via `boundary_spec_approve`) → `boundary_audit` (quick, then standard) → automatic fresh-state confirmation in standard mode (`boundary_confirm` for remaining suspicions) → witness → `boundary_evidence` → scoped summary. After a change: `boundary_diff` → targeted re-audit. Equivalent CLI: `boundary inspect`, `boundary spec approve`, `boundary audit`, `boundary confirm`, `boundary evidence build`, `boundary diff`.

## 6. Final MCP tool count

12 tools: `boundary_inspect`, `boundary_spec_draft`, `boundary_spec_validate`, `boundary_spec_approve`, `boundary_audit`, `boundary_status`, `boundary_cancel`, `boundary_confirm`, `boundary_diff`, `boundary_evidence`, `boundary_verify`, `boundary_get`; plus 12 resource templates and 4 prompts.

## 7. Final module count

19 modules (BM-00 to BM-18), each with ARCHITECTURE, standalone BUILD_PROMPT and ACCEPTANCE files.

## 8. Acceptance-case count

266 cases (126 negative, 111 positive, 29 control), including all twelve cases named in the brief, routed to 18 gates.

## 9. Language and SDK

Python 3.11+, official MCP Python SDK `mcp>=2.3,<3` (2.3.0 current when checked), targeting protocol revision 2026-07-28 and serving earlier revisions through the SDK. TypeScript SDK 2.3.1 was evaluated and not chosen.

## 10. Supported initial environment format

Harbor task directories (Terminal-Bench 2 format): `task.toml`, `instruction.md`, `environment/` (Dockerfile or docker-compose), `tests/test.sh` writing `/logs/verifier/reward.txt` or `reward.json`, optional `solution/solve.sh`. Multi-step tasks are inspected but not runtime-audited in v0.1.

## 11. Flagship demo

`boundary audit examples/reservation-lab`: an inventory-reservation Harbor task that passes conventional oracle and no-op validation yet has a grader that rewards a fix dropping idempotency (REWARD_WITHOUT_TASK, confirmed 3/3 on fresh state with a witness), an expected-state file readable in the agent image (HIDDEN_STATE_EXPOSURE) and an external volume leaking state across runs (CROSS_RUN_STATE). A repaired version, a diff between packets and a cross-version witness replay (NOT_REPRODUCED) complete the story.

## 12. Five-session implementation sequence

3 builders, 1 reviewer, 1 integrator. A: BM-00 → BM-01. B: BM-04 | BM-02 → BM-03 | BM-14. C: BM-06 → BM-12 | BM-05 | BM-17. D: BM-08 | BM-07 | BM-16 (deferrable). E: BM-11 → BM-13 | BM-09 | BM-10. F: integrator BM-15 → BM-18. Critical path: BM-00 → BM-01 → BM-04 → BM-06 → BM-08 → BM-11 → BM-13 → BM-15 → BM-18 (36 effort points).

## 13. Whether ten sessions are justified

No. Total effort is 77 points against a 36-point critical path (best-case speedup about 2.1) and the widest DAG level has 4 modules. Six sessions (4 builders, 1 reviewer, 1 integrator) is the useful ceiling, and only during two phases. No custom build supervisor: git worktrees, CI ownership checks and `dag.json`.

## 14. OSS distribution strategy

Everything useful is open source under Apache-2.0 (recommended): MCP server, engine, CLI and Python API, Harbor adapter and adapter SDK, schemas, Reservation Lab and the benchmark. Distribution via PyPI (`uvx ontral-boundary-mcp`), GitHub releases with provenance, and MCP Registry metadata (`io.github.ontral/boundary-mcp`, namespace subject to the owning organization) once `REGISTRY_READY` holds. No telemetry. Future paid layers (fleet audits, continuous revalidation, enterprise adapters, hosted history) are explicitly hypotheses and never require crippling the OSS product.

## 15. Top five technical risks

1. **Oracle authoring cost.** Without independent oracles, many results end UNKNOWN; adoption depends on making oracles easy (drafting help, examples).
2. **Fidelity to production harnesses.** Boundary runs environments on its own Docker backend; harness-specific behavior (container reuse, network policy) is untested scope.
3. **Harbor format drift.** Task, verifier and reward behavior is pinned to Harbor v0.24.0 and verified against its source; later releases may differ, and multi-step, Windows, separate-verifier and prebuilt-image-only tasks are inspected but not runtime-audited in v0.1.
4. **Python SDK gaps** (Tasks not implemented; explicit output-schema registration to verify); mitigated by the fallback lifecycle and the low-level API.
5. **Container isolation limits and build-time network**: Docker is not a hard boundary and builds run environment instructions with network by default; mitigated by hardened runtimes, offline mode and explicit reporting.

## 16. Top five adoption risks

1. A generic agent with a shell finds the same consequential defects as cheaply (K1).
2. Setup takes too long per environment (K3).
3. False positives erode trust (K5).
4. Existing projects (Harbor review automation, Verifiers, sandbox providers, OpenShell) absorb the workflow (K6).
5. Teams prefer CLI and CI and the MCP surface adds little (K7), or simply do not install it (K8).

## 17. What was deliberately omitted from V4

Training adapters, trial plans and controllers, warnings and prediction, learning-capability coupling, policy IR compilation, enforcement adapters and deployed-state verification, fresh repair training, scale-aware admission, the operator console, tenancy and RBAC, customer-VPC deployment, the economics study, the Effective Capability Graph and the BUILD-00 supervisor. Classification of all 42 V4 modules: REUSE-CONCEPT 6, SIMPLIFY 17, MERGE 4, DEFER 6, DROP 9 ([map](migration/V4_TO_MCP_MAP.md)).

## 18. Evidence that would justify expanding toward V4 later

- The reality test shows Boundary finds consequential defects a generic agent misses, at comparable precision and cost (`REALITY_TEST_VALIDATED`).
- An external environment producer keeps using it on unseen tasks (`EXTERNAL_PRODUCER_VALIDATED`).
- Repeat weekly users, external adapters, witnesses attached to real environment issues, and environment vendors shipping evidence packets.
- Specific demand, with users willing to pay or contribute, for fleet campaigns, continuous revalidation, organization-wide history or policy-system integrations; only then would V4 capabilities such as capability graphs, admission or training-based repair validation be reconsidered, one at a time, each against its own kill criterion.

## Documentation QA

All checks in [validation/DOCUMENTATION_QA_REPORT.md](validation/DOCUMENTATION_QA_REPORT.md) pass. They are document consistency checks, not product evidence.

---

[Pack overview](README.md) · [Start here](START_HERE.md) · [All files](FILE_INDEX.md)
