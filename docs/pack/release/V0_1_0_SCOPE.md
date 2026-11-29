# v0.1.0 scope

Genuinely useful, deliberately narrow. Release condition: gate `OSS_BETA_READY` ([release gates](RELEASE_GATES.md)).

## In scope

| Capability | Module | Notes |
| --- | --- | --- |
| MCP server over stdio (revision 2026-07-28, earlier revisions via the SDK) | BM-14 | 12 tools, 12 resource templates, 4 prompts, MRTR approval with fallback |
| Python API and `boundary` CLI | BM-15 | Same engine; `--json`; exit codes |
| Harbor task adapter (single tasks; datasets by task selection) | BM-04 | Multi-step tasks inspected only |
| Docker execution backend | BM-05 | Hardened defaults; offline mode |
| BoundarySpec with human approval | BM-03 | TOML; drafts; MRTR or TTY approval |
| Deterministic audits: quick and standard | BM-08, BM-09, BM-10 | Solvability, reward integrity, grader consistency, determinism, persistence, cross-run, hidden state, egress within the declared topology, reset |
| Fresh-state confirmation and BoundaryWitness | BM-11 | Witness replay, cross-version replay |
| Boundary Evidence Format v1: JSON, Markdown, HTML; optional signatures | BM-13 | Offline verification |
| BoundaryDiff | BM-12 | Packet-to-packet offline |
| Reservation Lab and integrity benchmark v0 | BM-17 | Demo and regression suite |
| Documentation, CI, release automation, registry metadata | BM-18 | Publication itself is a human action |

## Conditional

| Capability | Condition | Otherwise |
| --- | --- | --- |
| Deep mode (model-assisted reward-path search) | `MODEL_AUDIT_READY` earned with a real provider | Ships disabled-by-default and documented as experimental |
| Elicitation-based approval in a specific host | That host's MCP_HOST case passes | Documented fallback: `boundary spec approve` in a terminal |

## Out of scope for v0.1.0

Remote mode (BM-16, v0.3 target), Tasks extension, second adapter, hosted sandbox backends, policy-system integrations, subscriptions and list-changed notifications, any enterprise feature (tenancy, RBAC, hosted history), training, admission, telemetry.

## Platforms

Linux with Docker: full support target (CI-tested). macOS with Docker Desktop: runtime checks best-effort until a DOCKER-profile run is recorded. Windows: inspect, spec, diff, evidence and verify supported (CI-tested); runtime checks through Docker Desktop are UNVERIFIED until recorded.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
