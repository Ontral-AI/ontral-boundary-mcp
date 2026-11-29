# Roadmap after v0.1.0 (evidence-driven)

Nothing below is committed. Each item names the evidence that would justify it; without that evidence it waits.

## v0.2 candidates

| Candidate | Evidence that justifies it | Design already in place |
| --- | --- | --- |
| Second adapter (Prime Verifiers first, Inspect later) | Users asking to audit Verifiers environments; reality-test environments in that format | Adapter SDK, conformance kit, capability flags |
| Tasks extension support | Python SDK implements SEP-2663 and at least one target host uses Tasks | `audit_id` maps to `taskId`; status and cancel map to `tasks/get` and `tasks/cancel` |
| More audit strategies (differential evaluator oracle, human-adjudicated outcomes, more mutation operators) | Benchmark misses and user-reported defect classes | Strategy protocol, classification table |
| Local model providers in offline mode (loopback endpoints) | Users wanting deep mode without network | Provider plugin protocol |
| Subscriptions for audit progress | Hosts that use `subscriptions/listen` | Timeline already exists |
| Richer HTML reports | Users sharing reports with non-engineers | Static renderer |

## v0.3 candidates

| Candidate | Evidence that justifies it | Design already in place |
| --- | --- | --- |
| Remote mode (Streamable HTTP with OAuth) | Teams asking for a shared QA server | BM-16 fully specified with acceptance cases |
| OpenShell evidence integration (consume effective policy and logs) | Users running environments under OpenShell | Evidence inputs, untested-scope reporting |
| CI integrations (GitHub Action running `boundary diff` and targeted audits) | Users wiring the CLI into CI by hand | CLI `--json`, exit codes, rerun plans |
| Hosted sandbox backends | Users without local Docker or needing scale | `ExecutionBackend` protocol |

## Never on this roadmap

Secret scanning, dependency CVEs, SAST, cloud posture, penetration testing, browser security, generic vulnerability exploitation, policy compilation, training orchestration.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
