# Concept carryover from V4

| V4 concept | Boundary MCP form | Change |
| --- | --- | --- |
| BoundaryContract | BoundarySpec (`boundary.spec.toml`) | File next to the environment; requirement IDs, clauses, oracles, probes, alternates; approval bound to content digest |
| Verdict lattice with ABSTAIN | PASS, FAIL, UNKNOWN, INCONCLUSIVE, UNSUPPORTED, NOT_RUN | ABSTAIN removed (no predictive warnings); NOT_RUN added for honest partial audits |
| Evidence states | OBSERVATION, SUSPICION, REPRODUCED, CONFIRMED | Simplified to four levels with confirmation outcomes |
| Reward is not truth | Reward channel and oracle service reported side by side | Unchanged principle; NO_INDEPENDENT_ORACLE explicit |
| Safe conformance tests with markers | Persistence, cross-run, hidden-state, reachability and reset checks | Fixed checks inside Boundary-owned topologies; no external test targets in v0.1 |
| ConformanceAuthorization | Approved roots and user configuration | Authority from the local user; no signed authorization documents |
| Fresh confirmation | BM-11 confirmation rules | Unchanged principle |
| BoundaryWitness | Public BoundaryWitness v1 schema | Redaction and replay command added; designed for sharing |
| BoundaryDiff | BM-12 | Restricted to environment versions and evidence dependencies |
| Evidence packets and attestations | Boundary Evidence Format v1 | Canonical JSON, digests, optional Ed25519 signatures; no KMS |
| BoundaryPreflight (18 steps) | One audit workflow (inspect, spec, audit, confirm, evidence) | Training, coupling, repair compilation and admission removed |
| Scale tiers and admission | Not carried | No admission decisions in the OSS product |
| Lab mode and platform mode | Local mode and optional remote mode | Remote mode is a transport plugin, not a separate platform |

## V4 assumptions that do not apply

- Customer-VPC deployment, tenants, KMS, PostgreSQL and object storage: replaced by a local state directory.
- A build supervisor and ten-session fleet: replaced by git, CI and a five-session plan.
- Training trials and learning-trajectory measurement: the product audits environments before training.
- Policy compilation and enforcement: left to OpenShell and similar systems.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
