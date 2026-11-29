# 03 — Input synthesis: V4 and the two commercial-gap investigations

The three supplied inputs were read in full before design: the Ontral Boundary V4 pack (42 product modules plus a build supervisor, enterprise admission infrastructure), and two independent commercial-gap investigations of V4 (one produced with Claude, one with ChatGPT). This document records what each contributed and the constraints they impose.

## What V4 contributes (idea library)

- **Reward is not truth**: target reward and independent task outcome measured separately (V4 OB4-15, OB4-16).
- **Evidence discipline**: verdict lattice with UNKNOWN, INCONCLUSIVE, UNSUPPORTED; warnings are not defects; observation is not confirmation (V4 OB4-00, OB4-21, OB4-24).
- **Fresh confirmation and witnesses** (V4 OB4-24, OB4-25).
- **BoundaryDiff** with conservative invalidation (V4 OB4-31).
- **Safe conformance testing** with benign markers and multi-run isolation matrices (V4 OB4-09, OB4-10).
- **Reservation Lab** as a reference environment (V4 OB4-14).
- **Evidence packets** with canonical identity and optional attestation (V4 OB4-32).
- **Scientific discipline**: replay is not fresh learning evidence; one environment does not establish universal support (V4 OB4-40).

## What the commercial-gap investigations say

Both investigations concluded that V4 as an enterprise control plane is not a 6-to-12-month product (verdicts: pivot; "no" to the original plan). Points that shape this OSS design:

- **The competitive floor moved.** Per the reports: sandbox execution is commodity (Prime Sandboxes, CoreWeave Sandboxes); OpenShell ships policy proving and advising; activation probes and transcript analysis (Goodfire, Docent, Inspect Scout) cover detection and diagnosis; research systems (BenchJack, Rajan's hackability audit, BenchShield) cover exploit discovery, repair loops and infrastructure-side evidence.
- **The surviving residue** is an environment intake audit that searches for reward-without-task inside the customer's own environment, checks solvability and cross-instance state, confirms on fresh state, writes witnesses, and re-audits on change; plus change-scoped revalidation.
- **Don't rebuild** sandboxes, policy provers, detectors or execution platforms.
- **Incidents cited in the reports** (shared-state and relay behavior in a 2026 lab incident; an environment freeze in which more than a tenth of environments were flagged) illustrate that cross-instance state and environment defects are real costs. These are the reports' claims and were not independently re-verified for this pack.
- **Terminal Wrench** (331 reward-hackable environments, 3,632 exploit trajectories, per the reports) reduces the novelty of a generic failure corpus but is a candidate held-out set.

## Constraints adopted

1. Build the residue only: intake audit, confirmation, witness, diff, evidence. Everything else in V4 is simplified, merged, deferred or dropped ([V4 map](../migration/V4_TO_MCP_MAP.md)).
2. Use existing execution (Docker now; hosted sandboxes as backends later); never build sandbox infrastructure.
3. Compete on confirmation, approved semantics and evidence, not on raw exploit search, where research systems are strong.
4. Win individual engineers first, local-first and free, before any enterprise hypothesis ([future platform](../product/04_FUTURE_PLATFORM_BOUNDARY.md)).
5. Prove value against a generic agent with a pre-registered reality test before expanding ([success metrics](../product/06_SUCCESS_METRICS_AND_REALITY_TEST.md)).

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
