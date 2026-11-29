# 04 — Future platform boundary

**Everything in this document is a hypothesis.** Nothing here is designed, built, priced or promised. The purpose is to keep the OSS architecture compatible with a possible future business without shaping the OSS product around it.

## How OSS adoption could support a platform

| Possible offering | What OSS adoption would have to show first | OSS interface it would build on |
| --- | --- | --- |
| Boundary Cloud (hosted audits for teams that do not want local Docker) | Repeat weekly users asking for shared history and hosted execution | `EngineAPI`, remote mode (BM-16), `ExecutionBackend` for hosted sandboxes |
| Fleet audits across hundreds of environments | Environment producers running Boundary in CI on many tasks | CLI `--json`, Evidence Format v1, benchmark scoring |
| Supply-chain evidence (environment vendors ship evidence packets with environments; buyers verify them) | Vendors attaching packets voluntarily; buyers verifying them | Evidence Format v1, signatures, `boundary evidence verify`, BoundaryDiff |
| Continuous revalidation on every environment change | Teams wiring `boundary diff` and targeted re-audits into CI | BoundaryDiff rerun plans |
| Enterprise adapters (private formats, internal harnesses, policy systems such as OpenShell) | Requests for adapters the community cannot build because formats are private | Adapter SDK and conformance kit |
| Organization-wide evidence history, identity and RBAC | Multiple teams in one organization using remote mode | Remote mode principals and handle binding |

## Rules for keeping the OSS product honest

1. No feature is removed from or crippled in the OSS product to create a paid tier.
2. Formats stay open and versioned; a platform would consume the same packets anyone can verify.
3. The OSS product never phones home; any future hosted service is a separate opt-in deployment.
4. Platform hypotheses are tested only after the [30-day reality test](06_SUCCESS_METRICS_AND_REALITY_TEST.md) and the external-producer validation produce evidence; until then, none of this is roadmap.

## What would falsify the platform hypotheses

- Users value the CLI but not shared history (no pull toward hosting).
- Environment vendors do not ship packets and buyers do not ask for them.
- Hosted sandbox providers add equivalent integrity checks natively.
- The [kill criteria](05_KILL_CRITERIA.md) for the OSS product trigger.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
