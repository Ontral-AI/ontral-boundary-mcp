# 05 — Kill criteria

A serious OSS product must know how it could fail. These criteria are evaluated after v0.1.0 using the [30-day reality test](06_SUCCESS_METRICS_AND_REALITY_TEST.md), adoption signals and user interviews. Thresholds are frozen before the data is collected; meeting a kill criterion means stopping, narrowing or pivoting, not reinterpreting the data.

| # | Kill criterion | Measured by | Threshold to act (frozen before measurement) | Action |
| --- | --- | --- | --- | --- |
| K1 | A generic agent with shell access finds the same consequential defects just as cheaply | Reality test, baseline arm | Boundary's confirmed unique consequential defects not greater than the baseline's on the held-out set, at comparable cost | Stop positioning as an audit product; contribute strategies upstream (for example to Harbor review automation) |
| K2 | Users do not trust or use the evidence output | Interviews; packets attached to issues or PRs; witness replays by people other than the producer | Fewer than a third of active users ever share or replay a witness or packet in the first quarter | Drop the evidence format ambitions; keep a minimal report |
| K3 | Setup requires extensive custom semantics for every environment | Time from install to first standard audit on a user's own environment; share of audits with zero oracles | Median setup above two hours, or most audits on user environments end with NO_INDEPENDENT_ORACLE everywhere | Invest in oracle drafting help or narrow to environments with natural oracles; otherwise stop |
| K4 | No reusable adapter architecture emerges | Second adapter effort; conformance kit usage | The second adapter needs engine changes beyond contract additions, or no external adapter appears within two quarters | Refocus on Harbor only, or stop |
| K5 | False positives dominate | Benchmark traps; user false-positive reports versus confirmed defects | Confirmed false positives exceed a fifth of confirmed findings on adjudicated user environments | Tighten confirmation rules; if still failing, stop |
| K6 | Existing projects absorb the useful workflow | Harbor, Verifiers, Inspect, sandbox providers or OpenShell adding equivalent confirmation, witnesses and diff | Equivalent features shipped by a widely used project | Become a library or plugin for that project instead of a standalone server |
| K7 | MCP adds little over the CLI or API | Share of audits started through MCP versus CLI; user interviews | MCP-initiated audits a small minority after three months, with users preferring CI and CLI | Keep MCP thin or drop it; invest in CI integration |
| K8 | Environment teams will not install it | Installs versus completed audits; repeat weekly users | Completed audits per install very low and no repeat weekly users after onboarding fixes | Stop |

Signals that do not count as success: GitHub stars, social posts, benchmark wins on Boundary's own suite, or audits of Boundary's own fixtures.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
