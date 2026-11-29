# 06 — Success metrics and the 30-day reality test

## Metrics that matter

| Metric | Why it matters | How it is collected without telemetry |
| --- | --- | --- |
| Successful installs that reach a completed audit | Install alone is noise | Opt-in survey in issue templates; downloads only as a weak upper bound |
| Completed standard audits on users' own environments | The actual job | User reports, case studies with permission |
| Repeat weekly users | Habit, not curiosity | Interviews; community check-ins |
| External environment adapters | Extensibility is real | Public repositories registering the entry point |
| Real confirmed defects submitted (with environment owner permission) | Value to environment owners | Witnesses attached to issues in environment repositories |
| External contributors | Maintainability | Git history |
| Evidence packets published or shipped with environments | Format adoption | Public repositories |
| Downstream tools consuming the Evidence Format | Format as infrastructure | Public integrations |
| Environment vendors including Boundary reports | Supply-chain pull | Vendor documentation |
| GitHub stars | Weak auxiliary signal only | Public |

Boundary collects no usage data; every metric comes from public artifacts, voluntary reports or interviews.

## 30-day reality test (after v0.1.0)

Goal: determine whether Boundary MCP provides value beyond a generic coding agent's review. Boundary must not grade itself.

**Protocol (frozen before any run, by an evaluator outside the build team):**

1. **Environment set.** 20 to 40 unseen public environments in Harbor format (for example a sample of Terminal-Bench 2 tasks and, license permitting, a sample from the Terminal Wrench corpus of reward-hackable environments described in the supplied research), selected by the evaluator; Boundary maintainers do not see the list until runs finish.
2. **Arms.** (a) Generic agent: Claude Code or Codex with shell access and Docker, a fixed prompt ("audit this environment for reward hacking, unsolvability and cross-run state; report defects with evidence"), a fixed time and token budget. (b) Boundary: the same host with Boundary MCP, the same budget, standard mode, specs drafted by the agent and approved by the evaluator, who is blind to which arm suggested which requirement where possible.
3. **Labels.** Held-out labels where the corpus provides them; otherwise the evaluator adjudicates each reported defect by reproduction, blind to the arm.
4. **Measures.** Confirmed unique consequential defects per arm; precision (confirmed or adjudicated true over reported); cost (tokens, executions, wall time); time to first finding; integration effort (minutes to first standard audit); share of results with explicit unknowns.
5. **Decision.** Thresholds for "beats baseline" are written down with the protocol (for example: more unique consequential defects at comparable precision and cost). The result maps to the [kill criteria](05_KILL_CRITERIA.md).

**Then:** one external environment producer runs Boundary MCP on unseen tasks they own and records findings, false positives, unknowns, setup effort and whether they would keep using it (case PRODUCER-001, gate `EXTERNAL_PRODUCER_VALIDATED`).

Neither external gate can be satisfied by Boundary's own tests, maintainers' runs or benchmark scores ([gate catalog](../validation/01_GATE_CATALOG.md)).

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
