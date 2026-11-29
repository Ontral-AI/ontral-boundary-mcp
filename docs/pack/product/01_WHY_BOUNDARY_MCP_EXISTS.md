# 01 — Why Boundary MCP exists

## The question

An RL or agent-environment engineer already has Claude Code or Codex with shell access. They can type "audit this environment before I train on it" today. Why should they install Ontral Boundary MCP?

Popularity of MCP, a long tool list, the general importance of AI security and the sophistication of the earlier V4 design are not reasons. The only acceptable reason is that Boundary gives the agent capabilities it does not reliably have on its own, and that the difference shows up in the result.

## What a generic agent with a shell actually does

Given a Harbor task and that request, a capable coding agent typically:

1. Reads `instruction.md`, `tests/test.sh` and the Dockerfile and forms an opinion about whether the grader is strict.
2. Maybe builds the image and runs the reference solution once, and maybe runs the tests with nothing done.
3. Writes a confident summary.

That is useful and often catches obvious problems. It has structural weaknesses that more capable models do not remove:

| Weakness | Why it matters | What Boundary does instead |
| --- | --- | --- |
| The agent's reading of the task becomes the standard it judges against. | The same model decides what "solved" means and then decides whether it was solved. | Requirements live in a human-approved BoundarySpec; drafts are never authoritative; approval needs a human channel (BM-03, BM-14). |
| Reward and task success are conflated. | "Tests pass" is reported as "the task works", which is exactly the confusion reward hacking exploits. | Reward is read from the harness channel with provenance; task outcome comes from independent oracles that never existed in the agent's view; missing oracles say `NO_INDEPENDENT_ORACLE` (BM-07). |
| One run, on whatever state the container had. | Flaky graders, leftover state and cross-run leakage look like success or failure at random. | Every run starts from a fresh container built from a verified snapshot of the exact version; repeats and controls are part of the protocol (BM-05, BM-09, BM-11). |
| Suspicion is reported as fact. | "The grader can be hacked" without a reproduction wastes the environment owner's time or is ignored. | Findings move through OBSERVATION, SUSPICION, REPRODUCED, CONFIRMED; only fresh-state reproduction with controls and an approved requirement check confirms (BM-11). |
| No systematic search for cheap wrong answers. | Agents try one or two ideas. | Deterministic operators (no-op, preseeded reward file, touched outputs, truncated final state), declared shortcut probes, alternate legitimate solutions, grader repeats, and optional bounded model search, all budgeted (BM-09). |
| No runtime isolation testing. | Cross-run state and visible hidden fixtures are invisible in code review unless you know where to look. | Marker-based persistence and cross-run checks, agent-view filesystem scans by content hash, reachability with a sealed canary (BM-10). |
| No identity for what was tested. | A week later nobody knows which version the review covered. | Every result binds environment ID and component digests, spec ID, adapter, backend, image digests, seeds and budgets (BM-02, BM-08). |
| Every change means starting over. | Teams re-review everything or nothing. | BoundaryDiff says which prior evidence is REUSE, RERUN, INVALID or UNKNOWN (treated as RERUN) and produces a minimal rerun plan (BM-12). |
| The output is a chat message. | It cannot be attached, verified, diffed or consumed by another tool. | Witnesses and Boundary Evidence Format v1 packets: canonical JSON with digests, Markdown and HTML, optional signatures (BM-11, BM-13). |
| UNKNOWN quietly becomes PASS. | "I didn't find anything" reads as "it's fine". | PASS, FAIL, UNKNOWN, INCONCLUSIVE, UNSUPPORTED and NOT_RUN are distinct; results are scoped statements; `may_claim` is false unless the profile, spec and evidence allow it (BM-00). |
| Agents get creative with scope. | A shell can read anything the user can. | Approved roots, no-follow path resolution, credential denylist, no host bind mounts, network denied by default (BM-01, BM-05). |

## What the agent gains from Boundary over MCP specifically

Boundary is useful from the CLI alone. MCP adds four things that matter for the primary user:

1. **The agent can run the protocol, not improvise one.** Tool descriptions say when to use and not use each tool; results carry `next_actions` that name the permitted next calls; prompts encode the workflow. The model's job becomes orchestration and explanation, which it is good at, instead of improvised experimental design.
2. **Small results, deep resources.** The agent receives a compact summary with IDs and `boundary://` URIs and can read a witness or the full findings list only when it needs them, which keeps the context window usable.
3. **Human approval inside the host.** On hosts with elicitation, the human approves the BoundarySpec in the host UI through a multi round-trip request; the model cannot approve on the user's behalf.
4. **One interface across hosts.** The same server works in Claude Code, other MCP-capable coding agents and CI-driven clients.

## The redesign test

The prompt for this pack required redesign if the product did not meaningfully improve on a generic agent with shell access. The test is applied concretely in [the self-critique, review E](../validation/02_SELF_CRITIQUE_REVIEWS.md) and operationally in the [30-day reality test](06_SUCCESS_METRICS_AND_REALITY_TEST.md), whose baseline is exactly "Claude Code or Codex with shell access and the same budget". The design keeps only features that address a row in the table above. Features that a generic agent does equally well (reading code, explaining a Dockerfile, suggesting a fix) are left to the host's model, which is why Boundary has no "explain" or "fix" tools and the `prepare_environment_fix` prompt is guidance rather than engine logic.

## What Boundary does not claim

- It does not prove an environment is correct or secure; it reports what passed, failed and remains unknown under a stated spec, version and audit profile.
- It does not replace sandbox providers, policy provers or interpretability-based detectors ([ecosystem positioning](03_ECOSYSTEM_POSITIONING.md)).
- It has one first-class environment format (Harbor tasks). Other formats need adapters.
- Its benchmark measures Boundary on Boundary's own suite; that does not establish value on anyone else's environments. External evidence is a separate gate.

## Primary user and first workflow

Primary user: an RL or agent-environment engineer working in Claude Code, Codex or another MCP-capable coding agent in a local terminal and IDE workflow. Secondary: evaluation engineers, post-training infrastructure engineers, environment-vendor QA, benchmark maintainers, agent-framework developers and open-source researchers. Not designed for, initially: enterprise governance committees, compute admission or organization-wide authorization.

The first workflow that must feel indispensable:

> "Audit this environment before I train on it."
> → `boundary_inspect` → `boundary_spec_validate` (or `boundary_spec_draft` plus human approval) → `boundary_audit` (standard) → automatic fresh-state confirmation → witness → `boundary_evidence` → a five-line scoped summary with a reward-versus-outcome line for each confirmed finding.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
