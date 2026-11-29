# 03 — Ecosystem positioning

Classification per project: **competitor** (overlapping job for the same user), **complement** (different job, used together), **integration target** (Boundary should consume or feed it), **irrelevant**. Statements about other projects come from their public descriptions and from the two commercial-gap reports supplied with this task ([input synthesis](../research/03_INPUT_SYNTHESIS.md)); claims attributed to those reports were not independently re-verified here and are marked as such. Boundary does not claim superiority over any of them without evidence; the reality test is where comparative evidence would come from.

| Project | Classification | Relationship |
| --- | --- | --- |
| NVIDIA OpenShell (sandbox runtime with policy enforcement; per the supplied reports it now ships an SMT policy prover, a policy advisor and OCSF logging) | Complement; future integration target | OpenShell enforces and verifies its own sandbox policy; Boundary does not compete on enforcement or policy proving. Boundary could consume effective policy, deployment information and logs as evidence inputs (v0.3 candidate) and run environment-semantics checks on an OpenShell-backed execution backend. |
| Prime Intellect Verifiers | Complement; integration target (v0.2 adapter candidate) | A format and library for RL environments with rubrics. Boundary audits environments built with it; it does not replace it. |
| Prime Intellect Sandboxes | Integration target (execution backend) | Hosted sandbox execution; a possible `ExecutionBackend` for teams that do not run Docker locally. |
| CoreWeave Sandboxes | Integration target (execution backend) | Same as above for CoreWeave users; Boundary does not compete with sandbox infrastructure. |
| UK AISI Inspect | Complement; later adapter | Evaluation framework with sandboxes and scorers; an Inspect adapter would let Boundary audit scorer integrity. |
| Harbor / Terminal-Bench | Integration target (first-class adapter); partial competitor for one workflow | Harbor's review automation already runs static checks, oracle and no-op validation, LLM rubric review, agent trials, adversarial "cheat" trials and regrading. Boundary must add what those do not: approved requirements with independent oracles, systematic deterministic shortcut search, fresh-state confirmation, runtime isolation checks, witnesses, change-scoped revalidation and portable evidence. Boundary could feed results back into Harbor-style review as a CI step. |
| BenchJack (Berkeley research, per the supplied reports: constructs exploits against benchmark graders and iteratively patches them) | Competitor for reward-hacking discovery and repair loops | Overlaps with deep-mode search and the witness-to-fix loop. Boundary's differentiation must be approved requirements with independent oracles, fresh-state confirmation, runtime isolation checks, change revalidation and portable evidence, not the search itself. Comparative claims require the reality test. |
| BenchShield (research, per the supplied reports: joins infrastructure-side evidence to reward outcomes for evaluations and abstains on unknown events) | Complement; partial competitor | Similar philosophy (explicit abstention, infrastructure evidence) applied to evaluation runs; Boundary audits the environment itself before training or evaluation. Its evidence model is worth aligning with if both are adopted. |
| Goodfire (per the supplied reports: activation probes for reward-hack detection during training, trained on Prime environments) | Complement | Model-internals detection during training; Boundary audits the environment before training. Different layer; Boundary witnesses could serve as labeled examples for such detectors. |
| Generic MCP security and audit servers (secret scanners, SAST, dependency scanners, MCP configuration auditors) | Irrelevant or adjacent | Boundary deliberately does not do secrets scanning, CVEs, SAST, cloud posture or penetration testing. |
| MCP Registry tools for RL environment auditing | No direct equivalent found in our search | A search for MCP servers auditing RL environment integrity found no direct match; this is a point-in-time observation, not proof of absence. |
| Terminal Wrench (arXiv 2604.17596, reported as 331 reward-hackable environments with 3,632 exploit trajectories) | Integration target for evaluation | Candidate held-out set for the reality test, subject to its license and to adapter fit. |
| Other environment-review efforts named in the supplied reports (for example Docent, Inspect Scout, OpenEnv) | Complement or competitor depending on scope | Transcript analysis and environment hubs; Boundary could export evidence to them. |
| Reward-integrity research and tools named in the reports (Rajan's hackability audit with test-augmentation repair, Gradia, Halo Forge, Starscry) | Watchlist: competitor or complement depending on maturity | Several pursue the same separation of reward from outcome; the reports describe most as research artifacts or early offerings. Boundary should interoperate through its evidence format and cite them, not claim to supersede them. |

## Positioning statement

Boundary MCP is the environment-integrity step an engineer runs before trusting an RL or evaluation environment: it checks environment semantics, reward soundness, declared cross-run and shared-service assumptions, confirms defects on fresh state, writes witnesses, revalidates changes and produces portable evidence. It runs on existing execution infrastructure and is designed to interoperate with sandbox providers, environment formats and policy tools rather than replace them.

## What Boundary must not become

- A sandbox, a policy prover or a runtime enforcement layer.
- A generic AI-security or vulnerability-scanning MCP.
- A model-internals detector.
- A benchmark leaderboard.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
