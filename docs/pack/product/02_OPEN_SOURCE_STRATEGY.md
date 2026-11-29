# 02 — Open-source strategy

## What is public (all of the useful product)

| Component | Public in v0.1 | Why |
| --- | --- | --- |
| MCP server (stdio; remote mode when ready) | Yes | It is how the primary user meets Boundary. |
| Core engine (inspection, spec, audit, confirmation, diff, evidence) | Yes | Crippling the engine would fail the "would I star this?" test and the reality test. |
| CLI and Python API | Yes | CI and notebooks need them; same engine. |
| Harbor adapter and the adapter SDK with conformance kit | Yes | Adapters are how the community extends reach. |
| BoundarySpec, BoundaryWitness and Boundary Evidence Format schemas | Yes, versioned independently | Formats that others can consume are the long-term asset. |
| Reservation Lab and the integrity benchmark | Yes | The demo and the regression suite are how users and contributors judge quality. |
| Optional model-provider plugins | Yes (extras) | Vendor-neutral; no provider in core. |

License: Apache-2.0 recommended ([license decision](../release/LICENSE_DECISION.md)).

## What might later be paid (hypotheses, not commitments)

Fleet campaigns across many environments, continuous revalidation services, private or customer-specific adapters, organization-wide evidence history and search, customer-VPC enterprise deployment with identity integration and RBAC, a central environment registry, high-scale analytics, support and SLAs. See [future platform boundary](04_FUTURE_PLATFORM_BOUNDARY.md). None of these require removing anything from the OSS product, and none is designed in this pack beyond keeping the interfaces clean.

## The "would I star this?" test

Asked as an RL environment engineer who will never buy anything:

| Question | Answer the design must earn | Where |
| --- | --- | --- |
| Does it work in five minutes on something I already have? | `uvx ontral-boundary-mcp`, `claude mcp add`, then "audit this environment" on a Harbor task; inspect works without Docker | README, BM-15, BM-18 |
| Does it show me something I would have missed? | The Reservation Lab demo: oracle and no-op validation pass, yet a wrong fix earns full reward, the expected answer is readable in the agent image and state leaks across runs | BM-17 |
| Can I trust what it says? | Scoped statements, separate reward and outcome, confirmed-only defects, explicit unknowns, verifiable packets | BM-00, BM-11, BM-13 |
| Can I share the result? | Witness files and evidence packets that work without Boundary installed | BM-11, BM-13 |
| Will it cost me surprise money or leak my code? | Local-first, no telemetry, no model unless configured, budgets with actual consumption | BM-08, BM-09 |
| Can I extend it? | Adapter SDK with conformance kit; contributor docs that fit in an afternoon | BM-04, BM-18 |

If the 30-day reality test shows Boundary does not beat a generic agent on consequential defects, the answer to the first two questions is "no", and the [kill criteria](05_KILL_CRITERIA.md) apply.

## Community and contribution model

- Maintainers own module areas; CODEOWNERS mirrors the [module DAG](../architecture/15_MODULE_DAG.md) ownership.
- Good first contributions: benchmark environments, adapter fixtures, mutation operators, documentation of real environment defects found (with owner permission).
- False-positive reports have their own issue template and are treated as bugs.
- Formats have their own change process: schema changes need a version bump and a migration note.

## Distribution

PyPI package `ontral-boundary-mcp` (runnable with `uvx`), GitHub releases with provenance attestations, and MCP Registry metadata (`io.github.ontral/boundary-mcp`, namespace subject to the publishing organization) once `REGISTRY_READY` holds ([registry distribution](../release/REGISTRY_DISTRIBUTION.md)). No Docker image of Boundary itself in v0.1: running Boundary inside a container that needs to drive Docker would require mounting the Docker socket, which the security model avoids.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
