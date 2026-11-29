# Five adversarial self-reviews

Each review was run against the design, and each finding either changed the design (listed as **patched**, with where) or is recorded as an accepted residual risk. Reviews are opinions by the designer playing a role, not user research; real user evidence comes from the [reality test](../product/06_SUCCESS_METRICS_AND_REALITY_TEST.md).

## Review A — RL environment engineer: "Would I install this tomorrow?"

| Finding | Response |
| --- | --- |
| Writing oracles for every requirement is the real cost; without them most results are UNKNOWN | **Patched:** `boundary_spec_draft` lists requirements lacking oracles as open questions; Reservation Lab ships three oracle styles as copyable examples; deterministic checks that need no oracle (no-op control, reward-file provenance, grader consistency, isolation markers) still produce useful evidence; shortcut findings without an oracle reach REPRODUCED and say exactly what is missing. Residual: kill criterion K3 tracks this. |
| If the first run fails because the Dockerfile cannot build offline, I uninstall | **Patched:** builds use the network by default (recorded in results); `--offline` is explicit (BM-05, 13_EXECUTION). |
| Quick mode must be cheap and must not over-promise | **Patched:** quick mode is at most 6 executions and is never claimable (`may_claim = false`) (BM-00, BM-08). |
| I need to see value on my own environment, not just the lab | Harbor format is what many terminal and coding environments already use; inspect works without Docker. Residual: other formats need adapters. |
| Results must fit in my agent's context | **Patched:** hard size limits and resource links (MCP-RESULT-SIZE-001). |

Verdict: installable if setup stays under an hour for a Harbor task with a reference solution; tracked by K3.

## Review B — MCP expert: "Good MCP server or an HTTP API wrapped in MCP?"

| Finding | Response |
| --- | --- |
| Tool overlap (`check_solvability`, `witness`, per-mode tools) would confuse models | **Patched:** twelve tools; solvability is an audit check family; witnesses are resources and confirmation outputs (05_MCP_INTERFACE). |
| Depending on Tasks would break every current host | **Patched:** bounded wait, explicit `audit_id`, status tool and result resource are the primary lifecycle; Tasks is a v0.2 adapter (MCP-DEGRADE-001). |
| Root-level `oneOf` in input schemas is rejected by some model APIs | **Patched:** plain-object input schemas; "exactly one of" enforced server-side. |
| Error results with an `outputSchema` must still conform | **Patched:** output schemas admit the success shape or `error` (`anyOf`). |
| MRTR `requestState` is client-controlled | **Patched:** MAC, principal binding, expiry, single use (MCP-MRTR-002). |
| Deprecated features (roots, sampling, protocol logging) must not creep in | **Patched:** roots from flags, model use through provider plugins, local logs; QA scans for removed APIs. |
| Resources must be useful in Claude Code, which surfaces listed resources for @-mentions | **Patched:** `resources/list` includes recent audits and packets plus guides. |
| Statelessness must be real, not nominal | Handles in the store; MCP-STATELESS-001/002 and the HTTP replica test. |

Verdict: an MCP-native design (small surface, structured results with next actions, resources for depth, MRTR for human authority) rather than an RPC wrapper; the engine remains usable without MCP.

## Review C — security engineer: "Is Boundary a more dangerous privileged execution service?"

| Finding | Response |
| --- | --- |
| An agent can ask Boundary to run arbitrary code | Only environment-declared and Boundary-owned code runs, only in containers with network none or internal, no bind mounts, no published ports, no Docker socket (BM-05). Residual: container escapes; hardened runtimes supported. |
| External volumes in compose would let audits read and write the user's real data | **Patched:** Boundary-owned stand-in volumes (EXEC-EXTVOL-001). |
| A repository could ship a `.boundary/` directory with fake clean results | **Patched:** record MACs with a key outside every root (STORE-PLANT-001). |
| An agent with a shell can approve specs through the CLI | **Patched in part:** TTY plus digest-prefix requirement; documented residual risk; CLI-only approval option. |
| Model search could be steered by environment text into misuse | Fixed tool set confined to the agent-phase container, delimited untrusted text, budget limits (AUDIT-MODEL-003). |
| Egress checks could become a network scanner | Sealed canary network; only compose-declared and spec-declared destinations; no external endpoints in v0.1 (ISO-EGRESS-002). |
| Shipping Boundary as a Docker image would need the Docker socket | **Patched:** no Boundary container image in v0.1. |
| Remote mode multiplies risk | Deferred to v0.3 with full OAuth resource-server behavior, per-principal handles, roots and quotas, TLS (BM-16). |

Verdict: the service is privileged by nature; the design keeps the privilege narrow, explicit and auditable, and states residual risks plainly.

## Review D — open-source maintainer: "Can contributors extend this without reading 200 documents?"

| Finding | Response |
| --- | --- |
| The build pack is large | The pack is for building; the repository needs only README, QUICKSTART, ARCHITECTURE, CONTRIBUTING and one `docs/modules/<ID>.md` per area. **Patched:** condensed repository doc drafts in `templates/repo/`. |
| 19 modules could mean 19 packages | One package with module areas; ownership is a CI rule, not a packaging boundary. |
| Framework sprawl deters contributors | Standard library `argparse`, SQLite, subprocess; one MCP SDK; no ORM, queue or web framework beyond what the SDK brings. |
| Contributors need obvious first tasks | Benchmark environments, mutation operators and adapter fixtures are self-contained (CONTRIBUTING draft). |
| Schemas and tool names must not churn | Schema drift checks, frozen tool surface per release (REL-SURFACE-001). |

Verdict: contributor-scale, provided module docs stay current (enforced by review).

## Review E — generic-agent baseline: "Why can't Claude Code already do this with a shell?"

| Finding | Response |
| --- | --- |
| A strong agent can read graders and spot weak ones | Agreed; Boundary does not compete on reading. It adds approved requirements, independent oracles, systematic shortcut runs, fresh-state confirmation, isolation markers, version binding, diffs and verifiable artifacts ([why Boundary exists](../product/01_WHY_BOUNDARY_MCP_EXISTS.md)). |
| An agent could write these scripts itself | It could, once, inconsistently, without evidence identity or confirmation discipline; Boundary makes the protocol repeatable and comparable across environments and weeks. |
| Explanation and fixing are better done by the host model | **Patched:** no explain or fix tools; `prepare_environment_fix` is guidance; Boundary checks the fix by cross-version witness replay. |
| The claim "better than a generic agent" is unproven | **Patched:** the 30-day reality test uses exactly this baseline with a frozen protocol and outside evaluator; kill criterion K1 ends the product if it fails. |

Verdict: the case for Boundary rests on evidence discipline and repeatability; it must be demonstrated, and the plan to demonstrate it is in place.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
