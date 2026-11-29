# Decision register

| # | Decision | Alternatives considered | Why | Revisit when |
| --- | --- | --- | --- | --- |
| D01 | Build a separate OSS product, not V5 or a reduced V4 | Port V4 modules; wrap V4 in MCP | Both commercial-gap investigations found V4 as an enterprise control plane not viable in 6 to 12 months; the surviving residue is an environment intake audit plus revalidation | Reality test and producer evidence justify platform hypotheses |
| D02 | MCP is an interface over a plain Python engine (`EngineAPI`) | MCP-native engine | Same engine for MCP, CLI, Python API and tests; testable without a host | Never |
| D03 | Python 3.11+ with the official MCP Python SDK 2.x (`mcp>=2.3,<3`) | TypeScript; hybrid | RL ecosystem is Python; SDK speaks 2026-07-28 and earlier revisions; `uvx` distribution; no published SDK advisory affects the declared range (assessed 8 October 2026) | SDK lags a needed feature that a host relies on; a published advisory's affected range includes the resolved version for an enabled feature |
| D04 | Twelve tools; solvability is an audit check family; witnesses are confirmation outputs and resources | Ten-tool candidate with `check_solvability` and `witness`; per-mode tools | Distinguishable descriptions; one budget and cancellation path; MCP best practice favors small coherent surfaces | Tool-selection evaluation shows systematic confusion |
| D05 | Bounded wait plus `audit_id`, status tool and result resource as the primary lifecycle; Tasks in v0.2 | Tasks-first | Python SDK does not implement Tasks yet and no host documents Tasks support | SDK and a target host support Tasks |
| D06 | Human approval through MRTR elicitation with MAC-protected request state, or `AUTHORIZATION_REQUIRED` plus TTY-only CLI approval | Approval via tool argument; no approval | The model must not decide task semantics; MRTR is the 2026-07-28 mechanism | Hosts add a stronger approval UI |
| D07 | Harbor task format as the only first-class adapter, pinned to Harbor v0.24.0 (tag commit `b53b8134e1241686dca7759af188f987ecc48e8b`) | Verifiers; Inspect; generic; follow Harbor `main` | Self-contained, Docker-native, reward file, reference solution; strongest existing review baseline to beat; a pinned release gives implementers verified paths and reward rules | v0.2: Verifiers demand; a later Harbor release changes task, verifier or reward behavior |
| D08 | Docker CLI as the v0.1 backend; no local-process backend | Docker SDK; hosted sandboxes; local processes | Already installed; argv-only control; never runs untrusted code on the host | Users lacking Docker; scale needs |
| D09 | Builds may use the network by default; runs never do; `--offline` disables both | Deny by default | First-run success on real environments; recorded in results | Users report build-time exfiltration concerns outweigh friction |
| D10 | Stand-in volumes for declared external volumes (`per_run` for integrity, `per_audit` for conformance) | Mount real volumes; refuse environments with external volumes | Never touch user data; reproduce declared sharing faithfully; avoid confounding reward evidence | — |
| D11 | Independent oracles declared in the spec; no LLM-judge oracle | Model judges; grader reuse | "Reward is not truth" requires an outcome the agent and grader cannot influence | v0.2 human-adjudicated and differential oracles |
| D12 | Evidence levels OBSERVATION, SUSPICION, REPRODUCED, CONFIRMED; only BM-11 confirms | Confidence scores | Scores invite collapse into one badge; levels are auditable rules | — |
| D13 | Quick mode never claimable | Claimable with caveats | Prevents a cheap partial audit from being presented as clearance | — |
| D14 | SQLite plus content-addressed files with record MACs keyed outside repositories | Plain files; database server | Inspectable, zero-ops, tamper-evident against planted evidence | Multi-host remote deployments |
| D15 | Boundary Evidence Format v1: restricted canonical JSON (RFC 8785-compatible), digests, optional Ed25519 signatures | JWS envelopes; Sigstore; in-toto | Simple, verifiable offline; signatures described as provenance only | Ecosystem demand for attestations |
| D16 | Conservative BoundaryDiff with UNKNOWN treated as RERUN | Optimistic reuse | Stale evidence is worse than reruns | — |
| D17 | No custom build supervisor; git worktrees, CI ownership checks and `dag.json` | Recreate BUILD-00 | 19 modules, peak width 4; supervisor would be infrastructure theater | More than about eight concurrent builders |
| D18 | Five-session profile; ten sessions not justified | Ten sessions | Average parallelism about 2.1; widest level 4 | New multi-workstream roadmap |
| D19 | Apache-2.0 recommended | MIT | Patent grant and contribution terms for enterprise adopters | Maintainers prefer MIT; counsel advice |
| D20 | Remote mode as a v0.3 transport plugin with OAuth resource-server behavior; audience checked in Boundary's token verifier and by the SDK with `validate_token_resource=True` set explicitly | Ship in v0.1; custom tokens; rely on SDK defaults | Keeps local installs simple and avoids opening a privileged service prematurely; the SDK's audience check is opt-in in 2.x (GHSA-w4fh-qvv9-3v23) | Teams request shared servers |
| D21 | No telemetry; metrics from public artifacts and interviews | Opt-out telemetry | Environment code is sensitive; trust is the adoption bottleneck | Never by default |
| D22 | Ecosystem stance: complement sandboxes, policy provers and detectors | Compete broadly | Commercial-gap evidence shows those layers are served | — |

---

[Pack overview](README.md) · [Start here](START_HERE.md) · [All files](FILE_INDEX.md)
