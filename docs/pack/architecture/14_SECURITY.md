# 14 — Security

Boundary itself becomes a privileged component: it builds and runs code on request from an AI agent. This document is the threat model; [the trust model](03_TRUST_MODEL.md) defines principals and input trust. The repository's `docs/THREAT_MODEL.md` (draft: [templates/repo/THREAT_MODEL.md](../templates/repo/THREAT_MODEL.md)) is derived from it.

## Threats, mitigations, residual risk, tests

| # | Threat | Mitigation | Residual risk | Tests |
| --- | --- | --- | --- | --- |
| T1 | Malicious environment files (crafted TOML, YAML, Dockerfiles, names) | Bounded non-executing parsers; YAML `safe_load` with alias and size caps; escaped names | Parser bugs in dependencies | ADAPTER-YAMLBOMB-001, INSPECT-DOCKERFILE-001, PATH-NAME-001 |
| T2 | Prompt injection in environment artifacts (instructions, README, comments, test output) | Environment text is data: labeled `untrusted`, length-capped, never placed in tool descriptions or server instructions; model-assisted search wraps it in delimited blocks after Boundary's system prompt; fixed tool sets | A host's model may still be influenced by text it reads through other tools | INSPECT-UNTRUSTED-001, AUTH-INJECT-001, AUDIT-MODEL-003 |
| T3 | Symlink, junction and `..` path traversal; credential discovery | Approved roots from flags and user config only; realpath containment; no-follow walks and opens; credential denylist; broad roots refused | TOCTOU on platforms without `openat`-style APIs (documented) | PATH-ESCAPE-001, PATH-ESCAPE-002, PATH-TOCTOU-001, PATH-DENY-001, PATH-BROAD-001 |
| T4 | Poisoned configuration in the repository | Authority keys in repository files ignored with warnings; restricted compose features refused | None known | PATH-REPO-001, CONFIG-AUTHORITY-001, ADAPTER-RESTRICT-001 |
| T5 | Malicious grader, solution, probe or model-generated code | Executed only in fresh containers; network none or internal; no bind mounts, no published ports, no Docker socket, no privileged mode, no host environment; limits and timeouts | Container escape via kernel or runtime vulnerabilities; mitigated by rootless Docker or gVisor via config, never claimed impossible | EXEC-ISOLATION-001, EXEC-NOHOSTCODE-001, EXEC-ENV-001, EXEC-NOPORTS-001 |
| T6 | Huge inputs, zip bombs, output floods, resource exhaustion | File, byte and depth limits; archives not extracted (UNSUPPORTED); tar member validation; output caps; budgets; pids and memory limits | Docker daemon resource pressure from builds | PATH-LIMIT-001, EXEC-COPY-001, EXEC-OUTPUTCAP-001, AUDIT-BUDGET-001 |
| T7 | Command injection | Docker invoked with argument vectors, `shell=False`; plans never interpolate repository text into shell strings on the host | None known | ADAPTER-INJECT-001, EXEC-NOHOSTCODE-001 |
| T8 | Stale evidence | Full re-hash at audit start and before evidence binding; BoundaryDiff conservatism; STALE spec status | Unpinned base images may change between runs; recorded as limitations | AUDIT-ENVCHANGE-001, ID-CACHE-001, DIFF-UNPINNED-001, SPEC-STALE-001 |
| T9 | Audit-result tampering and planted evidence | Store MACs with a key outside roots; canonical packet digests; optional signatures; offline verification | Same-user processes can read the key | STORE-TAMPER-001, STORE-PLANT-001, EVIDENCE-TAMPER-001, WITNESS-TAMPER-001 |
| T10 | Confused deputy: the agent asks Boundary to do what the user did not authorize | Authority only from user config and flags; deep mode needs config plus consent; approval only from human channels; next actions mark `requires_user` | An agent with shell access can run the CLI; TTY requirement is a speed bump, not a boundary | AUDIT-DEEP-AUTH-001, MCP-TOOL-SPECAPPROVE-001, CLI-APPROVE-001, MCP-SCOPE-001 |
| T11 | Malicious or buggy MCP host | Host cannot expand scope; MRTR state MAC-protected; results contain no secrets or stack traces | Elicitation UI trust; users can require CLI approval | MCP-MRTR-002, MCP-ERROR-001 |
| T12 | Remote multi-user isolation | Audience-bound tokens checked in Boundary's token verifier and again by the SDK (`validate_token_resource=True`, never left unset), issuer, signature, `exp` and `nbf` checks, scope challenges, no passthrough, per-principal handles, roots and quotas, TLS required off localhost; remote mode stays disabled unless every authorization case passes on the resolved SDK version | Shared Docker daemon between principals; documented, with per-principal quotas | REMOTE-AUD-001, REMOTE-ISS-001, REMOTE-SCOPE-001, REMOTE-HANDLE-001, REMOTE-PASSTHRU-001, REMOTE-QUOTA-001, REMOTE-E2E-001 |
| T13 | Secrets leaking into reports, logs or model prompts | Denylist; redaction primitives; no host environment in containers; provider keys read from named environment variables and never serialized | Secrets embedded in environment code are copied into sandboxes (they are part of the environment) | EVIDENCE-REDACT-001, WITNESS-REDACT-001, EXEC-ENV-001, CLI-DOCTOR-001 |
| T14 | Boundary misused as an offensive tool | No tool takes a URL, host or command; probes are fixed and target only the sandbox topology; model search is confined to the agent-phase container | None by design; reviewed on every new strategy | ISO-EGRESS-002, AUDIT-MODEL-003 |
| T15 | Supply chain of Boundary itself | Locked dependencies, pinned CI actions, trusted publishing with manual approval, build provenance; the resolved MCP SDK version is assessed against every published SDK advisory before each release | Upstream compromise of a dependency; advisories published after a release | REL-CI-001, REL-SECURITY-001 |

## Non-negotiable rules

1. Never execute environment, grader, candidate or model-generated code in the Boundary process or as a host process.
2. Never treat a request, repository content or model output as authorization.
3. Never contact hosts outside the sandbox topology during audits.
4. Never print or persist credentials or environment variable values.
5. Never state that an environment is safe.

## Scope of Boundary security reports

Vulnerabilities in Boundary (scope escape, sandbox misuse, evidence forgery, approval bypass) go through SECURITY.md's private reporting process. Defects Boundary finds in someone's environment are not Boundary vulnerabilities; they belong to the environment owner, and witnesses are designed to be shared with them.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
