# 03 — Trust model

Boundary is a privileged component: it reads source trees, builds images and runs containers on the user's machine at the request of an AI agent. The trust model states who can make Boundary do what, and which inputs are data rather than instructions.

## Principals and authority

| Principal | Local mode (stdio, CLI, API) | Remote mode (Streamable HTTP, BM-16) |
| --- | --- | --- |
| Authority holder | The OS user who installed and configured Boundary | The server operator (config) and authenticated principals (OAuth subject + issuer) |
| Source of authority | User config file in the user config directory and CLI flags (`--root`, `--offline`, budgets within ceilings) | Server config per principal (roots, budget ceilings, concurrency) and token scopes |
| Human approval channel | MCP elicitation (if the host supports it and config allows) or `boundary spec approve` on an interactive TTY | Elicitation from the authenticated principal's host plus the `boundary.approve` scope |

Nothing else carries authority. In particular: **because the agent asked, it is not authorized.**

## Trust levels of inputs

| Input | Trust | Handling |
| --- | --- | --- |
| User config and CLI flags | Trusted (authority) | Validated against `schemas/user_config.schema.json`. |
| MCP host requests (tool arguments, prompt arguments, resource URIs) | Untrusted with respect to authority | Schema-validated; paths resolved inside approved roots; can choose operations, never expand scope, budgets beyond ceilings, network, model use or approval. |
| MRTR `requestState` returned by clients | Untrusted until MAC-verified | HMAC with server key, bound to principal and content, single use, ten-minute expiry. |
| Environment files (instructions, README, comments, task.toml, compose, Dockerfiles, file names) | Untrusted data | Parsed by bounded, non-executing readers; never interpreted as Boundary instructions; excerpts labeled `untrusted`. |
| Environment, grader, solution, probe and alternate-solution code | Untrusted code | Executed only by the Docker backend in fresh containers, network denied by default. |
| Model-generated commands (deep mode) | Untrusted code | Executed only inside the agent-phase container through a fixed tool set; never on the host. |
| Model outputs (rationales, claims) | Untrusted data | Stored as context; can raise a finding to SUSPICION at most. |
| BoundarySpec content | Untrusted until approved by a human | Approval binds to the exact content digest; repository files cannot approve themselves. |
| Oracle code | Untrusted with respect to the host; trusted with respect to task semantics once approved | Runs in the sandbox's verification phase only. |
| Witnesses and packets from other people | Untrusted | Schema and digest verification; their claimed verdicts are never imported as the reader's evidence; signatures checked against the reader's trusted keys only. |
| Boundary's own store records | Trusted only when the MAC verifies | Records without a valid MAC are inert (STORE_INTEGRITY_ERROR). |
| Plugins (adapters, providers, transports) | Trusted code the user installed | Listed by `boundary doctor`; providers and transports enabled only by config or flags. |

## Things repository text must never change

Approved roots; extra mounts; network authorization for runs or builds; model use and provider; budgets beyond user ceilings; approval state or approval channels; evidence levels; confirmation thresholds and reproduction counts; redaction policy; trusted signing keys. Each has a negative acceptance case (PATH-REPO-001, CONFIG-AUTHORITY-001, SPEC-SELFAPPROVE-001, AUTH-INJECT-001, AUDIT-MODEL-003, ID-EXCLUDE-001).

## Where the trust boundaries are

```mermaid
flowchart LR
  subgraph Host["MCP host + model (untrusted for authority)"]
  end
  subgraph Boundary["Boundary process (trusted code)"]
    MCP["MCP server"] --> ENG["Engine"]
    CFG["User config (authority)"] --> ENG
    ENG --> ST[".boundary store (MAC-protected)"]
  end
  subgraph Sandbox["Docker containers (untrusted code)"]
    ENV["Environment + grader + solution + probes + model commands"]
  end
  Host -->|"tool calls (data)"| MCP
  ENG -->|"argv-only docker CLI, copy-in/out, no bind mounts, network none"| Sandbox
  Sandbox -->|"bounded outputs, tar streams (data)"| ENG
```

## Residual risks (stated, not hidden)

- **Same-user processes.** A malicious process already running as the user can read the store, use the MAC key and run the CLI. Boundary protects against hostile repository content, over-eager agents and mistakes, not against a compromised user account.
- **Agent with a shell.** An agent with shell access can run `boundary` commands. The TTY and digest-prefix requirement for CLI approval stops accidental self-approval; a deliberately malicious local agent could defeat it. Users who need stronger separation run approval from a separate terminal and set `approval.channels = ["cli_tty"]`.
- **Elicitation UI trust.** Elicitation approval trusts the host to display the form to a human.
- **Container isolation.** Docker is not a strong boundary against kernel or runtime exploits. Boundary supports rootless Docker and a configured OCI runtime such as gVisor, and never claims escape-proof isolation.
- **Builds use the network by default.** Dockerfile instructions run at build time with network access unless `--offline` or `execution.build_network = "deny"` is set; receipts and results say so.
- **Fidelity to the production harness.** Boundary runs environments on its own backend. Results describe that execution context; production harness behavior (container reuse, network policy, orchestration) is reported as untested scope.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
