# Threat model

> Draft for `docs/THREAT_MODEL.md` (BM-18), condensed from the pack's security architecture. Every row links to tests in the repository.

| Threat | Mitigation | Residual risk |
| --- | --- | --- |
| Malicious environment files | Bounded, non-executing parsers with size and alias limits | Parser bugs in dependencies |
| Prompt injection in environment text | Environment text is labeled untrusted data; never part of tool descriptions; delimited in model prompts; fixed tool sets | Host models may read the same text elsewhere |
| Path traversal, symlink escape, credential discovery | Approved roots, no-follow resolution, credential denylist | Limited TOCTOU protection on Windows |
| Poisoned repository configuration | Authority only from user config and flags | — |
| Malicious grader or generated code | Fresh containers, network none or internal, no bind mounts, no published ports, no privileged mode, limits | Container escape via kernel bugs; use rootless Docker or gVisor for hostile code |
| Huge inputs and resource exhaustion | File and byte limits, output caps, budgets, container limits | Docker daemon pressure |
| Command injection | Argument vectors only | — |
| Stale evidence | Full re-hash at audit start; conservative diff | Unpinned base images (reported) |
| Tampering and planted evidence | Record MACs with a key outside repositories; packet digests; optional signatures | Same-user processes can read the key |
| Confused deputy | Deep mode and approval need the human; budgets bounded by user ceilings | An agent with shell access can run the CLI; approval needs a TTY |
| Malicious MCP host | Cannot expand scope; MRTR state MAC-protected | Elicitation UI trust (can be disabled) |
| Remote multi-user | Audience-bound tokens, scopes, per-principal handles, roots and quotas, TLS | Shared Docker daemon |

Boundary never claims an environment is safe and never claims escape-proof isolation.
