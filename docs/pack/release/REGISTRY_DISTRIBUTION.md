# MCP Registry distribution

**Nothing is published during this architecture task.** This document prepares correct publication later (gate `REGISTRY_READY`, human release action).

## Facts from the registry documentation

- The official MCP Registry is in preview; it hosts metadata pointing to packages on public registries and does not support private servers ([about](https://modelcontextprotocol.io/registry/about)).
- `server.json` uses the schema `https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json`; server names are reverse-DNS, for example `io.github.<owner>/<server>`, with namespace authentication through GitHub, DNS or HTTP.
- PyPI packages are declared with `"registryType": "pypi"`, `identifier`, `version` and `transport: {"type": "stdio"}`; ownership is verified by the string `mcp-name: <server name>` in the package README, which may be an HTML comment ([package types](https://modelcontextprotocol.io/registry/package-types)). `uvx` is the PyPI runtime hint.

## Boundary's metadata

| Field | Value | Note |
| --- | --- | --- |
| Server name | `io.github.ontral/boundary-mcp` | `ontral` is a placeholder for the GitHub organization that will own the repository; the namespace must match it |
| Package identity | PyPI `ontral-boundary-mcp` | Import package `ontral_boundary`; console scripts `boundary` and `ontral-boundary-mcp` |
| Versioning | Semantic versioning; `server.json` version equals `pyproject.toml` version equals the PyPI release | Checked by REL-REGISTRY-001 |
| Transport metadata | `stdio` package entry; a `remotes` entry only if a public hosted endpoint ever exists (none planned) | Remote mode is self-hosted by teams and therefore not a registry remote |
| Repository metadata | GitHub repository URL and source `github` | Verify field names against the pinned schema at release |
| Install command | `uvx ontral-boundary-mcp` | Host config example: `claude mcp add boundary -- uvx ontral-boundary-mcp` |

Draft: [server.json](server.json). README marker: `<!-- mcp-name: io.github.ontral/boundary-mcp -->` ([README draft](../templates/repo/README.md)).

## Publication steps (human release owner, after REGISTRY_READY)

1. Confirm the PyPI release exists and its README contains the `mcp-name` marker.
2. Validate `server.json` against the pinned schema (CI does this; re-check).
3. Authenticate the namespace with the registry's publisher tool using the GitHub organization.
4. Publish; verify the entry through the registry API.
5. Record the publication in CHANGELOG and release notes.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
