# MCP setup

Boundary's MCP server is `ontral-boundary-mcp`. It speaks MCP over stdio and is equivalent to `boundary mcp serve --stdio`. It writes protocol messages to stdout and logs to stderr and to `<state-dir>/logs/`. A host section appears here only with a recorded compatibility result for the versions named; everything else is NOT TESTED ([CLIENT_COMPATIBILITY.md](CLIENT_COMPATIBILITY.md)).

## Server flags

| Flag | Meaning | Default |
| --- | --- | --- |
| `--root PATH` (repeatable) | Approved root: the only directories Boundary reads | the directory the host starts the server in |
| `--state-dir PATH` | Store, evidence, witnesses, logs | `<root>/.boundary` |
| `--config-dir PATH` | User config (`config.toml`) and the store key: the only source of authority | `<user config dir>/ontral-boundary` |
| `--allow-broad-root` | Allow a home directory or filesystem root as a root | off |

Pass `--root` explicitly so the approved root does not depend on where the host starts the server.

## Claude Code (stdio)

Documented setup (the recorded run is described below and in [CLIENT_COMPATIBILITY.md](CLIENT_COMPATIBILITY.md)):

```bash
claude mcp add boundary -- uvx ontral-boundary-mcp --root .
```

For a configuration shared with your team, add `--scope project`. That writes `.mcp.json` in the project, which you can commit:

```json
{"mcpServers": {"boundary": {"type": "stdio", "command": "uvx", "args": ["ontral-boundary-mcp", "--root", "."]}}}
```

Then ask, for example, "Audit examples/reservation-lab with Boundary before I train on it". Resources (`boundary://...`) can be read by the agent; prompts are listed by the server. Spec approval: Boundary offers the exact requirement text as a form. In the recorded headless run (`claude -p`) the form was dismissed and Boundary fell back to AUTHORIZATION_REQUIRED, asking you to run `boundary spec approve SPEC_ID` in a terminal. Whether an interactive session shows the form is NOT TESTED. Either way, an agent cannot approve for you.

What was recorded (COMPAT-CLAUDE-001, Claude Code 2.1.332, 2026-11-28): the server was a locally built 1.0.0 wheel in a clean virtual environment, added by its direct path with `claude mcp add --scope project` in a scratch project and launched headless with `claude -p --strict-mcp-config --mcp-config .mcp.json`. The `uvx` form above was not the recorded command. The workflow completed only after two scripted follow-up user turns that name no tool. `uvx ontral-boundary-mcp` installs the release from PyPI instead.

## Any other stdio MCP host

Codex CLI 0.172.0 has a recorded result, DEGRADED: it negotiated the older revision 2025-06-18 and stopped before auditing ([CLIENT_COMPATIBILITY.md](CLIENT_COMPATIBILITY.md)). No other host has a recorded result for 1.0.0. A host that launches stdio servers from a JSON configuration would use command `uvx`, arguments `["ontral-boundary-mcp", "--root", "/path/to/envs"]`. That this works with a particular host is NOT TESTED until a row for it exists in [CLIENT_COMPATIBILITY.md](CLIENT_COMPATIBILITY.md).

## Streamable HTTP

Remote mode ships in the package, with its flag hidden from `boundary mcp serve --help`. For 1.0.0 two things are kept apart:

- **Server acceptance, in hosted CI.** REMOTE_MODE_READY holds on the release commit. The hosted `remote-http` job ran REMOTE-E2E-001 (a local authorization server issuing audience-bound tokens, TLS on localhost, and the MCP Python SDK client performing discovery and authorization) with the resolved `mcp` 2.3.0, green on `321dff9` ([run 46217773014](https://github.com/Ontral-AI/ontral-boundary-mcp/actions/runs/46217773014)) and on `80dcd3f` ([run 46238568734](https://github.com/Ontral-AI/ontral-boundary-mcp/actions/runs/46238568734)).
- **Client compatibility: NOT TESTED.** No MCP host or other HTTP client has a recorded result over Streamable HTTP.

This page does not document a remote configuration until a client result is recorded in [CLIENT_COMPATIBILITY.md](CLIENT_COMPATIBILITY.md). Use stdio.

Earlier wording (release candidate, before the hosted run): "NOT TESTED. Remote mode ships in the package, but REMOTE_MODE_READY has not been recorded."

## CLI only (no MCP host)

Everything the tools do is available from the CLI: `boundary inspect`, `boundary spec validate`, `boundary audit`, `boundary status`, `boundary confirm`, `boundary diff`, `boundary evidence build`, `boundary evidence verify`. Add `--json` for machine-readable output in CI. See [QUICKSTART.md](QUICKSTART.md).

## Configuration and authority

User configuration lives in the config directory (`config.toml`). It is the only source of authority: approved roots, budget ceilings, build network, model use and approval channels (`approval.channels`, default `mcp_elicitation` and `cli_tty`). Files inside repositories, tool arguments and host requests cannot change it. Deep mode (model-assisted search) is experimental, disabled by default, and needs a configured provider, an explicit request and a recorded consent.
