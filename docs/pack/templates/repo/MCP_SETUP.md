# MCP setup

> Draft for `docs/MCP_SETUP.md` (BM-18). Each host section is published only after its compatibility case has a recorded result; until then it is marked NOT TESTED.

## Claude Code (stdio) — NOT TESTED until COMPAT-CLAUDE-001 passes

```bash
claude mcp add boundary -- uvx ontral-boundary-mcp
```

Project-scoped configuration (`.mcp.json`, shared with your team):

```json
{"mcpServers": {"boundary": {"type": "stdio", "command": "uvx", "args": ["ontral-boundary-mcp"]}}}
```

The server's approved root is the directory Claude Code starts it in. To audit another directory, add `--root PATH` to `args`. Resources can be @-mentioned; prompts appear as slash commands; spec approval appears as a form if your Claude Code version supports elicitation, otherwise Boundary asks you to run `boundary spec approve SPEC_ID` in a terminal.

## Any stdio MCP host — NOT TESTED until COMPAT-HOST2-001 passes

Command `uvx`, arguments `["ontral-boundary-mcp"]`, optional `["--root", "/path/to/envs"]`. Boundary writes protocol messages to stdout and logs to stderr and `.boundary/logs/`.

## Streamable HTTP — available after REMOTE_MODE_READY (planned for v0.3)

```bash
boundary mcp serve --http 127.0.0.1:8765 --root /srv/envs
```

Remote mode requires an OAuth 2.1 authorization server, publishes Protected Resource Metadata, validates audience-bound tokens and refuses non-localhost binds without TLS. Until remote mode ships, this command reports that remote mode is not installed.

## CLI only (no MCP host)

Everything works without MCP: `boundary inspect`, `boundary audit`, `boundary confirm`, `boundary diff`, `boundary evidence build`, `boundary evidence verify`. Use `--json` in CI.

## Configuration

User configuration lives in your user config directory (`ontral-boundary/config.toml`); it is the only source of authority (roots, budgets ceilings, build network, model use, approval channels). Files inside repositories cannot change it.
