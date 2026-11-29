# MCP client compatibility

**Status: nothing has been tested yet.** Boundary MCP is not implemented; this page defines what will be tested and how results will be recorded (cases COMPAT-CLAUDE-001, COMPAT-HOST2-001, COMPAT-INSPECTOR-001, TOOLSEL-001 in BM-18). Documentation must not describe any host as working until its row shows a recorded result with version, date and evidence. Expected behavior below comes from host documentation where cited and is marked as such.

## Feature dimensions

| Dimension | Boundary requirement | Fallback when the host lacks it |
| --- | --- | --- |
| stdio transport | Primary transport | None needed (all target hosts document stdio) |
| Streamable HTTP | Optional remote mode (BM-16, v0.3) | Use stdio |
| Protocol revision | 2026-07-28 preferred; earlier revisions served by the SDK's compatibility path | Legacy path (MCP-LEGACY-001) |
| Structured tool results | Preferred | Text summary in every result carries the essentials |
| Resources | Preferred for detail | `boundary_get` returns the same content in pages |
| Prompts | Optional | Tool descriptions and `next_actions` carry the workflow |
| Elicitation through MRTR | Preferred for approval and deep-mode consent | `AUTHORIZATION_REQUIRED` plus a terminal command for the human |
| Tasks extension | Not used in v0.1 | Bounded wait, `audit_id`, `boundary_status`, result resource (MCP-DEGRADE-001) |
| Progress notifications | Optional | `poll_after_ms` hints |

## Hosts

| Host | Host version | Transport | Revision negotiated | Tools | Structured results | Resources | Prompts | Elicitation approval | Tasks | Tested result | Evidence |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Claude Code | to record | stdio | to record | — | — | — | — | — | not used | `NOT TESTED` | — |
| Codex CLI or another MCP-capable coding agent | to record | stdio | to record | — | — | — | — | — | not used | `NOT TESTED` | — |
| MCP Inspector or the Python SDK reference client | to record | stdio | to record | — | — | — | — | — | not used | `NOT TESTED` | — |
| Generic Streamable HTTP client (after REMOTE_MODE_READY) | to record | Streamable HTTP | to record | — | — | — | — | — | not used | `NOT TESTED` | — |

## What host documentation leads us to expect (not test results)

- **Claude Code** ([MCP docs](https://code.claude.com/docs/en/mcp)): stdio servers added with `claude mcp add`; resources via @-mentions; prompts as slash commands; elicitation supported; tool output warning at 10,000 tokens and default limit 25,000 tokens; calls longer than two minutes are backgrounded by default; a newer runtime negotiates 2026-07-28 with HTTP servers, and whether stdio sessions negotiate it is to be recorded per test.
- **Tasks extension**: the official [extension support matrix](https://modelcontextprotocol.io/extensions/client-matrix) lists no client for Tasks at the time of writing; Boundary therefore does not depend on it.

## How a row gets filled

1. Run the scripted workflow from COMPAT-CLAUDE-001 (or the matching case) on a clean machine with the released wheel.
2. Record host version, OS, transport, negotiated revision (from Boundary's request log), and per-dimension results: WORKS, DEGRADED (fallback used, describe), FAILS.
3. Attach the transcript under `tests/compat/results/<host>/<date>/` and link it in the Evidence column.
4. Re-run before every release; stale rows (older than the previous release) revert to `NOT TESTED`.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
