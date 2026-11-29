# 06 — CLI reference (generated)

The `boundary` CLI and the MCP server call the same `EngineAPI` (BM-15 composes both). Every command supports `--json` (machine-readable output matching the corresponding tool output schema), `--root PATH` (approved root; default: current directory) and `--state-dir PATH` (default: `<root>/.boundary`). Exit codes: `0` success with no confirmed failures, `1` confirmed failures, `2` usage or input error, `3` incomplete or unsupported, `4` internal error.

| Command | Synopsis | Engine operation / MCP tool |
| --- | --- | --- |
| `boundary inspect` | `boundary inspect [PATH] [--json]` | `boundary_inspect` |
| `boundary spec draft` | `boundary spec draft [PATH] [--write FILE]` | `boundary_spec_draft` |
| `boundary spec validate` | `boundary spec validate [PATH] [--spec FILE]` | `boundary_spec_validate` |
| `boundary spec approve` | `boundary spec approve SPEC_ID [--requirement ID ...]` | `boundary_spec_approve` |
| `boundary audit` | `boundary audit [PATH] [--mode quick|standard|deep] [--offline] [--budget-wall-time S] [--max-executions N] [--json]` | `boundary_audit` |
| `boundary status` | `boundary status AUDIT_ID` | `boundary_status` |
| `boundary cancel` | `boundary cancel AUDIT_ID` | `boundary_cancel` |
| `boundary confirm` | `boundary confirm FINDING_ID [--reproductions N]` | `boundary_confirm` |
| `boundary diff` | `boundary diff BASE TARGET` | `boundary_diff` |
| `boundary evidence build` | `boundary evidence build AUDIT_ID [--format json|markdown|html] [--sign]` | `boundary_evidence` |
| `boundary evidence show` | `boundary evidence show ID` | `boundary_get` |
| `boundary evidence verify` | `boundary evidence verify FILE [--check-environment]` | `boundary_verify` |
| `boundary witness show` | `boundary witness show WITNESS_ID` | `boundary_get` |
| `boundary witness replay` | `boundary witness replay FILE [--reproductions N]` | `boundary_confirm` |
| `boundary doctor` | `boundary doctor` | local only |
| `boundary mcp serve` | `boundary mcp serve [--stdio | --http HOST:PORT] [--root PATH ...]` | local only |
| `boundary benchmark run` | `boundary benchmark run [SUITE] [--labels-dir DIR]` | local only |
| `boundary gc` | `boundary gc [--older-than DAYS]` | local only |

Server entry point: `ontral-boundary-mcp` is equivalent to `boundary mcp serve --stdio --root .` and is what `uvx ontral-boundary-mcp` runs.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
