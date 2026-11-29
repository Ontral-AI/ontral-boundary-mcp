# Host compatibility scripts and recorded results (BM-18)

Everything here runs against an **installed** package (a built wheel in a clean virtual environment, or `uvx --from <wheel>`), never a development checkout. Every server start passes `--root`, `--state-dir` and `--config-dir`, so nothing is written to default locations. MCP_HOST results come only from real hosts or the SDK reference client; the unit tests in this folder check the scorer and never bind an acceptance case.

| File | Purpose |
| --- | --- |
| `sdk_session.py` | SDK reference client over stdio: `--mode pkg` (REL-PKG-001: discovery plus `boundary_inspect`) and `--mode inspector` (COMPAT-INSPECTOR-001: every tool, resource and prompt, plus one declined MRTR approval round). `--hide-docker` drops Docker from the server's PATH. |
| `stdio_tee.py` | A relay that records the protocol handshake (method, protocol version, capabilities, client info) between a host and the server, never tool arguments or results. |
| `run_codex.py` | Codex CLI runs: `toolsel` (TOOLSEL-001, 30 scenarios, one pass each) and `workflow` (COMPAT-HOST2-001). Uses per-invocation `-c` overrides with `--ignore-user-config` and `--ephemeral`; never edits `~/.codex/config.toml`. |
| `run_toolsel_codex.py` | One command for both Codex cases: a token-free probe, then TOOLSEL-001 and COMPAT-HOST2-001 once each, then offline scoring. |
| `toolsel.py`, `score_toolsel.py` | Prompt building (request plus context only) and offline scoring against `tests/BM-14/tool_selection_corpus.json`. |
| `results/*.json` | One record per case: host, host version, transport, negotiated protocol revision, date, result and the evidence location. `docs/CLIENT_COMPATIBILITY.md` is checked against these records. |

## Recipes

Build and install the wheel into a clean venv with the locked dependencies:

```bash
uv build --out-dir /tmp/bm18/dist
uv export --frozen --no-dev --no-emit-project --no-hashes > /tmp/bm18/reqs.txt
uv venv --python 3.12 /tmp/bm18/venv
uv pip install --python /tmp/bm18/venv/bin/python -r /tmp/bm18/reqs.txt /tmp/bm18/dist/*.whl
```

REL-PKG-001 (a scratch project holding `examples/reservation-lab`):

```bash
/tmp/bm18/venv/bin/python -I tests/compat/sdk_session.py --server /tmp/bm18/venv/bin/ontral-boundary-mcp \
  --root /tmp/bm18/proj --state-dir /tmp/bm18/state --config-dir /tmp/bm18/cfg --mode pkg --hide-docker --out pkg.json
```

Both Codex CLI cases (signed in), one pass each, scored offline:

```bash
python tests/compat/run_toolsel_codex.py --server /tmp/bm18/venv/bin/ontral-boundary-mcp --project /tmp/bm18/proj --out /tmp/bm18/codex-run
```
