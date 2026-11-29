# Start here

**Ontral Boundary MCP** is an open-source, local-first environment-integrity server for agentic RL and evaluation environments. This pack is its complete architecture and parallel build plan: 19 modules, 12 MCP tools, 266 acceptance cases, 18 gates. It contains no product implementation.

## Read in this order (about an hour)

1. [Why Boundary MCP exists](product/01_WHY_BOUNDARY_MCP_EXISTS.md): the product question and the generic-agent baseline.
2. [Product architecture](architecture/01_PRODUCT_ARCHITECTURE.md): definition, layering, workflows, the result a user sees.
3. [MCP 2026 baseline](research/01_MCP_2026_TECHNICAL_BASELINE.md) and [MCP interface](architecture/05_MCP_INTERFACE.md): what the protocol requires and how Boundary uses it.
4. [Tool catalog](mcp/TOOL_CATALOG.md): the twelve tools.
5. [Trust model](architecture/03_TRUST_MODEL.md) and [security](architecture/14_SECURITY.md).
6. [Reservation Lab](examples/reservation-lab/LAB_DESIGN.md) and its [expected results](examples/reservation-lab/EXPECTED.md).
7. [Module DAG](architecture/15_MODULE_DAG.md) and the [five-session plan](orchestration/05_FIVE_SESSION_PLAN.md).
8. [Kill criteria](product/05_KILL_CRITERIA.md) and the [reality test](product/06_SUCCESS_METRICS_AND_REALITY_TEST.md).

## To start building

1. Read the [operating model](orchestration/01_OPERATING_MODEL.md).
2. Paste [BM-00's build prompt](modules/BM-00_contracts/BUILD_PROMPT.md) into a fresh Claude Code or Codex session on a new repository.
3. Follow the [five-session plan](orchestration/05_FIVE_SESSION_PLAN.md); use [ready_set.py](orchestration/tools/ready_set.py) to see what can start.

## Ground rules that run through everything

- Boundary never says an environment is safe; results are scoped to a spec, a version and an audit profile.
- Target reward is not task truth; independent oracles or `NO_INDEPENDENT_ORACLE`.
- A suspicion is not a defect; only fresh-state confirmation makes one.
- Untrusted code runs only in containers; repository text is data, never authority.
- No telemetry, no account, no cloud; model use only when the user configures and consents.

---

[Pack overview](README.md) · [Start here](START_HERE.md) · [All files](FILE_INDEX.md)
