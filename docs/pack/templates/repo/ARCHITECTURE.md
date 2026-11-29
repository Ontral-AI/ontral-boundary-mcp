# Architecture

> Draft for `docs/ARCHITECTURE.md` (BM-18), condensed from the build pack.

```mermaid
flowchart LR
  Host["MCP host"] -->|stdio| MCP["mcp_server"]
  CLI["cli"] --> Engine
  API["api"] --> Engine
  MCP --> Engine["Engine (app)"]
  Engine --> Inspection["inspection + adapters"]
  Engine --> Spec["spec"]
  Engine --> Audit["audit"]
  Audit --> Integrity["integrity strategies"]
  Audit --> Conformance["conformance checks"]
  Audit --> Confirmation["confirmation + witness"]
  Integrity --> Oracle["oracle + reward"]
  Audit --> Execution["execution (Docker)"]
  Engine --> Diff["diff"]
  Engine --> Evidence["evidence"]
  Engine --> Store["store (.boundary)"]
```

- **One engine, three surfaces.** MCP, CLI and Python API call the same `EngineAPI`.
- **Untrusted code runs only in containers.** Environment, grader, solution, probe and model-generated code never run on the host.
- **Reward and outcome are separate.** Independent oracles, or `NO_INDEPENDENT_ORACLE`.
- **Evidence levels.** OBSERVATION, SUSPICION, REPRODUCED, CONFIRMED; only confirmation on fresh state makes a defect.
- **Explicit IDs, no sessions.** Every object has an ID; any server instance sharing the store can answer.
- **Local, inspectable state.** SQLite and content-addressed files with record MACs under `.boundary/`.

Module-level detail lives in each module's `docs/modules/<ID>.md`.
