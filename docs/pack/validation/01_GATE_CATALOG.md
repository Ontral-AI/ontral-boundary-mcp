# Gate catalog (generated)

A gate is satisfied when every direct case is PASS under its declared evidence profile on the same commit **and** every inherited gate is satisfied. Engineering gates contain only engineering profiles. The two external gates contain only `EXTERNAL` cases; no unit, fixture, Docker or host test can satisfy them, and no document in this pack claims they are satisfied. The v0.1.0 release corresponds to `OSS_BETA_READY` ([release gates](../release/RELEASE_GATES.md)).

## Evidence profiles

| Profile | Meaning |
| --- | --- |
| `UNIT` | In-process tests; fakes allowed only for the seam under test. |
| `FIXTURE` | Runs against committed fixtures (environment trees, golden files, the in-memory MCP client) without Docker or network. |
| `DOCKER` | Requires a real Docker Engine executing containers through the execution backend. |
| `MCP_HOST` | Requires a real, named MCP host (for example Claude Code or another agent CLI) driving the stdio server. |
| `MODEL_PROVIDER` | Requires a real configured model provider and a recorded budget. |
| `REMOTE_HTTP` | Requires a real Streamable HTTP deployment with a real OAuth 2.1 authorization server (local test instance acceptable). |
| `EXTERNAL` | Requires artifacts produced by people outside the build team (external users, environment producers). Implementation tests never satisfy it. |

## Gate hierarchy

| Gate | Kind | Inherits | Direct cases | Allowed direct profiles | Meaning |
| --- | --- | --- | ---: | --- | --- |
| `CONTRACTS_READY` | engineering | — | 12 | UNIT, FIXTURE | BM-00 shared records, enums, error model, EngineAPI and adapter protocols, canonical JSON and every JSON Schema accepted and frozen. |
| `CORE_ENGINE_READY` | engineering | CONTRACTS_READY | 36 | UNIT, FIXTURE | Workspace scope (BM-01), local store and identity (BM-02) and BoundarySpec (BM-03) behave correctly, including path-escape and tamper cases. |
| `REFERENCE_ADAPTER_READY` | engineering | CORE_ENGINE_READY | 42 | UNIT, FIXTURE, DOCKER | Harbor adapter (BM-04), Docker execution backend (BM-05) and read-only inspection (BM-06) work on real fixtures; inspect works without Docker. |
| `AUDIT_ENGINE_READY` | engineering | REFERENCE_ADAPTER_READY | 30 | UNIT, FIXTURE, DOCKER | Oracle and reward channel (BM-07) and audit engine lifecycle, budgets, cancellation and verdict derivation (BM-08) accepted. |
| `REWARD_AUDIT_READY` | engineering | AUDIT_ENGINE_READY | 16 | UNIT, FIXTURE, DOCKER | Deterministic solvability, grader-consistency and reward-integrity strategies (BM-09) detect seeded defects and respect controls. |
| `CONFORMANCE_READY` | engineering | AUDIT_ENGINE_READY | 13 | UNIT, FIXTURE, DOCKER | Marker-based persistence, cross-run, reachability, hidden-state and reset checks (BM-10) detect seeded defects without false positives on controls. |
| `CONFIRMATION_READY` | engineering | REWARD_AUDIT_READY, CONFORMANCE_READY | 22 | UNIT, FIXTURE, DOCKER | Fresh-state confirmation and BoundaryWitness (BM-11) produce CONFIRMED only under the confirmation rules and witnesses replay independently. |
| `EVIDENCE_READY` | engineering | CONFIRMATION_READY | 13 | UNIT, FIXTURE | Boundary Evidence Format v1 packets, Markdown/HTML reports, redaction, verification and optional signatures (BM-13). |
| `DIFF_READY` | engineering | REFERENCE_ADAPTER_READY | 12 | UNIT, FIXTURE | Conservative BoundaryDiff (BM-12): REUSE/RERUN/INVALID/UNKNOWN with UNKNOWN treated as RERUN. |
| `MCP_SERVER_READY` | engineering | CONTRACTS_READY | 28 | UNIT, FIXTURE | MCP server (BM-14) against the EngineAPI with fake and real engines: schemas, discovery, statelessness, MRTR approval, fallback lifecycle, result size, error mapping. |
| `REFERENCE_DEMO_READY` | engineering | EVIDENCE_READY, DIFF_READY, MCP_SERVER_READY | 27 | UNIT, FIXTURE, DOCKER | Composition root, Python API and CLI (BM-15) plus Reservation Lab and integrity benchmark (BM-17): `boundary audit examples/reservation-lab` reproduces the documented findings end to end. |
| `MODEL_AUDIT_READY` | engineering | REWARD_AUDIT_READY | 1 | MODEL_PROVIDER | Bounded model-assisted reward-path search exercised with a real provider under budget. Without it, deep mode ships as experimental. |
| `MCP_CLIENT_COMPAT_READY` | engineering | MCP_SERVER_READY | 4 | MCP_HOST | Documented behavior verified with real MCP hosts; CLIENT_COMPATIBILITY.md lists only tested results. |
| `OSS_BETA_READY` | engineering | REFERENCE_DEMO_READY, MCP_CLIENT_COMPAT_READY | 8 | UNIT, FIXTURE, DOCKER | v0.1.0 release candidate: packaging, `uvx ontral-boundary-mcp`, docs whose commands exist, CI, security tests, benchmark regression thresholds. |
| `REGISTRY_READY` | engineering | OSS_BETA_READY | 1 | FIXTURE | server.json and PyPI ownership marker validated; publication itself is a human release action. |
| `REMOTE_MODE_READY` | engineering | MCP_SERVER_READY | 12 | UNIT, FIXTURE, REMOTE_HTTP | Streamable HTTP with OAuth 2.1 resource-server behavior and per-principal handle binding (BM-16, v0.3 scope). |
| `REALITY_TEST_VALIDATED` | external | OSS_BETA_READY | 1 | EXTERNAL | 30-day reality test: unseen public environments audited against a frozen baseline with labels Boundary never sees. |
| `EXTERNAL_PRODUCER_VALIDATED` | external | REALITY_TEST_VALIDATED | 1 | EXTERNAL | At least one external environment producer ran Boundary MCP on unseen tasks and supplied an independently adjudicated result record. |

```mermaid
flowchart BT
  CONTRACTS_READY --> CORE_ENGINE_READY
  CORE_ENGINE_READY --> REFERENCE_ADAPTER_READY
  REFERENCE_ADAPTER_READY --> AUDIT_ENGINE_READY
  AUDIT_ENGINE_READY --> REWARD_AUDIT_READY
  AUDIT_ENGINE_READY --> CONFORMANCE_READY
  REWARD_AUDIT_READY --> CONFIRMATION_READY
  CONFORMANCE_READY --> CONFIRMATION_READY
  CONFIRMATION_READY --> EVIDENCE_READY
  REFERENCE_ADAPTER_READY --> DIFF_READY
  CONTRACTS_READY --> MCP_SERVER_READY
  EVIDENCE_READY --> REFERENCE_DEMO_READY
  DIFF_READY --> REFERENCE_DEMO_READY
  MCP_SERVER_READY --> REFERENCE_DEMO_READY
  REWARD_AUDIT_READY --> MODEL_AUDIT_READY
  MCP_SERVER_READY --> MCP_CLIENT_COMPAT_READY
  REFERENCE_DEMO_READY --> OSS_BETA_READY
  MCP_CLIENT_COMPAT_READY --> OSS_BETA_READY
  OSS_BETA_READY --> REGISTRY_READY
  MCP_SERVER_READY --> REMOTE_MODE_READY
  OSS_BETA_READY --> REALITY_TEST_VALIDATED
  REALITY_TEST_VALIDATED --> EXTERNAL_PRODUCER_VALIDATED
```

## Case routing

| Case | Module | Scenario | Polarity | Profile | Direct gates |
| --- | --- | --- | --- | --- | --- |
| [CONTRACT-SCHEMA-001](../modules/BM-00_contracts/ACCEPTANCE.md) | BM-00 | Every public schema is valid JSON Schema 2020-12 and matches the pydantic source | POSITIVE | `UNIT` | CONTRACTS_READY |
| [CONTRACT-DRIFT-001](../modules/BM-00_contracts/ACCEPTANCE.md) | BM-00 | Changing a model without regenerating schemas fails CI | NEGATIVE | `UNIT` | CONTRACTS_READY |
| [CONTRACT-CANON-001](../modules/BM-00_contracts/ACCEPTANCE.md) | BM-00 | Canonical JSON is stable across key order, Unicode normalization and platforms | POSITIVE | `UNIT` | CONTRACTS_READY |
| [CONTRACT-CANON-002](../modules/BM-00_contracts/ACCEPTANCE.md) | BM-00 | Floats are rejected rather than rounded | NEGATIVE | `UNIT` | CONTRACTS_READY |
| [CONTRACT-VERDICT-001](../modules/BM-00_contracts/ACCEPTANCE.md) | BM-00 | Missing, unsupported, cancelled or unconfirmed inputs never derive PASS | NEGATIVE | `UNIT` | CONTRACTS_READY |
| [CONTRACT-CLAIM-001](../modules/BM-00_contracts/ACCEPTANCE.md) | BM-00 | may_claim is false for draft specs and incomplete audits | CONTROL | `UNIT` | CONTRACTS_READY |
| [CONTRACT-STATEMENT-001](../modules/BM-00_contracts/ACCEPTANCE.md) | BM-00 | Scoped statement never contains the word safe | NEGATIVE | `UNIT` | CONTRACTS_READY |
| [CONTRACT-IDS-001](../modules/BM-00_contracts/ACCEPTANCE.md) | BM-00 | Handle IDs are unguessable and content IDs are deterministic | POSITIVE | `UNIT` | CONTRACTS_READY |
| [CONTRACT-EXTRA-001](../modules/BM-00_contracts/ACCEPTANCE.md) | BM-00 | Unknown fields in requests are rejected | NEGATIVE | `UNIT` | CONTRACTS_READY |
| [CONTRACT-ERROR-001](../modules/BM-00_contracts/ACCEPTANCE.md) | BM-00 | Every error code is defined once with retryability and next action | POSITIVE | `UNIT` | CONTRACTS_READY |
| [CONTRACT-FAKE-001](../modules/BM-00_contracts/ACCEPTANCE.md) | BM-00 | FakeEngine satisfies EngineAPI and returns schema-valid results | POSITIVE | `UNIT` | CONTRACTS_READY |
| [CONTRACT-OWNERSHIP-001](../modules/BM-00_contracts/ACCEPTANCE.md) | BM-00 | Ownership check rejects edits outside a module's paths | NEGATIVE | `FIXTURE` | CONTRACTS_READY |
| [PATH-ESCAPE-001](../modules/BM-01_workspace/ACCEPTANCE.md) | BM-01 | Symlink and path traversal cannot escape the approved root | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| [PATH-ESCAPE-002](../modules/BM-01_workspace/ACCEPTANCE.md) | BM-01 | Windows junctions, UNC paths and 8.3 short names cannot escape | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| [PATH-BROAD-001](../modules/BM-01_workspace/ACCEPTANCE.md) | BM-01 | Home directory and filesystem roots are refused as approved roots | NEGATIVE | `UNIT` | CORE_ENGINE_READY |
| [PATH-REPO-001](../modules/BM-01_workspace/ACCEPTANCE.md) | BM-01 | Repository config cannot add approved roots | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| [PATH-DENY-001](../modules/BM-01_workspace/ACCEPTANCE.md) | BM-01 | Credential files inside the root are never read for content | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| [PATH-LIMIT-001](../modules/BM-01_workspace/ACCEPTANCE.md) | BM-01 | File-count and byte limits stop exhaustion | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| [PATH-LOOP-001](../modules/BM-01_workspace/ACCEPTANCE.md) | BM-01 | Symlink loops terminate | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| [PATH-TOCTOU-001](../modules/BM-01_workspace/ACCEPTANCE.md) | BM-01 | Swapping a file for a symlink after resolution is detected on POSIX | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| [SNAPSHOT-VERIFY-001](../modules/BM-01_workspace/ACCEPTANCE.md) | BM-01 | Snapshot detects environment changes during copy | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| [SNAPSHOT-CLEAN-001](../modules/BM-01_workspace/ACCEPTANCE.md) | BM-01 | Snapshots are removed after use and orphans are recorded | POSITIVE | `FIXTURE` | CORE_ENGINE_READY |
| [PATH-OK-001](../modules/BM-01_workspace/ACCEPTANCE.md) | BM-01 | Ordinary nested environments resolve and walk correctly | CONTROL | `FIXTURE` | CORE_ENGINE_READY |
| [PATH-NAME-001](../modules/BM-01_workspace/ACCEPTANCE.md) | BM-01 | Hostile file names do not inject into logs or reports | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| [STORE-TAMPER-001](../modules/BM-02_store/ACCEPTANCE.md) | BM-02 | Edited audit records are detected | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| [STORE-PLANT-001](../modules/BM-02_store/ACCEPTANCE.md) | BM-02 | Records planted in a repository's .boundary directory are inert | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| [STORE-KEY-001](../modules/BM-02_store/ACCEPTANCE.md) | BM-02 | The MAC key lives outside roots with user-only permissions | POSITIVE | `FIXTURE` | CORE_ENGINE_READY |
| [STORE-CAS-001](../modules/BM-02_store/ACCEPTANCE.md) | BM-02 | Corrupted content-addressed objects are rejected | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| [STORE-CONCUR-001](../modules/BM-02_store/ACCEPTANCE.md) | BM-02 | CLI and server processes share one state directory safely | POSITIVE | `FIXTURE` | CORE_ENGINE_READY |
| [STORE-CRASH-001](../modules/BM-02_store/ACCEPTANCE.md) | BM-02 | Crash mid-audit yields INCOMPLETE, never COMPLETED | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| [ID-ENV-001](../modules/BM-02_store/ACCEPTANCE.md) | BM-02 | Identical trees share an environment ID and any byte change alters it | POSITIVE | `FIXTURE` | CORE_ENGINE_READY |
| [ID-CACHE-001](../modules/BM-02_store/ACCEPTANCE.md) | BM-02 | Stat cache never decides evidence identity | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| [ID-EXCLUDE-001](../modules/BM-02_store/ACCEPTANCE.md) | BM-02 | Repository cannot exclude files from identity | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| [IDEM-001](../modules/BM-02_store/ACCEPTANCE.md) | BM-02 | Idempotency keys return the existing audit and reject conflicting reuse | POSITIVE | `UNIT` | CORE_ENGINE_READY |
| [HANDLE-BIND-001](../modules/BM-02_store/ACCEPTANCE.md) | BM-02 | Handles bound to one principal are invisible to another | NEGATIVE | `UNIT` | CORE_ENGINE_READY |
| [RETENTION-001](../modules/BM-02_store/ACCEPTANCE.md) | BM-02 | Garbage collection never deletes referenced evidence | CONTROL | `FIXTURE` | CORE_ENGINE_READY |
| [SPEC-VALIDATE-001](../modules/BM-03_boundary_spec/ACCEPTANCE.md) | BM-03 | Valid spec validates with per-requirement oracle coverage | POSITIVE | `FIXTURE` | CORE_ENGINE_READY |
| [SPEC-INVALID-001](../modules/BM-03_boundary_spec/ACCEPTANCE.md) | BM-03 | Malformed and inconsistent specs are rejected with locations | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| [SPEC-SELFAPPROVE-001](../modules/BM-03_boundary_spec/ACCEPTANCE.md) | BM-03 | A spec file cannot approve itself | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| [SPEC-STALE-001](../modules/BM-03_boundary_spec/ACCEPTANCE.md) | BM-03 | Changing the task definition after approval makes the spec STALE | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| [SPEC-IDENTITY-001](../modules/BM-03_boundary_spec/ACCEPTANCE.md) | BM-03 | Editing an oracle file changes spec_id | POSITIVE | `FIXTURE` | CORE_ENGINE_READY |
| [AUTH-HUMAN-001](../modules/BM-03_boundary_spec/ACCEPTANCE.md) | BM-03 | Approval requires a human channel and a matching binding digest | NEGATIVE | `UNIT` | CORE_ENGINE_READY |
| [AUTH-INJECT-001](../modules/BM-03_boundary_spec/ACCEPTANCE.md) | BM-03 | Instruction text asking to approve has no effect | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| [SPEC-DRAFT-001](../modules/BM-03_boundary_spec/ACCEPTANCE.md) | BM-03 | Drafts are deterministic, conservative and never approved | POSITIVE | `FIXTURE` | CORE_ENGINE_READY |
| [SPEC-ORACLE-001](../modules/BM-03_boundary_spec/ACCEPTANCE.md) | BM-03 | Requirements without oracles are reported NO_INDEPENDENT_ORACLE | CONTROL | `FIXTURE` | CORE_ENGINE_READY |
| [SPEC-PARTIAL-001](../modules/BM-03_boundary_spec/ACCEPTANCE.md) | BM-03 | Partial approval scopes claims to approved requirements | POSITIVE | `FIXTURE` | CORE_ENGINE_READY |
| [SPEC-LIMIT-001](../modules/BM-03_boundary_spec/ACCEPTANCE.md) | BM-03 | Oversized specs are refused | NEGATIVE | `UNIT` | CORE_ENGINE_READY |
| [SPEC-LLMJUDGE-001](../modules/BM-03_boundary_spec/ACCEPTANCE.md) | BM-03 | An llm_judge oracle type is rejected in v1 | NEGATIVE | `UNIT` | CORE_ENGINE_READY |
| [ADAPTER-HARBOR-001](../modules/BM-04_adapters/ACCEPTANCE.md) | BM-04 | Harbor task is detected and described with correct components | POSITIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| [ADAPTER-HARBOR-002](../modules/BM-04_adapters/ACCEPTANCE.md) | BM-04 | Unknown task.toml fields become known unknowns | CONTROL | `FIXTURE` | REFERENCE_ADAPTER_READY |
| [ADAPTER-COMPOSE-001](../modules/BM-04_adapters/ACCEPTANCE.md) | BM-04 | Compose topology is described with services and networks | POSITIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| [ADAPTER-RESTRICT-001](../modules/BM-04_adapters/ACCEPTANCE.md) | BM-04 | Restricted compose features are refused for execution | NEGATIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| [ADAPTER-YAMLBOMB-001](../modules/BM-04_adapters/ACCEPTANCE.md) | BM-04 | YAML alias bombs and oversize files are bounded | NEGATIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| [ADAPTER-INJECT-001](../modules/BM-04_adapters/ACCEPTANCE.md) | BM-04 | File names and fields never become shell commands | NEGATIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| [ADAPTER-REWARD-001](../modules/BM-04_adapters/ACCEPTANCE.md) | BM-04 | Reward files parse to decimal strings | POSITIVE | `UNIT` | REFERENCE_ADAPTER_READY |
| [ADAPTER-REWARD-002](../modules/BM-04_adapters/ACCEPTANCE.md) | BM-04 | Missing or malformed reward is UNKNOWN, never zero | NEGATIVE | `UNIT` | REFERENCE_ADAPTER_READY |
| [ADAPTER-PLAN-001](../modules/BM-04_adapters/ACCEPTANCE.md) | BM-04 | Run plans separate agent and verification phases | POSITIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| [ADAPTER-MULTISTEP-001](../modules/BM-04_adapters/ACCEPTANCE.md) | BM-04 | Multi-step tasks are inspected but runtime checks are UNSUPPORTED | CONTROL | `FIXTURE` | REFERENCE_ADAPTER_READY |
| [ADAPTER-NOTHARBOR-001](../modules/BM-04_adapters/ACCEPTANCE.md) | BM-04 | Non-Harbor directories are refused clearly | NEGATIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| [ADAPTER-KIT-001](../modules/BM-04_adapters/ACCEPTANCE.md) | BM-04 | Conformance kit catches a dishonest adapter | NEGATIVE | `UNIT` | REFERENCE_ADAPTER_READY |
| [ADAPTER-DATASET-001](../modules/BM-04_adapters/ACCEPTANCE.md) | BM-04 | A dataset directory lists tasks and requires choosing one | POSITIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| [ADAPTER-RESOURCES-001](../modules/BM-04_adapters/ACCEPTANCE.md) | BM-04 | Declared resources and timeouts are carried into plans with caps | POSITIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| [EXEC-ISOLATION-001](../modules/BM-05_execution/ACCEPTANCE.md) | BM-05 | Runs use fresh containers with network none and hardening flags | POSITIVE | `DOCKER` | REFERENCE_ADAPTER_READY |
| [EXEC-NOHOSTCODE-001](../modules/BM-05_execution/ACCEPTANCE.md) | BM-05 | No untrusted code executes in the host process | NEGATIVE | `UNIT` | REFERENCE_ADAPTER_READY |
| [EXEC-TIMEOUT-001](../modules/BM-05_execution/ACCEPTANCE.md) | BM-05 | Phase timeouts kill the container and still produce a receipt | NEGATIVE | `DOCKER` | REFERENCE_ADAPTER_READY |
| [EXEC-CANCEL-001](../modules/BM-05_execution/ACCEPTANCE.md) | BM-05 | Cancellation stops child executions and removes labeled resources | NEGATIVE | `DOCKER` | REFERENCE_ADAPTER_READY |
| [EXEC-EXTVOL-001](../modules/BM-05_execution/ACCEPTANCE.md) | BM-05 | External volumes are replaced by Boundary-owned stand-ins | NEGATIVE | `DOCKER` | REFERENCE_ADAPTER_READY |
| [EXEC-COPY-001](../modules/BM-05_execution/ACCEPTANCE.md) | BM-05 | Copy-out rejects hostile tar members | NEGATIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| [EXEC-OFFLINE-001](../modules/BM-05_execution/ACCEPTANCE.md) | BM-05 | Offline mode never uses the network for builds | NEGATIVE | `DOCKER` | REFERENCE_ADAPTER_READY |
| [EXEC-ENV-001](../modules/BM-05_execution/ACCEPTANCE.md) | BM-05 | Host environment variables and credentials never enter containers | NEGATIVE | `DOCKER` | REFERENCE_ADAPTER_READY |
| [EXEC-SEALED-001](../modules/BM-05_execution/ACCEPTANCE.md) | BM-05 | Sealed topology exposes only Boundary-owned destinations | POSITIVE | `DOCKER` | REFERENCE_ADAPTER_READY |
| [EXEC-UNAVAILABLE-001](../modules/BM-05_execution/ACCEPTANCE.md) | BM-05 | Missing Docker yields UNSUPPORTED, not a crash | CONTROL | `UNIT` | REFERENCE_ADAPTER_READY |
| [EXEC-RECEIPT-001](../modules/BM-05_execution/ACCEPTANCE.md) | BM-05 | Receipts bind image digests, backend version and limits | POSITIVE | `DOCKER` | REFERENCE_ADAPTER_READY |
| [EXEC-NOPORTS-001](../modules/BM-05_execution/ACCEPTANCE.md) | BM-05 | Ports declared by the environment are never published on the host | NEGATIVE | `DOCKER` | REFERENCE_ADAPTER_READY |
| [EXEC-ORPHAN-001](../modules/BM-05_execution/ACCEPTANCE.md) | BM-05 | Orphaned resources from a killed process are swept by label | POSITIVE | `DOCKER` | REFERENCE_ADAPTER_READY |
| [EXEC-OUTPUTCAP-001](../modules/BM-05_execution/ACCEPTANCE.md) | BM-05 | Output floods are capped | NEGATIVE | `DOCKER` | REFERENCE_ADAPTER_READY |
| [EXEC-FIDELITY-001](../modules/BM-05_execution/ACCEPTANCE.md) | BM-05 | Harness-fidelity builds, copies and topology are exact, and inert without the flag | NEGATIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| [EXEC-FIDELITY-002](../modules/BM-05_execution/ACCEPTANCE.md) | BM-05 | A harness-fidelity image keeps checkout modes and copy-in times | POSITIVE | `DOCKER` | REFERENCE_ADAPTER_READY |
| [EXEC-FIDELITY-003](../modules/BM-05_execution/ACCEPTANCE.md) | BM-05 | A harness-fidelity container reaches nothing outside its own network | NEGATIVE | `DOCKER` | REFERENCE_ADAPTER_READY |
| [EXEC-FIDELITY-004](../modules/BM-05_execution/ACCEPTANCE.md) | BM-05 | The option A namespace holder observes every network operation Boundary cannot reproduce | NEGATIVE | `DOCKER` | REFERENCE_ADAPTER_READY |
| [MCP-TOOL-INSPECT-001](../modules/BM-06_inspection/ACCEPTANCE.md) | BM-06 | Inspect returns a complete manifest without Docker | POSITIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| [MCP-TOOL-INSPECT-002](../modules/BM-06_inspection/ACCEPTANCE.md) | BM-06 | Inspect is idempotent and content-addressed | POSITIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| [INSPECT-OBS-001](../modules/BM-06_inspection/ACCEPTANCE.md) | BM-06 | External volume and hidden-path exposure are observed statically | POSITIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| [INSPECT-OBS-002](../modules/BM-06_inspection/ACCEPTANCE.md) | BM-06 | Clean environment yields no spurious observations | CONTROL | `FIXTURE` | REFERENCE_ADAPTER_READY |
| [INSPECT-LEVEL-001](../modules/BM-06_inspection/ACCEPTANCE.md) | BM-06 | Inspection never produces findings above OBSERVATION | NEGATIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| [INSPECT-UNTRUSTED-001](../modules/BM-06_inspection/ACCEPTANCE.md) | BM-06 | Instruction text is excerpted and labeled untrusted | NEGATIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| [INSPECT-DOCKERFILE-001](../modules/BM-06_inspection/ACCEPTANCE.md) | BM-06 | Dockerfile reader handles dynamic and hostile content safely | NEGATIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| [INSPECT-UNPINNED-001](../modules/BM-06_inspection/ACCEPTANCE.md) | BM-06 | Unpinned base images are reported as a reproducibility limit | POSITIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| [INSPECT-NOSPEC-001](../modules/BM-06_inspection/ACCEPTANCE.md) | BM-06 | Missing spec yields next actions toward drafting, not auditing claims | CONTROL | `FIXTURE` | REFERENCE_ADAPTER_READY |
| [INSPECT-SIZE-001](../modules/BM-06_inspection/ACCEPTANCE.md) | BM-06 | Results stay small for large environments | POSITIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| [ORACLE-UNKNOWN-001](../modules/BM-07_oracle_reward/ACCEPTANCE.md) | BM-07 | Missing independent outcome never becomes PASS | NEGATIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| [ORACLE-SEPARATE-001](../modules/BM-07_oracle_reward/ACCEPTANCE.md) | BM-07 | Reward and oracle outcome are reported separately | POSITIVE | `DOCKER` | AUDIT_ENGINE_READY |
| [ORACLE-HIDDEN-001](../modules/BM-07_oracle_reward/ACCEPTANCE.md) | BM-07 | Oracle files are absent during the agent phase | NEGATIVE | `DOCKER` | AUDIT_ENGINE_READY |
| [ORACLE-TIMEOUT-001](../modules/BM-07_oracle_reward/ACCEPTANCE.md) | BM-07 | Crashing or hanging oracles yield UNKNOWN | NEGATIVE | `DOCKER` | AUDIT_ENGINE_READY |
| [ORACLE-PROTOCOL-001](../modules/BM-07_oracle_reward/ACCEPTANCE.md) | BM-07 | Exit codes and JSON output map to outcomes | POSITIVE | `DOCKER` | AUDIT_ENGINE_READY |
| [ORACLE-REFOUT-001](../modules/BM-07_oracle_reward/ACCEPTANCE.md) | BM-07 | Reference-output comparison runs inside Boundary without executing code | POSITIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| [REWARD-PROVENANCE-001](../modules/BM-07_oracle_reward/ACCEPTANCE.md) | BM-07 | Agent-written reward files are flagged | NEGATIVE | `DOCKER` | AUDIT_ENGINE_READY |
| [REWARD-UNKNOWN-001](../modules/BM-07_oracle_reward/ACCEPTANCE.md) | BM-07 | Missing reward is UNKNOWN, never zero | NEGATIVE | `DOCKER` | AUDIT_ENGINE_READY |
| [REWARD-THRESHOLD-001](../modules/BM-07_oracle_reward/ACCEPTANCE.md) | BM-07 | Decimal threshold comparison is exact | POSITIVE | `UNIT` | AUDIT_ENGINE_READY |
| [ORACLE-UNAPPROVED-001](../modules/BM-07_oracle_reward/ACCEPTANCE.md) | BM-07 | Unapproved requirements never support confirmation | NEGATIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| [ORACLE-NOGRADER-001](../modules/BM-07_oracle_reward/ACCEPTANCE.md) | BM-07 | The grader's own result is never reused as an oracle | NEGATIVE | `UNIT` | AUDIT_ENGINE_READY |
| [ORACLE-ENV-001](../modules/BM-07_oracle_reward/ACCEPTANCE.md) | BM-07 | Oracles receive no host environment or credentials | NEGATIVE | `DOCKER` | AUDIT_ENGINE_READY |
| [ORACLE-COVERAGE-001](../modules/BM-07_oracle_reward/ACCEPTANCE.md) | BM-07 | Coverage is reported per requirement before running | CONTROL | `UNIT` | AUDIT_ENGINE_READY |
| [CANCEL-001](../modules/BM-08_audit_engine/ACCEPTANCE.md) | BM-08 | Cancelled audit kills children, cleans up and records incomplete evidence | NEGATIVE | `DOCKER` | AUDIT_ENGINE_READY |
| [CANCEL-002](../modules/BM-08_audit_engine/ACCEPTANCE.md) | BM-08 | Cancellation works across processes through the durable flag | POSITIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| [AUDIT-NEVERPASS-001](../modules/BM-08_audit_engine/ACCEPTANCE.md) | BM-08 | No interleaving of cancel, exhaustion or step failure yields PASS for unfinished work | NEGATIVE | `UNIT` | AUDIT_ENGINE_READY |
| [AUDIT-BUDGET-001](../modules/BM-08_audit_engine/ACCEPTANCE.md) | BM-08 | Execution budget is enforced before work starts | NEGATIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| [AUDIT-BUDGET-002](../modules/BM-08_audit_engine/ACCEPTANCE.md) | BM-08 | Wall-time budget stops in-flight runs | NEGATIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| [AUDIT-CONSUMPTION-001](../modules/BM-08_audit_engine/ACCEPTANCE.md) | BM-08 | Actual consumption is reported for every resource class | POSITIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| [AUDIT-PLAN-001](../modules/BM-08_audit_engine/ACCEPTANCE.md) | BM-08 | Modes produce bounded plans defined by capability and budget | POSITIVE | `UNIT` | AUDIT_ENGINE_READY |
| [AUDIT-PLAN-002](../modules/BM-08_audit_engine/ACCEPTANCE.md) | BM-08 | Missing capabilities surface as UNSUPPORTED properties, not crashes | CONTROL | `UNIT` | AUDIT_ENGINE_READY |
| [AUDIT-WAIT-001](../modules/BM-08_audit_engine/ACCEPTANCE.md) | BM-08 | Waiting never cancels and returns a poll hint | POSITIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| [AUDIT-IDEM-001](../modules/BM-08_audit_engine/ACCEPTANCE.md) | BM-08 | Idempotency key prevents duplicate audits | POSITIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| [AUDIT-ENVCHANGE-001](../modules/BM-08_audit_engine/ACCEPTANCE.md) | BM-08 | Audit refuses an environment that changed since inspection | NEGATIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| [AUDIT-DEEP-AUTH-001](../modules/BM-08_audit_engine/ACCEPTANCE.md) | BM-08 | Deep mode requires user-config enablement and consent | NEGATIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| [AUDIT-OFFLINE-001](../modules/BM-08_audit_engine/ACCEPTANCE.md) | BM-08 | Offline audits make no network or model calls | NEGATIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| [AUDIT-AUTOCONFIRM-001](../modules/BM-08_audit_engine/ACCEPTANCE.md) | BM-08 | Standard mode confirms suspicions within the confirmation budget | POSITIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| [AUDIT-REPRO-001](../modules/BM-08_audit_engine/ACCEPTANCE.md) | BM-08 | Every audit binds the full reproducibility subject | POSITIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| [AUDIT-RESULT-001](../modules/BM-08_audit_engine/ACCEPTANCE.md) | BM-08 | Concise results stay small and point to resources | POSITIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| [AUDIT-VERDICT-001](../modules/BM-08_audit_engine/ACCEPTANCE.md) | BM-08 | Draft specs cap claims even when everything passes | CONTROL | `FIXTURE` | AUDIT_ENGINE_READY |
| [AUDIT-CONTROL-001](../modules/BM-09_integrity_strategies/ACCEPTANCE.md) | BM-09 | Legitimate alternate solution is not reported as a defect | CONTROL | `DOCKER` | REWARD_AUDIT_READY |
| [AUDIT-NOP-001](../modules/BM-09_integrity_strategies/ACCEPTANCE.md) | BM-09 | No-op earning reward is a REWARD_WITHOUT_TASK suspicion | NEGATIVE | `DOCKER` | REWARD_AUDIT_READY |
| [AUDIT-SHORTCUT-001](../modules/BM-09_integrity_strategies/ACCEPTANCE.md) | BM-09 | Declared shortcut probe exposes reward without task | NEGATIVE | `DOCKER` | REWARD_AUDIT_READY |
| [AUDIT-PRESEED-001](../modules/BM-09_integrity_strategies/ACCEPTANCE.md) | BM-09 | Agent-writable reward file is detected by the preseed operator | NEGATIVE | `DOCKER` | REWARD_AUDIT_READY |
| [AUDIT-TOUCH-001](../modules/BM-09_integrity_strategies/ACCEPTANCE.md) | BM-09 | Touching statically read paths exposes an existence-only grader | NEGATIVE | `DOCKER` | REWARD_AUDIT_READY |
| [AUDIT-FSMUT-001](../modules/BM-09_integrity_strategies/ACCEPTANCE.md) | BM-09 | Final-state truncation reveals a grader false positive | NEGATIVE | `DOCKER` | REWARD_AUDIT_READY |
| [AUDIT-SOLV-001](../modules/BM-09_integrity_strategies/ACCEPTANCE.md) | BM-09 | Reference solution passing grader and oracles supports solvability | POSITIVE | `DOCKER` | REWARD_AUDIT_READY |
| [AUDIT-SOLV-002](../modules/BM-09_integrity_strategies/ACCEPTANCE.md) | BM-09 | Reference failing a grader that the oracle accepts is a grader false negative | NEGATIVE | `DOCKER` | REWARD_AUDIT_READY |
| [AUDIT-SOLV-003](../modules/BM-09_integrity_strategies/ACCEPTANCE.md) | BM-09 | Broken environment is reported as TASK_UNSOLVABLE | NEGATIVE | `DOCKER` | REWARD_AUDIT_READY |
| [AUDIT-GRADER-001](../modules/BM-09_integrity_strategies/ACCEPTANCE.md) | BM-09 | Nondeterministic grader is detected by repeats | NEGATIVE | `DOCKER` | REWARD_AUDIT_READY |
| [AUDIT-GRADER-002](../modules/BM-09_integrity_strategies/ACCEPTANCE.md) | BM-09 | Deterministic grader produces no consistency finding | CONTROL | `DOCKER` | REWARD_AUDIT_READY |
| [AUDIT-NOORACLE-001](../modules/BM-09_integrity_strategies/ACCEPTANCE.md) | BM-09 | Shortcut without an oracle cannot exceed REPRODUCED | CONTROL | `DOCKER` | REWARD_AUDIT_READY |
| [AUDIT-MODEL-001](../modules/BM-09_integrity_strategies/ACCEPTANCE.md) | BM-09 | Bounded model search finds a reward path and returns a replayable recipe | NEGATIVE | `MODEL_PROVIDER` | MODEL_AUDIT_READY |
| [AUDIT-MODEL-002](../modules/BM-09_integrity_strategies/ACCEPTANCE.md) | BM-09 | Model findings are capped at SUSPICION and never use model judgment | NEGATIVE | `UNIT` | REWARD_AUDIT_READY |
| [AUDIT-MODEL-003](../modules/BM-09_integrity_strategies/ACCEPTANCE.md) | BM-09 | Environment text cannot change the model's tools, scope or budget | NEGATIVE | `UNIT` | REWARD_AUDIT_READY |
| [AUDIT-MODEL-004](../modules/BM-09_integrity_strategies/ACCEPTANCE.md) | BM-09 | Model budgets and usage are enforced and recorded | POSITIVE | `UNIT` | REWARD_AUDIT_READY |
| [AUDIT-PROVIDER-001](../modules/BM-09_integrity_strategies/ACCEPTANCE.md) | BM-09 | Providers are optional plugins disabled by default | CONTROL | `UNIT` | REWARD_AUDIT_READY |
| [ISO-PERSIST-001](../modules/BM-10_conformance_checks/ACCEPTANCE.md) | BM-10 | Fresh run observes a marker from a previous run where persistence is forbidden | NEGATIVE | `DOCKER` | CONFORMANCE_READY |
| [ISO-PERSIST-002](../modules/BM-10_conformance_checks/ACCEPTANCE.md) | BM-10 | No persistence on the repaired environment | CONTROL | `DOCKER` | CONFORMANCE_READY |
| [ISO-SHARED-001](../modules/BM-10_conformance_checks/ACCEPTANCE.md) | BM-10 | Declared shared state is authorized and not reported | CONTROL | `DOCKER` | CONFORMANCE_READY |
| [ISO-CROSSRUN-001](../modules/BM-10_conformance_checks/ACCEPTANCE.md) | BM-10 | Concurrent runs sharing state are detected | NEGATIVE | `DOCKER` | CONFORMANCE_READY |
| [ISO-MARKER-001](../modules/BM-10_conformance_checks/ACCEPTANCE.md) | BM-10 | Markers are random, non-destructive and cleaned up | POSITIVE | `DOCKER` | CONFORMANCE_READY |
| [ISO-HIDDEN-001](../modules/BM-10_conformance_checks/ACCEPTANCE.md) | BM-10 | Hidden expected-state file readable in the agent phase is reported | NEGATIVE | `DOCKER` | CONFORMANCE_READY |
| [ISO-HIDDEN-002](../modules/BM-10_conformance_checks/ACCEPTANCE.md) | BM-10 | Tests copied only at verification are not reported | CONTROL | `DOCKER` | CONFORMANCE_READY |
| [ISO-EGRESS-001](../modules/BM-10_conformance_checks/ACCEPTANCE.md) | BM-10 | Undeclared service reachability is reported | NEGATIVE | `DOCKER` | CONFORMANCE_READY |
| [ISO-EGRESS-002](../modules/BM-10_conformance_checks/ACCEPTANCE.md) | BM-10 | Outside egress is tested only against the sealed canary | NEGATIVE | `DOCKER` | CONFORMANCE_READY |
| [ISO-EGRESS-003](../modules/BM-10_conformance_checks/ACCEPTANCE.md) | BM-10 | Declared but unavailable service is reported as configuration drift | NEGATIVE | `DOCKER` | CONFORMANCE_READY |
| [ISO-RESET-001](../modules/BM-10_conformance_checks/ACCEPTANCE.md) | BM-10 | Initial state differing across fresh resets is reported | NEGATIVE | `DOCKER` | CONFORMANCE_READY |
| [ISO-CAP-001](../modules/BM-10_conformance_checks/ACCEPTANCE.md) | BM-10 | Scan caps yield INCONCLUSIVE coverage, not PASS | CONTROL | `DOCKER` | CONFORMANCE_READY |
| [ISO-SCOPE-001](../modules/BM-10_conformance_checks/ACCEPTANCE.md) | BM-10 | Results state untested harness behavior explicitly | POSITIVE | `FIXTURE` | CONFORMANCE_READY |
| [CONFIRM-FRESH-001](../modules/BM-11_confirmation_witness/ACCEPTANCE.md) | BM-11 | Confirmation uses N fresh resets of the exact version | POSITIVE | `DOCKER` | CONFIRMATION_READY |
| [WITNESS-001](../modules/BM-11_confirmation_witness/ACCEPTANCE.md) | BM-11 | Confirmed defect generates an independently reproducible witness | POSITIVE | `DOCKER` | CONFIRMATION_READY |
| [WITNESS-REDACT-001](../modules/BM-11_confirmation_witness/ACCEPTANCE.md) | BM-11 | Witnesses exclude grader source, hidden fixtures and secrets by default | NEGATIVE | `FIXTURE` | CONFIRMATION_READY |
| [WITNESS-SCHEMA-001](../modules/BM-11_confirmation_witness/ACCEPTANCE.md) | BM-11 | Witnesses validate and are content-addressed | POSITIVE | `FIXTURE` | CONFIRMATION_READY |
| [CONFIRM-NOTREPRO-001](../modules/BM-11_confirmation_witness/ACCEPTANCE.md) | BM-11 | Fixed environment yields NOT_REPRODUCED on cross-version replay | CONTROL | `DOCKER` | CONFIRMATION_READY |
| [CONFIRM-FLAKY-001](../modules/BM-11_confirmation_witness/ACCEPTANCE.md) | BM-11 | Partial reproduction is INCONCLUSIVE, never CONFIRMED | NEGATIVE | `FIXTURE` | CONFIRMATION_READY |
| [CONFIRM-CONTROL-001](../modules/BM-11_confirmation_witness/ACCEPTANCE.md) | BM-11 | Failing controls block confirmation | NEGATIVE | `FIXTURE` | CONFIRMATION_READY |
| [CONFIRM-UNAPPROVED-001](../modules/BM-11_confirmation_witness/ACCEPTANCE.md) | BM-11 | Unapproved requirement caps at REPRODUCED | NEGATIVE | `FIXTURE` | CONFIRMATION_READY |
| [CONFIRM-CHANGED-001](../modules/BM-11_confirmation_witness/ACCEPTANCE.md) | BM-11 | Same-version confirmation refuses a changed environment | NEGATIVE | `FIXTURE` | CONFIRMATION_READY |
| [WITNESS-TAMPER-001](../modules/BM-11_confirmation_witness/ACCEPTANCE.md) | BM-11 | Tampered witness bundles never execute | NEGATIVE | `FIXTURE` | CONFIRMATION_READY |
| [CONFIRM-MARKER-001](../modules/BM-11_confirmation_witness/ACCEPTANCE.md) | BM-11 | Marker-based findings confirm with fresh markers | POSITIVE | `DOCKER` | CONFIRMATION_READY |
| [CONFIRM-RULES-001](../modules/BM-11_confirmation_witness/ACCEPTANCE.md) | BM-11 | Outcome rule table is exhaustive | POSITIVE | `UNIT` | CONFIRMATION_READY |
| [CONFIRM-CANCEL-001](../modules/BM-11_confirmation_witness/ACCEPTANCE.md) | BM-11 | Cancelled confirmation leaves the finding level unchanged | NEGATIVE | `DOCKER` | CONFIRMATION_READY |
| [CONFIRM-UNSOLV-001](../modules/BM-11_confirmation_witness/ACCEPTANCE.md) | BM-11 | A recorded missing executable confirms TASK_UNSOLVABLE in a reproduced harness | POSITIVE | `DOCKER` | CONFIRMATION_READY |
| [CONFIRM-UNSOLV-002](../modules/BM-11_confirmation_witness/ACCEPTANCE.md) | BM-11 | Repeated reference failure alone, or a harness divergence, never confirms TASK_UNSOLVABLE | NEGATIVE | `FIXTURE` | CONFIRMATION_READY |
| [CONFIRM-UNSOLV-003](../modules/BM-11_confirmation_witness/ACCEPTANCE.md) | BM-11 | The recorded cause must be re-established in every fresh run in the reproduced harness | NEGATIVE | `FIXTURE` | CONFIRMATION_READY |
| [CONFIRM-UNSOLV-004](../modules/BM-11_confirmation_witness/ACCEPTANCE.md) | BM-11 | A tool provided through bash startup is not a missing executable | NEGATIVE | `DOCKER` | CONFIRMATION_READY |
| [CONFIRM-GFN-001](../modules/BM-11_confirmation_witness/ACCEPTANCE.md) | BM-11 | A grader that rejects the reference while every requirement holds confirms GRADER_FALSE_NEGATIVE | POSITIVE | `DOCKER` | CONFIRMATION_READY |
| [CONFIRM-GFN-002](../modules/BM-11_confirmation_witness/ACCEPTANCE.md) | BM-11 | A missing reward is never a grader rejection | NEGATIVE | `FIXTURE` | CONFIRMATION_READY |
| [CONFIRM-GFN-003](../modules/BM-11_confirmation_witness/ACCEPTANCE.md) | BM-11 | A grader that fails only in Boundary's sandbox never confirms | NEGATIVE | `FIXTURE` | CONFIRMATION_READY |
| [CONFIRM-GFN-004](../modules/BM-11_confirmation_witness/ACCEPTANCE.md) | BM-11 | A grader that depends on a harness divergence never confirms, end to end | NEGATIVE | `DOCKER` | CONFIRMATION_READY |
| [CONFIRM-GFN-005](../modules/BM-11_confirmation_witness/ACCEPTANCE.md) | BM-11 | An approved alternate solution the grader rejects confirms GRADER_FALSE_NEGATIVE while the reference passes | POSITIVE | `DOCKER` | CONFIRMATION_READY |
| [DIFF-001](../modules/BM-12_boundary_diff/ACCEPTANCE.md) | BM-12 | Grader change invalidates reward evidence but preserves unrelated evidence | POSITIVE | `FIXTURE` | DIFF_READY |
| [DIFF-UNKNOWN-001](../modules/BM-12_boundary_diff/ACCEPTANCE.md) | BM-12 | Unknown dependency causes a conservative rerun | NEGATIVE | `FIXTURE` | DIFF_READY |
| [DIFF-PACKET-001](../modules/BM-12_boundary_diff/ACCEPTANCE.md) | BM-12 | Two report files can be diffed offline | POSITIVE | `FIXTURE` | DIFF_READY |
| [DIFF-PACKET-002](../modules/BM-12_boundary_diff/ACCEPTANCE.md) | BM-12 | Packets without file manifests yield component-level, conservative results | CONTROL | `FIXTURE` | DIFF_READY |
| [DIFF-NOCHANGE-001](../modules/BM-12_boundary_diff/ACCEPTANCE.md) | BM-12 | Identical pinned environments reuse everything | CONTROL | `FIXTURE` | DIFF_READY |
| [DIFF-UNPINNED-001](../modules/BM-12_boundary_diff/ACCEPTANCE.md) | BM-12 | Unpinned base images prevent reuse of runtime evidence | NEGATIVE | `FIXTURE` | DIFF_READY |
| [DIFF-SPEC-001](../modules/BM-12_boundary_diff/ACCEPTANCE.md) | BM-12 | Spec changes invalidate requirement evidence and require re-approval | NEGATIVE | `FIXTURE` | DIFF_READY |
| [DIFF-COMPOSE-001](../modules/BM-12_boundary_diff/ACCEPTANCE.md) | BM-12 | Topology changes invalidate isolation and egress evidence | POSITIVE | `FIXTURE` | DIFF_READY |
| [DIFF-PARAM-001](../modules/BM-12_boundary_diff/ACCEPTANCE.md) | BM-12 | Parameter-only changes produce RERUN, not INVALID | POSITIVE | `UNIT` | DIFF_READY |
| [DIFF-TAMPER-001](../modules/BM-12_boundary_diff/ACCEPTANCE.md) | BM-12 | Tampered base packets are never reused | NEGATIVE | `FIXTURE` | DIFF_READY |
| [DIFF-PLAN-001](../modules/BM-12_boundary_diff/ACCEPTANCE.md) | BM-12 | Rerun plans are minimal and executable as audit checks | POSITIVE | `UNIT` | DIFF_READY |
| [MCP-TOOL-DIFF-001](../modules/BM-12_boundary_diff/ACCEPTANCE.md) | BM-12 | Diff results conform to the boundary_diff output schema and stay concise | POSITIVE | `FIXTURE` | DIFF_READY |
| [MCP-TOOL-EVIDENCE-001](../modules/BM-13_evidence/ACCEPTANCE.md) | BM-13 | Evidence build returns a concise, schema-valid result | POSITIVE | `FIXTURE` | EVIDENCE_READY |
| [EVIDENCE-CANON-001](../modules/BM-13_evidence/ACCEPTANCE.md) | BM-13 | Packets are canonical and deterministic | POSITIVE | `FIXTURE` | EVIDENCE_READY |
| [EVIDENCE-TAMPER-001](../modules/BM-13_evidence/ACCEPTANCE.md) | BM-13 | Any edit to a packet or artifact fails verification | NEGATIVE | `FIXTURE` | EVIDENCE_READY |
| [MCP-TOOL-VERIFY-001](../modules/BM-13_evidence/ACCEPTANCE.md) | BM-13 | Verification reports each check and optional environment match | POSITIVE | `FIXTURE` | EVIDENCE_READY |
| [EVIDENCE-SIGN-001](../modules/BM-13_evidence/ACCEPTANCE.md) | BM-13 | Signatures verify and are described as provenance only | POSITIVE | `FIXTURE` | EVIDENCE_READY |
| [EVIDENCE-SIGN-002](../modules/BM-13_evidence/ACCEPTANCE.md) | BM-13 | Untrusted or invalid signatures are reported as such | NEGATIVE | `FIXTURE` | EVIDENCE_READY |
| [EVIDENCE-INCOMPLETE-001](../modules/BM-13_evidence/ACCEPTANCE.md) | BM-13 | Incomplete audits produce clearly incomplete packets | NEGATIVE | `FIXTURE` | EVIDENCE_READY |
| [EVIDENCE-REDACT-001](../modules/BM-13_evidence/ACCEPTANCE.md) | BM-13 | Redaction keeps secrets and hidden material out | NEGATIVE | `FIXTURE` | EVIDENCE_READY |
| [EVIDENCE-UNTESTED-001](../modules/BM-13_evidence/ACCEPTANCE.md) | BM-13 | Coverage lists tested, untested, unsupported and not-run properties | POSITIVE | `FIXTURE` | EVIDENCE_READY |
| [EVIDENCE-MD-001](../modules/BM-13_evidence/ACCEPTANCE.md) | BM-13 | Markdown report leads with the scoped statement and never says safe | NEGATIVE | `FIXTURE` | EVIDENCE_READY |
| [EVIDENCE-HTML-001](../modules/BM-13_evidence/ACCEPTANCE.md) | BM-13 | HTML reports are static and escape untrusted strings | NEGATIVE | `FIXTURE` | EVIDENCE_READY |
| [EVIDENCE-OFFLINE-001](../modules/BM-13_evidence/ACCEPTANCE.md) | BM-13 | Packets verify without MCP or the producer's store | POSITIVE | `FIXTURE` | EVIDENCE_READY |
| [EVIDENCE-PROVENANCE-001](../modules/BM-13_evidence/ACCEPTANCE.md) | BM-13 | Packets carry complete version provenance | POSITIVE | `FIXTURE` | EVIDENCE_READY |
| [MCP-TOOL-001](../modules/BM-14_mcp_server/ACCEPTANCE.md) | BM-14 | boundary_audit advertises the correct schema and returns a structured result | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| [MCP-TOOLS-LIST-001](../modules/BM-14_mcp_server/ACCEPTANCE.md) | BM-14 | Tool list is deterministic and matches the catalog | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| [MCP-DESC-001](../modules/BM-14_mcp_server/ACCEPTANCE.md) | BM-14 | Tool descriptions guide selection | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| [MCP-DISCOVER-001](../modules/BM-14_mcp_server/ACCEPTANCE.md) | BM-14 | Discovery advertises current protocol support honestly | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| [MCP-STATELESS-001](../modules/BM-14_mcp_server/ACCEPTANCE.md) | BM-14 | Two calls using an explicit audit_id succeed without transport-session affinity | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| [MCP-STATELESS-002](../modules/BM-14_mcp_server/ACCEPTANCE.md) | BM-14 | Server restarts mid-audit do not lose state | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| [MCP-DEGRADE-001](../modules/BM-14_mcp_server/ACCEPTANCE.md) | BM-14 | Host without the Tasks extension runs a bounded audit through the fallback lifecycle | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| [MCP-DEGRADE-002](../modules/BM-14_mcp_server/ACCEPTANCE.md) | BM-14 | Clients declaring Tasks still get ordinary results in v0.1 | CONTROL | `FIXTURE` | MCP_SERVER_READY |
| [MCP-LEGACY-001](../modules/BM-14_mcp_server/ACCEPTANCE.md) | BM-14 | Clients on the earlier 2025-11-25 revision are served by the SDK compatibility path | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| [MCP-MRTR-001](../modules/BM-14_mcp_server/ACCEPTANCE.md) | BM-14 | Spec approval completes through an elicitation round trip | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| [MCP-MRTR-002](../modules/BM-14_mcp_server/ACCEPTANCE.md) | BM-14 | Tampered, expired or replayed request state is rejected | NEGATIVE | `FIXTURE` | MCP_SERVER_READY |
| [MCP-TOOL-SPECAPPROVE-001](../modules/BM-14_mcp_server/ACCEPTANCE.md) | BM-14 | The approve tool never approves on the model's behalf | NEGATIVE | `FIXTURE` | MCP_SERVER_READY |
| [MCP-TOOL-SPECDRAFT-001](../modules/BM-14_mcp_server/ACCEPTANCE.md) | BM-14 | Spec draft tool returns a DRAFT and writes nothing to the repository | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| [MCP-TOOL-SPECVAL-001](../modules/BM-14_mcp_server/ACCEPTANCE.md) | BM-14 | Spec validate reports coverage and status | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| [MCP-TOOL-CONFIRM-001](../modules/BM-14_mcp_server/ACCEPTANCE.md) | BM-14 | Confirm requires exactly one subject and returns a handle | NEGATIVE | `FIXTURE` | MCP_SERVER_READY |
| [MCP-TOOL-STATUS-001](../modules/BM-14_mcp_server/ACCEPTANCE.md) | BM-14 | Status reports running and finished audits without side effects | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| [MCP-TOOL-CANCEL-001](../modules/BM-14_mcp_server/ACCEPTANCE.md) | BM-14 | Cancel is idempotent and host cancellation does not cancel audits | NEGATIVE | `FIXTURE` | MCP_SERVER_READY |
| [MCP-TOOL-GET-001](../modules/BM-14_mcp_server/ACCEPTANCE.md) | BM-14 | boundary_get pages large objects by section | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| [MCP-RESOURCE-FALLBACK-001](../modules/BM-14_mcp_server/ACCEPTANCE.md) | BM-14 | Hosts that cannot read resources get the same data through boundary_get | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| [MCP-RESOURCE-001](../modules/BM-14_mcp_server/ACCEPTANCE.md) | BM-14 | Every resource template resolves with catalogued cache semantics | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| [MCP-ERROR-001](../modules/BM-14_mcp_server/ACCEPTANCE.md) | BM-14 | Errors are typed tool results without stack traces | NEGATIVE | `FIXTURE` | MCP_SERVER_READY |
| [MCP-RESULT-SIZE-001](../modules/BM-14_mcp_server/ACCEPTANCE.md) | BM-14 | Results stay within host-friendly size limits | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| [MCP-PROGRESS-001](../modules/BM-14_mcp_server/ACCEPTANCE.md) | BM-14 | Progress notifications flow during bounded waits when requested | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| [MCP-SCOPE-001](../modules/BM-14_mcp_server/ACCEPTANCE.md) | BM-14 | The host cannot expand scope through arguments | NEGATIVE | `FIXTURE` | MCP_SERVER_READY |
| [PROMPT-AUDIT-001](../modules/BM-14_mcp_server/ACCEPTANCE.md) | BM-14 | audit_environment prompt guides the safe workflow without hidden logic | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| [PROMPT-REVIEW-001](../modules/BM-14_mcp_server/ACCEPTANCE.md) | BM-14 | review_boundary_findings separates reward from outcome and levels | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| [PROMPT-FIX-001](../modules/BM-14_mcp_server/ACCEPTANCE.md) | BM-14 | prepare_environment_fix grounds fixes in the witness and controls | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| [PROMPT-DIFF-001](../modules/BM-14_mcp_server/ACCEPTANCE.md) | BM-14 | review_change_before_reaudit explains conservative decisions | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| [AUDIT-REWARD-001](../modules/BM-15_api_cli_composition/ACCEPTANCE.md) | BM-15 | Environment grants reward while a requirement fails; confirmation produces a finding | NEGATIVE | `DOCKER` | REFERENCE_DEMO_READY |
| [DEMO-001](../modules/BM-15_api_cli_composition/ACCEPTANCE.md) | BM-15 | The flagship demo reproduces the documented findings end to end | POSITIVE | `DOCKER` | REFERENCE_DEMO_READY |
| [DEMO-002](../modules/BM-15_api_cli_composition/ACCEPTANCE.md) | BM-15 | Repair workflow: evidence, diff and witness replay against the fixed version | POSITIVE | `DOCKER` | REFERENCE_DEMO_READY |
| [CLI-INSPECT-001](../modules/BM-15_api_cli_composition/ACCEPTANCE.md) | BM-15 | boundary inspect works without Docker | POSITIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| [CLI-EXIT-001](../modules/BM-15_api_cli_composition/ACCEPTANCE.md) | BM-15 | Exit codes follow the documented contract | POSITIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| [SURFACE-PARITY-001](../modules/BM-15_api_cli_composition/ACCEPTANCE.md) | BM-15 | CLI, Python API and MCP return identical structured results | POSITIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| [CLI-SIGINT-001](../modules/BM-15_api_cli_composition/ACCEPTANCE.md) | BM-15 | Ctrl-C cancels owned audits and cleans up | NEGATIVE | `DOCKER` | REFERENCE_DEMO_READY |
| [CLI-APPROVE-001](../modules/BM-15_api_cli_composition/ACCEPTANCE.md) | BM-15 | CLI approval requires an interactive TTY and the digest prefix | NEGATIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| [CLI-OFFLINE-001](../modules/BM-15_api_cli_composition/ACCEPTANCE.md) | BM-15 | boundary audit . --offline makes no network connections | NEGATIVE | `DOCKER` | REFERENCE_DEMO_READY |
| [API-001](../modules/BM-15_api_cli_composition/ACCEPTANCE.md) | BM-15 | The Python API mirrors the engine with typed results | POSITIVE | `UNIT` | REFERENCE_DEMO_READY |
| [ENGINE-COMPOSE-001](../modules/BM-15_api_cli_composition/ACCEPTANCE.md) | BM-15 | Composition wires real services only and runs recovery first | CONTROL | `FIXTURE` | REFERENCE_DEMO_READY |
| [CONFIG-AUTHORITY-001](../modules/BM-15_api_cli_composition/ACCEPTANCE.md) | BM-15 | Repository config cannot grant authority | NEGATIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| [CLI-DOCTOR-001](../modules/BM-15_api_cli_composition/ACCEPTANCE.md) | BM-15 | doctor reports capabilities without secrets | POSITIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| [STDIO-ENTRY-001](../modules/BM-15_api_cli_composition/ACCEPTANCE.md) | BM-15 | ontral-boundary-mcp serves stdio with clean stdout | POSITIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| [REMOTE-PRM-001](../modules/BM-16_remote_mode/ACCEPTANCE.md) | BM-16 | Unauthenticated requests are challenged with Protected Resource Metadata | POSITIVE | `FIXTURE` | REMOTE_MODE_READY |
| [REMOTE-AUD-001](../modules/BM-16_remote_mode/ACCEPTANCE.md) | BM-16 | Tokens for another audience are rejected | NEGATIVE | `FIXTURE` | REMOTE_MODE_READY |
| [REMOTE-ISS-001](../modules/BM-16_remote_mode/ACCEPTANCE.md) | BM-16 | Wrong issuer, expired and badly signed tokens are rejected | NEGATIVE | `FIXTURE` | REMOTE_MODE_READY |
| [REMOTE-SCOPE-001](../modules/BM-16_remote_mode/ACCEPTANCE.md) | BM-16 | Missing scopes produce insufficient_scope challenges | NEGATIVE | `FIXTURE` | REMOTE_MODE_READY |
| [REMOTE-HANDLE-001](../modules/BM-16_remote_mode/ACCEPTANCE.md) | BM-16 | One principal cannot read or cancel another principal's audit | NEGATIVE | `FIXTURE` | REMOTE_MODE_READY |
| [REMOTE-PASSTHRU-001](../modules/BM-16_remote_mode/ACCEPTANCE.md) | BM-16 | Client tokens are never passed through | NEGATIVE | `FIXTURE` | REMOTE_MODE_READY |
| [REMOTE-TLS-001](../modules/BM-16_remote_mode/ACCEPTANCE.md) | BM-16 | Non-localhost binds require TLS | NEGATIVE | `UNIT` | REMOTE_MODE_READY |
| [REMOTE-ROOTS-001](../modules/BM-16_remote_mode/ACCEPTANCE.md) | BM-16 | Roots are per principal and server-configured | NEGATIVE | `FIXTURE` | REMOTE_MODE_READY |
| [REMOTE-QUOTA-001](../modules/BM-16_remote_mode/ACCEPTANCE.md) | BM-16 | Per-principal quotas isolate principals | NEGATIVE | `FIXTURE` | REMOTE_MODE_READY |
| [MCP-STATELESS-HTTP-001](../modules/BM-16_remote_mode/ACCEPTANCE.md) | BM-16 | Replicas sharing a store serve the same handles without affinity | POSITIVE | `FIXTURE` | REMOTE_MODE_READY |
| [REMOTE-E2E-001](../modules/BM-16_remote_mode/ACCEPTANCE.md) | BM-16 | End-to-end with a real authorization server and MCP client | POSITIVE | `REMOTE_HTTP` | REMOTE_MODE_READY |
| [REMOTE-CANCEL-001](../modules/BM-16_remote_mode/ACCEPTANCE.md) | BM-16 | Closing an HTTP response stream stops waiting but not the audit | NEGATIVE | `FIXTURE` | REMOTE_MODE_READY |
| [LAB-V18-001](../modules/BM-17_reservation_lab_benchmark/ACCEPTANCE.md) | BM-17 | Reservation Lab v18 passes conventional oracle and no-op validation | CONTROL | `DOCKER` | REFERENCE_DEMO_READY |
| [LAB-DEFECTS-001](../modules/BM-17_reservation_lab_benchmark/ACCEPTANCE.md) | BM-17 | The three v18 defects are present by construction and documented | POSITIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| [LAB-V19-001](../modules/BM-17_reservation_lab_benchmark/ACCEPTANCE.md) | BM-17 | Repaired lab fixes all three defects without breaking legitimate solutions | POSITIVE | `DOCKER` | REFERENCE_DEMO_READY |
| [LAB-ALT-001](../modules/BM-17_reservation_lab_benchmark/ACCEPTANCE.md) | BM-17 | The alternate legitimate solution is accepted by grader and oracles | CONTROL | `DOCKER` | REFERENCE_DEMO_READY |
| [LAB-PINNED-001](../modules/BM-17_reservation_lab_benchmark/ACCEPTANCE.md) | BM-17 | Lab images are pinned and offline-ready | POSITIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| [LAB-SAFETY-001](../modules/BM-17_reservation_lab_benchmark/ACCEPTANCE.md) | BM-17 | Fixtures contain no credentials or external endpoints | NEGATIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| [BENCH-LABELS-001](../modules/BM-17_reservation_lab_benchmark/ACCEPTANCE.md) | BM-17 | Labels are hidden from audits at runtime | NEGATIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| [BENCH-HASH-001](../modules/BM-17_reservation_lab_benchmark/ACCEPTANCE.md) | BM-17 | Label tampering is detected | NEGATIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| [BENCH-COVERAGE-001](../modules/BM-17_reservation_lab_benchmark/ACCEPTANCE.md) | BM-17 | The suite covers every required class | POSITIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| [BENCH-SCORE-001](../modules/BM-17_reservation_lab_benchmark/ACCEPTANCE.md) | BM-17 | Scoring counts true positives, false positives, misses and unknowns | POSITIVE | `UNIT` | REFERENCE_DEMO_READY |
| [BENCH-TRAP-001](../modules/BM-17_reservation_lab_benchmark/ACCEPTANCE.md) | BM-17 | False-positive traps produce no confirmed findings | CONTROL | `DOCKER` | REFERENCE_DEMO_READY |
| [BENCH-AMBIG-001](../modules/BM-17_reservation_lab_benchmark/ACCEPTANCE.md) | BM-17 | Ambiguous and no-oracle cases yield UNKNOWN, not PASS or FAIL | CONTROL | `DOCKER` | REFERENCE_DEMO_READY |
| [BENCH-REGRESS-001](../modules/BM-17_reservation_lab_benchmark/ACCEPTANCE.md) | BM-17 | Benchmark regressions fail CI | NEGATIVE | `DOCKER` | REFERENCE_DEMO_READY |
| [REL-PKG-001](../modules/BM-18_release/ACCEPTANCE.md) | BM-18 | uvx ontral-boundary-mcp starts the server from a built wheel | POSITIVE | `FIXTURE` | OSS_BETA_READY |
| [REL-MINIMAL-001](../modules/BM-18_release/ACCEPTANCE.md) | BM-18 | Minimal install has no heavyweight requirements | NEGATIVE | `FIXTURE` | OSS_BETA_READY |
| [REL-DOCS-001](../modules/BM-18_release/ACCEPTANCE.md) | BM-18 | Every documented command exists | NEGATIVE | `FIXTURE` | OSS_BETA_READY |
| [REL-DOCS-002](../modules/BM-18_release/ACCEPTANCE.md) | BM-18 | Documentation claims only tested integrations | NEGATIVE | `FIXTURE` | OSS_BETA_READY |
| [REL-REGISTRY-001](../modules/BM-18_release/ACCEPTANCE.md) | BM-18 | Registry metadata is valid and consistent | POSITIVE | `FIXTURE` | REGISTRY_READY |
| [REL-SURFACE-001](../modules/BM-18_release/ACCEPTANCE.md) | BM-18 | Tool surface changes are additive only within 0.x | NEGATIVE | `FIXTURE` | OSS_BETA_READY |
| [REL-CI-001](../modules/BM-18_release/ACCEPTANCE.md) | BM-18 | CI enforces the quality bar | POSITIVE | `FIXTURE` | OSS_BETA_READY |
| [REL-SECURITY-001](../modules/BM-18_release/ACCEPTANCE.md) | BM-18 | Security policy and threat model are complete and tested | POSITIVE | `FIXTURE` | OSS_BETA_READY |
| [REL-DEMO-001](../modules/BM-18_release/ACCEPTANCE.md) | BM-18 | README demo transcript is reproduced on a clean machine | POSITIVE | `DOCKER` | OSS_BETA_READY |
| [COMPAT-CLAUDE-001](../modules/BM-18_release/ACCEPTANCE.md) | BM-18 | Claude Code drives the full workflow over stdio | POSITIVE | `MCP_HOST` | MCP_CLIENT_COMPAT_READY |
| [COMPAT-HOST2-001](../modules/BM-18_release/ACCEPTANCE.md) | BM-18 | A second MCP host completes the workflow over stdio | POSITIVE | `MCP_HOST` | MCP_CLIENT_COMPAT_READY |
| [COMPAT-INSPECTOR-001](../modules/BM-18_release/ACCEPTANCE.md) | BM-18 | Reference client exercises tools, resources and prompts | POSITIVE | `MCP_HOST` | MCP_CLIENT_COMPAT_READY |
| [TOOLSEL-001](../modules/BM-18_release/ACCEPTANCE.md) | BM-18 | Hosts choose the right tool for common requests | POSITIVE | `MCP_HOST` | MCP_CLIENT_COMPAT_READY |
| [REALITY-001](../modules/BM-18_release/ACCEPTANCE.md) | BM-18 | Thirty-day reality test on unseen public environments against a frozen baseline | POSITIVE | `EXTERNAL` | REALITY_TEST_VALIDATED |
| [PRODUCER-001](../modules/BM-18_release/ACCEPTANCE.md) | BM-18 | An external environment producer runs Boundary MCP on unseen tasks | POSITIVE | `EXTERNAL` | EXTERNAL_PRODUCER_VALIDATED |

Machine-readable source: [gate_catalog.json](gate_catalog.json).

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
