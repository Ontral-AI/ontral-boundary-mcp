# 04 — Adapter and backend interfaces

Owner: BM-00. Implementations: BM-04 (adapters), BM-05 (backend), BM-09 and BM-10 (strategies), BM-13 (exporters), provider plugins (BM-09).

```python
@dataclass(frozen=True)
class AdapterCapabilities:
    supports_fresh_reset: bool = False
    supports_reference_solution: bool = False
    supports_nop_control: bool = False
    supports_gold_actions: bool = False
    supports_independent_oracle: bool = False
    supports_hidden_oracle: bool = False
    supports_network_policy: bool = False
    supports_multi_container: bool = False
    supports_multi_step: bool = False
    supports_separate_verifier: bool = False

class EnvironmentAdapter(Protocol):
    name: str
    version: str
    def detect(self, root: SafePath) -> DetectResult: ...
    def describe(self, root: SafePath, walk: list[FileEntry]) -> AdapterDescription: ...
    def plan(self, desc: AdapterDescription, kind: RunKind, options: PlanOptions) -> RunPlan: ...
    def capabilities(self, desc: AdapterDescription) -> AdapterCapabilities: ...

class TaskLoader(Protocol):
    def list_tasks(self, root: SafePath) -> list[str]: ...

class RewardAdapter(Protocol):
    def parse(self, collected: CollectedFiles, spec_reward: RewardSpec) -> RewardObservation: ...

class OracleAdapter(Protocol):          # optional; Harbor provides none
    def mechanisms(self) -> list[str]: ...

class ArtifactCollector(Protocol):
    def collect_paths(self, desc: AdapterDescription, phase: Phase) -> list[str]: ...

@dataclass(frozen=True)
class BackendCapabilities:
    available: bool
    reason: str | None
    name: str
    version: str | None
    compose: bool
    rootless: bool | None
    runtime: str | None
    can_commit_state: bool
    sealed_topology: bool

class ExecutionBackend(Protocol):
    def capabilities(self) -> BackendCapabilities: ...
    def build(self, plan: RunPlan, snapshot: Snapshot, ctx: RunContext) -> BuiltImage: ...
    def run(self, plan: RunPlan, image: BuiltImage, options: RunOptions, ctx: RunContext) -> RunHandle: ...
    def exec_in(self, h: RunHandle, service: str, argv: list[str], timeout_s: float) -> ExecResult: ...
    def copy_in(self, h: RunHandle, service: str, src: SnapshotPath, dest: str) -> None: ...
    def copy_out(self, h: RunHandle, service: str, src: str, max_bytes: int) -> CollectedFiles: ...
    def teardown(self, h: RunHandle) -> CleanupStatus: ...
    def cleanup_by_label(self, selector: dict[str, str]) -> CleanupStatus: ...

class AuditStrategy(Protocol):
    family: CheckFamily
    properties: list[Property]
    required_capabilities: set[str]
    def estimate(self, ctx: PlanContext) -> Estimate: ...
    def run(self, ctx: StrategyContext) -> StrategyOutput: ...

class Confirmer(Protocol):
    def confirm(self, finding: Finding, policy: ConfirmPolicy, ctx: StrategyContext) -> ConfirmationRecord: ...

class EvidenceExporter(Protocol):
    format: str
    def export(self, packet: EvidencePacket, dest: SafePath) -> list[ExportedFile]: ...

class ModelProvider(Protocol):
    def describe(self) -> ProviderIdentity: ...          # provider, model id, parameters
    def turn(self, messages: list[Message], tools: list[ToolSpec], params: ModelParams,
             limits: TurnLimits) -> ModelTurn: ...          # content, tool calls, usage, cost or None
```

## Rules

- A capability not implemented and tested is `False`; unsupported features surface as `UNSUPPORTED` with reasons in audit results.
- Adapters never execute environment code, call Docker or use the network in `detect`, `describe` or `plan`.
- Backends never execute anything on the host other than their own CLI with argument vectors.
- Providers are disabled unless enabled in user config; credentials come from environment variables named in config and are never serialized.
- Entry-point groups: `ontral_boundary.adapters`, `ontral_boundary.model_providers`, `ontral_boundary.transports`.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
