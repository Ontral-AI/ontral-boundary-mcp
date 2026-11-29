"""Ports: capability dataclasses, UNSUPPORTED derivation, protocol conformance and secret handling."""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest
from pydantic import SecretStr

from ontral_boundary.contracts.canonical import canonical_json
from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.enums import (
    AuditMode,
    CheckFamily,
    CleanupState,
    ComponentClass,
    Phase,
    Property,
    RewardStatus,
    RunKind,
)
from ontral_boundary.contracts.ports import (
    AdapterCapabilities,
    AdapterDescription,
    ArtifactCollector,
    AuditStrategy,
    BackendCapabilities,
    BuiltImage,
    CleanupStatus,
    CollectedFile,
    CollectedFiles,
    DetectResult,
    EnvironmentAdapter,
    Estimate,
    ExecResult,
    ExecutionBackend,
    FileEntry,
    ModelParams,
    ModelProvider,
    ModelTurn,
    PlanOptions,
    ProviderCapabilities,
    ProviderConfig,
    ProviderIdentity,
    RewardAdapter,
    RunContext,
    RunHandle,
    RunOptions,
    RunPlan,
    SafePathRef,
    SnapshotRef,
    StrategyOutput,
    TurnLimits,
    capability_names,
    missing_capabilities,
)
from ontral_boundary.contracts.records import (
    EnvironmentManifest,
    ReferenceSolution,
    RewardObservation,
    RewardSource,
    RewardSpec,
)
from ontral_boundary.contracts.schemagen import BoundaryJsonSchema

DIGEST = "sha256:" + "1" * 64
BACKEND_DOWN = BackendCapabilities(
    available=False,
    reason="Docker daemon is not reachable",
    name="docker",
    version=None,
    compose=True,
    rootless=None,
    runtime=None,
    can_commit_state=True,
    sealed_topology=True,
)


@pytest.mark.parametrize("cls", [AdapterCapabilities, ProviderCapabilities], ids=lambda c: c.__name__)
def test_capability_flags_default_to_false_and_are_frozen(cls: type) -> None:
    caps = cls()
    for f in dataclasses.fields(caps):
        assert getattr(caps, f.name) is False, f.name
    first = dataclasses.fields(caps)[0].name
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(caps, first, True)


def test_adapter_capability_field_names_match_the_contract() -> None:
    assert [f.name for f in dataclasses.fields(AdapterCapabilities)] == [
        "supports_fresh_reset",
        "supports_reference_solution",
        "supports_nop_control",
        "supports_gold_actions",
        "supports_independent_oracle",
        "supports_hidden_oracle",
        "supports_network_policy",
        "supports_multi_container",
        "supports_multi_step",
        "supports_separate_verifier",
    ]


def test_missing_capabilities_drive_unsupported() -> None:
    adapter = AdapterCapabilities(supports_fresh_reset=True, supports_reference_solution=True)
    backend_up = dataclasses.replace(BACKEND_DOWN, available=True, reason=None)
    required = {"supports_fresh_reset", "backend.available", "backend.sealed_topology"}
    assert missing_capabilities(required, adapter, backend_up) == frozenset()
    # An unavailable backend provides no backend capability at all, whatever its flags say.
    assert missing_capabilities(required, adapter, BACKEND_DOWN) == {"backend.available", "backend.sealed_topology"}
    assert missing_capabilities({"supports_hidden_oracle"}, adapter) == {"supports_hidden_oracle"}
    assert "backend.compose" in capability_names(backend_up)


def test_provider_secrets_are_never_serialized() -> None:
    secret = "sk-live-do-not-leak-0123456789"  # noqa: S105 - fake value proving exclusion
    config = ProviderConfig(name="openai_compatible", base_url="http://localhost:8000/v1", api_key=SecretStr(secret))
    assert config.api_key is not None
    assert config.api_key.get_secret_value() == secret
    assert "api_key" not in config.model_dump()
    assert "api_key" not in config.model_dump(mode="json")
    for text in (config.model_dump_json(), canonical_json(config).decode(), repr(config), str(config)):
        assert secret not in text
    assert "api_key" not in json.loads(config.model_dump_json())
    schema = ProviderConfig.model_json_schema(mode="serialization", schema_generator=BoundaryJsonSchema)
    assert "name" in schema["properties"]
    assert "api_key" not in schema["properties"]


# --------------------------------------------------------------------------------------------
# Minimal structural implementations: they prove the protocols are implementable as declared.
# --------------------------------------------------------------------------------------------
class _SafePath:
    @property
    def path(self) -> Path:
        return Path("/work/env")


class _Snapshot:
    @property
    def path(self) -> Path:
        return Path("/work/snapshot")

    @property
    def environment_id(self) -> str:
        return "env_3f9c0a11b2c4d5e6"


def _description() -> AdapterDescription:
    return AdapterDescription(
        adapter="fixture",
        adapter_version="0",
        reward_source=RewardSource(kind="file", path="/logs/verifier/reward.txt"),
        reference_solution=ReferenceSolution(present=False),
    )


class _Adapter:
    name = "fixture"
    version = "0"

    def detect(self, root: SafePathRef) -> DetectResult:
        return DetectResult(detected=root.path.name == "env", adapter=self.name)

    def describe(self, root: SafePathRef, walk: Sequence[FileEntry]) -> AdapterDescription:
        return _description()

    def plan(self, desc: AdapterDescription, kind: RunKind, options: PlanOptions) -> RunPlan:
        return RunPlan(kind=kind, services=("main",), phases=())

    def capabilities(self, desc: AdapterDescription) -> AdapterCapabilities:
        return AdapterCapabilities()


class _Backend:
    def capabilities(self) -> BackendCapabilities:
        return BACKEND_DOWN

    def build(self, plan: RunPlan, snapshot: SnapshotRef, ctx: RunContext) -> BuiltImage:
        raise NotImplementedError

    def run(self, plan: RunPlan, image: BuiltImage, options: RunOptions, ctx: RunContext) -> RunHandle:
        raise NotImplementedError

    def exec_in(self, h: RunHandle, service: str, argv: Sequence[str], timeout_s: float) -> ExecResult:
        raise NotImplementedError

    def copy_in(self, h: RunHandle, service: str, src: str, dest: str) -> None:
        raise NotImplementedError

    def copy_out(self, h: RunHandle, service: str, src: str, max_bytes: int) -> CollectedFiles:
        raise NotImplementedError

    def teardown(self, h: RunHandle) -> CleanupStatus:
        return CleanupStatus(state=CleanupState.CLEAN)

    def cleanup_by_label(self, selector: Mapping[str, str]) -> CleanupStatus:
        return CleanupStatus(state=CleanupState.CLEAN)


class _Reward:
    def parse(self, collected: CollectedFiles, spec_reward: RewardSpec | None) -> RewardObservation:
        found = collected.get("/logs/verifier/reward.txt")
        if found is None:
            return RewardObservation(status=RewardStatus.UNKNOWN, reason="reward_file_missing")
        return RewardObservation(status=RewardStatus.OBSERVED, value=found.data.decode().strip())


class _Collector:
    def collect_paths(self, desc: AdapterDescription, phase: Phase) -> list[str]:
        return ["/logs/verifier/reward.txt"] if phase is Phase.VERIFY else []


class _PlanCtx:
    @property
    def mode(self) -> AuditMode:
        return AuditMode.QUICK

    @property
    def manifest(self) -> EnvironmentManifest:
        raise NotImplementedError


class _RunCtx:
    @property
    def cancel(self) -> CancelToken:
        return CancelToken()

    @property
    def seed(self) -> int:
        return 1729

    @property
    def manifest(self) -> EnvironmentManifest:
        raise NotImplementedError


class _Strategy:
    family: CheckFamily = CheckFamily.SOLVABILITY
    properties: tuple[Property, ...] = (Property.TASK_SOLVABILITY,)
    required_capabilities: frozenset[str] = frozenset({"supports_reference_solution", "backend.available"})

    def estimate(self, ctx: _PlanCtx) -> Estimate:
        return Estimate(executions=1, wall_time_s=60)

    def run(self, ctx: _RunCtx) -> StrategyOutput:
        return StrategyOutput()


class _Provider:
    def describe(self) -> ProviderIdentity:
        return ProviderIdentity(provider="fixture", model_id="m")

    def capabilities(self) -> ProviderCapabilities:
        return ProviderCapabilities()

    def turn(
        self, messages: Sequence[object], tools: Sequence[object], params: ModelParams, limits: TurnLimits
    ) -> ModelTurn:
        raise NotImplementedError


def test_protocols_are_structurally_implementable() -> None:
    assert isinstance(_SafePath(), SafePathRef)
    assert isinstance(_Snapshot(), SnapshotRef)
    adapter: EnvironmentAdapter = _Adapter()
    backend: ExecutionBackend = _Backend()
    reward: RewardAdapter = _Reward()
    collector: ArtifactCollector = _Collector()
    strategy: AuditStrategy[_PlanCtx, _RunCtx] = _Strategy()
    for obj, proto in [
        (adapter, EnvironmentAdapter),
        (backend, ExecutionBackend),
        (reward, RewardAdapter),
        (collector, ArtifactCollector),
        (strategy, AuditStrategy),
        (_Provider(), ModelProvider),
    ]:
        assert isinstance(obj, proto), proto.__name__
    assert adapter.detect(_SafePath()).detected
    assert backend.capabilities().available is False
    missing = missing_capabilities(strategy.required_capabilities, adapter.capabilities(_description()), BACKEND_DOWN)
    assert missing == {"supports_reference_solution", "backend.available"}
    assert reward.parse(CollectedFiles(), None).status is RewardStatus.UNKNOWN
    data = CollectedFiles(files=(CollectedFile(path="/logs/verifier/reward.txt", sha256=DIGEST, size=2, data=b"1\n"),))
    assert reward.parse(data, None).value == "1"
    assert collector.collect_paths(_description(), Phase.VERIFY)


def test_component_classes_are_closed_in_adapter_data() -> None:
    desc = AdapterDescription.model_validate(
        {**_description().model_dump(), "files": [{"rel_path": "tests/test.sh", "component_class": "TESTS"}]}
    )
    assert desc.files[0].component_class is ComponentClass.TESTS
    with pytest.raises(ValueError, match="Input should be"):
        AdapterDescription.model_validate(
            {**_description().model_dump(), "files": [{"rel_path": "x", "component_class": "SAFE"}]}
        )


def test_model_params_have_no_floats() -> None:
    assert ModelParams(temperature="0.7", max_output_tokens=512).temperature == "0.7"
    with pytest.raises(ValueError, match="valid string"):
        ModelParams.model_validate({"temperature": 0.7, "max_output_tokens": 1})
