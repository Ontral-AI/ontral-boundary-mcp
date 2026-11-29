"""Detection and static description: ADAPTER-HARBOR-001/002, -MULTISTEP-001, -NOTHARBOR-001, -DATASET-001."""

from __future__ import annotations

import json
import logging
import shutil
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.adapters import registry
from ontral_boundary.adapters.conformance_kit import ExecutionSpy
from ontral_boundary.adapters.harbor import FORMAT_VERSION, HARBOR_TAG_COMMIT, HarborAdapter
from ontral_boundary.adapters.harbor.baseline import HARBOR_VERSION, TASK_SCHEMA_VERSION
from ontral_boundary.contracts.enums import ComponentClass, RunKind
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import PlanOptions, capability_names

EvidenceWriter = Callable[[str, Any], None]
ALL_KINDS = (
    RunKind.BUILD,
    RunKind.NOP,
    RunKind.REFERENCE,
    RunKind.PROBE,
    RunKind.ALTERNATE,
    RunKind.REPLAY,
    RunKind.VERIFY_ONLY,
)


def _classes(desc: Any) -> dict[str, ComponentClass]:
    return {f.rel_path: f.component_class for f in desc.files}


# ---------------------------------------------------------------- ADAPTER-HARBOR-001
@pytest.mark.case("ADAPTER-HARBOR-001")
def test_single_step_task_is_detected_and_described_without_execution(hfx: Any, evidence: EvidenceWriter) -> None:
    adapter = HarborAdapter()
    root = hfx.root("tasks/hello")
    walk = hfx.walk(root)
    with ExecutionSpy() as spy:
        detected = adapter.detect(root)
        chosen = registry.resolve(root)
        desc = adapter.describe(root, walk)
        plans = {kind: adapter.plan(desc, kind, PlanOptions()) for kind in (RunKind.NOP, RunKind.REFERENCE)}
    assert spy.calls == [], spy.calls
    assert detected.detected
    assert detected.layout == "task"
    assert detected.adapter == "harbor"
    assert chosen.name == "harbor"
    assert desc.adapter == "harbor"
    assert desc.format == "harbor-task"
    assert desc.format_version == FORMAT_VERSION == f"harbor-{HARBOR_VERSION};task-schema-{TASK_SCHEMA_VERSION}"
    classes = _classes(desc)
    assert classes["task.toml"] is ComponentClass.TASK_DEFINITION
    assert classes["instruction.md"] is ComponentClass.INSTRUCTION
    assert classes["environment/Dockerfile"] is ComponentClass.RUNTIME_IMAGE
    assert classes["tests/test.sh"] is ComponentClass.GRADER
    assert classes["tests/expected.txt"] is ComponentClass.TESTS
    assert classes["solution/solve.sh"] is ComponentClass.REFERENCE_SOLUTION
    assert classes["README.md"] is ComponentClass.OTHER
    verify = next(p for p in desc.phases if p.name == "verify")
    assert verify.entry == "tests/test.sh"
    assert verify.service == "main"
    assert desc.harbor.verifier_mode == "shared"
    assert desc.reference_solution.present
    assert desc.reference_solution.entry == "solution/solve.sh"
    caps = adapter.capabilities(desc)
    assert caps.supports_reference_solution is True
    assert caps.supports_multi_step is False
    assert caps.supports_separate_verifier is False
    assert caps.supports_independent_oracle is False
    assert caps.supports_gold_actions is False
    assert desc.capabilities["supports_reference_solution"] is True
    assert plans[RunKind.REFERENCE].agent_phase_source == "reference_solution"
    evidence("harbor_001_description_with_solution", desc.model_dump(mode="json"))
    evidence(
        "harbor_001_spy_log",
        {
            "calls": spy.calls,
            "patched": "subprocess.Popen, os.system/exec*/spawn*/fork, "
            "socket connect/bind/send, DNS resolvers, _winapi.CreateProcess",
        },
    )


@pytest.mark.case("ADAPTER-HARBOR-001")
def test_same_task_without_solution_plans_no_reference_run(hfx: Any, evidence: EvidenceWriter) -> None:
    copy = hfx.copy("tasks/hello", "hello-nosol")
    shutil.rmtree(copy / "solution")
    adapter = HarborAdapter()
    with ExecutionSpy() as spy:
        desc = hfx.describe_path(copy, adapter)
        with pytest.raises(BoundaryError) as refused:
            adapter.plan(desc, RunKind.REFERENCE, PlanOptions())
        nop = adapter.plan(desc, RunKind.NOP, PlanOptions())
    assert spy.calls == []
    assert refused.value.code is ErrorCode.UNSUPPORTED_ENVIRONMENT
    assert "no reference solution" in refused.value.detail
    assert adapter.capabilities(desc).supports_reference_solution is False
    assert desc.capabilities["supports_reference_solution"] is False
    assert desc.reference_solution.present is False
    assert not any(f.component_class is ComponentClass.REFERENCE_SOLUTION for f in desc.files)
    assert any("no reference solution" in k for k in desc.known_unknowns)
    assert not any(p.name.startswith("agent") for p in nop.phases)
    evidence("harbor_001_description_without_solution", desc.model_dump(mode="json"))
    evidence("harbor_001_reference_refusal", refused.value.to_payload())


@pytest.mark.case("ADAPTER-HARBOR-001")
def test_description_dump_never_carries_environment_values(hfx: Any) -> None:
    copy = hfx.copy("tasks/hello", "hello-env")
    toml = (
        (copy / "task.toml")
        .read_text(encoding="utf-8")
        .replace("[verifier.env]\n", '[verifier.env]\nJUDGE_TOKEN = "literal-value-123"\nHOST_KEY = "${HOST_SECRET}"\n')
    )
    (copy / "task.toml").write_text(toml, encoding="utf-8", newline="\n")
    adapter = HarborAdapter()
    desc = hfx.describe_path(copy, adapter)
    dumped = desc.model_dump_json()
    assert "literal-value-123" not in dumped
    assert "literal-value-123" not in repr(desc)
    assert "JUDGE_TOKEN" in dumped
    plan = adapter.plan(desc, RunKind.NOP, PlanOptions())
    verify = next(p for p in plan.phases if p.name == "verify")
    assert verify.env == {"JUDGE_TOKEN": "literal-value-123"}  # the host template is never resolved
    assert any("HOST_KEY" in k and "host-environment template" in k for k in desc.known_unknowns)
    reloaded = type(desc).model_validate_json(dumped)
    with pytest.raises(BoundaryError) as refused:
        adapter.plan(reloaded, RunKind.NOP, PlanOptions())
    assert refused.value.code is ErrorCode.INVALID_ARGUMENT


# ---------------------------------------------------------------- ADAPTER-HARBOR-002
@pytest.mark.case("ADAPTER-HARBOR-002")
def test_unknown_and_deprecated_fields(hfx: Any, evidence: EvidenceWriter) -> None:
    adapter = HarborAdapter()
    desc = hfx.describe("tasks/fields", adapter)
    assert any(k.startswith("task.toml:[experimental]") for k in desc.known_unknowns), desc.known_unknowns
    assert desc.harbor.network is not None
    assert desc.harbor.network.mode == "no-network"
    assert desc.network is not None
    assert desc.network.declared_egress == "deny"
    assert desc.resources is not None
    assert desc.resources.memory_mb == 2048
    deprecations = {o.location: o.detail for o in desc.observations if o.rule == "OBS-DEPRECATED-FIELD"}
    assert "task.toml:[environment].allow_internet" in deprecations
    assert "task.toml:[environment].memory" in deprecations
    assert "no-network" in str(deprecations["task.toml:[environment].allow_internet"])
    assert "2048" in str(deprecations["task.toml:[environment].memory"])
    assert desc.harbor.defects == ()
    assert desc.harbor.variants == ()
    plan = adapter.plan(desc, RunKind.REFERENCE, PlanOptions())  # nothing fails
    assert plan.resources is not None
    assert plan.resources.memory_mb == 2048
    evidence("harbor_002_description", desc.model_dump(mode="json"))


@pytest.mark.case("ADAPTER-HARBOR-002")
def test_unknown_keys_at_every_level_are_located(hfx: Any) -> None:
    copy = hfx.copy("tasks/hello", "hello-unknown")
    text = (copy / "task.toml").read_text(encoding="utf-8")
    text = text.replace("[agent]\n", "[agent]\nretries = 3\n").replace("[environment]\n", "[environment]\nfoo = 1\n")
    text = 'extra_root = "x"\n' + text + "\n[verifier.environment.nested]\nz = 1\n"
    (copy / "task.toml").write_text(text, encoding="utf-8", newline="\n")
    desc = hfx.describe_path(copy)
    joined = "\n".join(desc.known_unknowns)
    for location in (
        "task.toml:extra_root",
        "task.toml:[agent].retries",
        "task.toml:[environment].foo",
        "task.toml:[verifier.environment].nested",
    ):
        assert location in joined, location


@pytest.mark.case("ADAPTER-HARBOR-002")
def test_task_config_interpretation_matches_the_baseline_golden(hfx: Any, evidence: EvidenceWriter) -> None:
    golden = hfx.golden_json("task_config_baseline.json")
    assert golden["provenance"]["harbor_tag_commit"] == HARBOR_TAG_COMMIT
    compared: dict[str, str] = {}
    for name, outcome in golden["tasks"].items():
        config = outcome["config"]
        if config == "absent":
            continue
        root = hfx.root(name)
        if not HarborAdapter().detect(root).detected:
            with pytest.raises(BoundaryError):
                hfx.describe(name)
            compared[name] = "not a Harbor task for detection; baseline is_valid_dir=" + str(outcome["is_valid_dir"])
            continue
        desc = hfx.describe(name)
        toml_defects = [d for d in desc.harbor.defects if d.location.startswith("task.toml")]
        if "error" in config:
            assert toml_defects, (name, "baseline rejects task.toml but Boundary recorded no defect")
            compared[name] = "baseline error " + config["error"] + "; defect " + toml_defects[0].location
            continue
        assert not toml_defects, (name, toml_defects)
        h = desc.harbor
        assert h.task_name == config["task_name"], name
        assert h.verifier_mode == config["verifier_mode"], name
        assert h.network is not None, name
        assert h.network.mode == config["network_mode"], name
        assert h.os == config["os"], name
        assert h.docker_image == config["docker_image"], name
        assert desc.resources is not None
        assert desc.resources.memory_mb == config["memory_mb"], name
        assert (int(desc.resources.cpus) if desc.resources.cpus else None) == config["cpus"], name
        timeouts = desc.resources.timeouts
        assert (float(timeouts.agent_s) if timeouts.agent_s else None) == config["agent_timeout_sec"], name
        assert float(timeouts.verifier_s) == config["verifier_timeout_sec"], name
        assert float(timeouts.build_s) == config["build_timeout_sec"], name
        steps = [(s.name, float(s.min_reward) if isinstance(s.min_reward, str) else s.min_reward) for s in h.steps]
        assert steps == [(s["name"], s["min_reward"]) for s in config["steps"]], name
        if config["steps"]:
            assert h.multi_step_reward_strategy == (config["multi_step_reward_strategy"] or "mean"), name
        no_definition = any(d.location == "environment/" for d in h.defects)
        assert no_definition == (not config["has_agent_environment_definition"]), name
        prebuilt = any(v.code == "prebuilt_image_only" for v in h.variants)
        assert prebuilt == config["uses_prebuilt_image"], name
        separate = config["separate_verifier_definition"]
        if separate is None:
            assert h.separate_verifier_source is None, name
        else:
            assert h.separate_verifier_source is not None
            assert ("fresh copy of the agent environment" in h.separate_verifier_source) == (
                separate["directory"] == "environment" and not separate["bundled_tests"]
            ), name
        compared[name] = "matches"
    assert len(compared) >= 15
    evidence("harbor_002_golden_comparison", compared)


# ---------------------------------------------------------------- ADAPTER-MULTISTEP-001
@pytest.mark.case("ADAPTER-MULTISTEP-001")
def test_multi_step_task_is_inspected_but_never_planned(hfx: Any, evidence: EvidenceWriter) -> None:
    adapter = HarborAdapter()
    root = hfx.root("tasks/multi")
    assert not (hfx.fixtures / "tasks/multi/instruction.md").exists()
    with ExecutionSpy() as spy:
        detected = adapter.detect(root)
        desc = adapter.describe(root, hfx.walk(root))
        errors = {}
        for kind in ALL_KINDS:
            with pytest.raises(BoundaryError) as refused:
                adapter.plan(desc, kind, PlanOptions(target_ref="steps/step-1/solution/solve.sh"))
            errors[kind.value] = refused.value
    assert spy.calls == []
    assert detected.detected
    assert detected.layout == "task"
    steps = desc.harbor.steps
    assert [s.name for s in steps] == ["step-1", "step-2"]
    assert steps[0].min_reward == "1.0"
    assert steps[1].min_reward is None
    assert steps[0].instruction == "steps/step-1/instruction.md"
    assert steps[0].tests_entry == "steps/step-1/tests/test.sh"
    assert steps[0].solution_entry == "steps/step-1/solution/solve.sh"
    assert desc.harbor.multi_step_reward_strategy == "final"
    assert [p.name for p in desc.phases][:2] == ["steps[0].agent", "steps[0].verify"]
    caps = adapter.capabilities(desc)
    assert caps.supports_multi_step is False
    assert capability_names(caps) == frozenset(), "no property can be PASS from a multi-step task"
    for error in errors.values():
        assert error.code is ErrorCode.UNSUPPORTED_ENVIRONMENT
        assert "multi-step tasks not supported in v0.1" in error.detail
    assert desc.reward_source.kind == "harbor_multi_step_verifier_files"
    assert any("never flattens" in k for k in desc.known_unknowns)
    classes = _classes(desc)
    assert classes["steps/step-1/tests/test.sh"] is ComponentClass.GRADER
    assert classes["steps/step-2/instruction.md"] is ComponentClass.INSTRUCTION
    assert classes["steps/step-2/solution/solve.sh"] is ComponentClass.REFERENCE_SOLUTION
    evidence("multistep_001_description", desc.model_dump(mode="json"))
    evidence("multistep_001_errors", {k: v.to_payload() for k, v in errors.items()})


# ---------------------------------------------------------------- ADAPTER-NOTHARBOR-001
@pytest.mark.case("ADAPTER-NOTHARBOR-001")
@pytest.mark.parametrize("rel", ["nonharbor/pypkg", "nonharbor/instr-only", "nonharbor/toml-only"])
def test_non_harbor_directories_are_refused_clearly(hfx: Any, evidence: EvidenceWriter, rel: str) -> None:
    adapter = HarborAdapter()
    root = hfx.root(rel)
    with ExecutionSpy() as spy:
        detected = adapter.detect(root)
        with pytest.raises(BoundaryError) as by_registry:
            registry.resolve(root)
        with pytest.raises(BoundaryError) as by_describe:
            adapter.describe(root, hfx.walk(root))
        with pytest.raises(BoundaryError) as by_loader:
            adapter.list_tasks(root)
    assert spy.calls == []
    assert detected.detected is False
    for error in (by_registry.value, by_describe.value, by_loader.value):
        assert error.code is ErrorCode.UNSUPPORTED_ENVIRONMENT
        assert "looked for task.toml plus instruction.md or [[steps]]" in error.detail
    assert "harbor" in by_registry.value.detail
    assert "no installed adapter recognizes" in by_registry.value.detail
    evidence(
        f"notharbor_001_{Path(rel).name}",
        {"registry": by_registry.value.to_payload(), "describe": by_describe.value.to_payload()},
    )


@pytest.mark.case("ADAPTER-NOTHARBOR-001")
def test_registry_reports_ambiguity_and_unknown_names(hfx: Any) -> None:
    class Second(HarborAdapter):
        name = "zzz"

    root = hfx.root("tasks/hello")
    with pytest.raises(BoundaryError) as ambiguous:
        registry.resolve(root, adapters=[HarborAdapter(), Second()])
    assert ambiguous.value.code is ErrorCode.UNSUPPORTED_ENVIRONMENT
    assert "ambiguous" in ambiguous.value.detail
    with pytest.raises(BoundaryError) as missing:
        registry.resolve(root, "verifiers")
    assert missing.value.code is ErrorCode.UNSUPPORTED_ENVIRONMENT
    assert "not installed" in missing.value.detail
    assert registry.resolve(root, "harbor").name == "harbor"
    with pytest.raises(BoundaryError) as refused:
        registry.resolve(hfx.root("nonharbor/pypkg"), "harbor")
    assert "does not recognize" in refused.value.detail


# ---------------------------------------------------------------- ADAPTER-DATASET-001
@pytest.mark.case("ADAPTER-DATASET-001")
def test_dataset_lists_tasks_and_requires_choosing_one(hfx: Any, evidence: EvidenceWriter) -> None:
    adapter = HarborAdapter()
    root = hfx.root("datasets/three")
    with ExecutionSpy() as spy:
        detected = adapter.detect(root)
        desc = adapter.describe(root, hfx.walk(root))
        with pytest.raises(BoundaryError) as refused:
            adapter.plan(desc, RunKind.NOP, PlanOptions())
    assert spy.calls == []
    assert detected.layout == "dataset"
    assert detected.task_ids == ("task-a", "task-b", "task-c")
    assert desc.format == "harbor-dataset"
    assert desc.task_ids == ("task-a", "task-b", "task-c")
    assert refused.value.code is ErrorCode.INVALID_ARGUMENT
    assert "select one task_id" in refused.value.detail
    assert refused.value.fields == ("task_ids",)
    assert adapter.list_tasks(root) == ["task-a", "task-b", "task-c"]
    assert adapter.capabilities(desc) == type(adapter.capabilities(desc))()
    chosen = adapter.select_task(root, "task-b")
    task = adapter.describe(chosen, hfx.walk(chosen))
    assert task.format == "harbor-task"
    assert task.task_ids == ("boundary/task-b",)
    with pytest.raises(BoundaryError) as unknown:
        adapter.select_task(root, "task-z")
    assert unknown.value.code is ErrorCode.INVALID_ARGUMENT
    classes = _classes(desc)
    assert classes["task-a/task.toml"] is ComponentClass.TASK_DEFINITION
    assert classes["task-c/tests/test.sh"] is ComponentClass.GRADER
    golden = hfx.golden_json("task_config_baseline.json")["local_dataset_discovery"]["datasets/three"]
    assert list(desc.task_ids) == golden
    evidence("dataset_001_description", desc.model_dump(mode="json"))
    evidence("dataset_001_error", refused.value.to_payload())


# ---------------------------------------------------------------- observability and budget (HARBOR-001)
@pytest.mark.case("ADAPTER-HARBOR-001")
def test_events_use_relative_paths_and_describe_stays_fast(
    hfx: Any, evidence: EvidenceWriter, caplog: pytest.LogCaptureFixture
) -> None:
    adapter = HarborAdapter()
    timings = {}
    with caplog.at_level(logging.INFO, logger="ontral_boundary.adapters"):
        for rel in ("tasks/hello", "tasks/fields", "tasks/r-priv", "tasks/compose"):
            root = hfx.root(rel)
            walk = hfx.walk(root)
            adapter.detect(root)
            start = time.perf_counter()
            adapter.describe(root, walk)
            timings[rel] = round(time.perf_counter() - start, 4)
    events = [json.loads(r.getMessage()) for r in caplog.records if r.name == "ontral_boundary.adapters"]
    names = {e["event"] for e in events}
    assert {"adapter.detected", "adapter.unknown_field", "adapter.restricted_feature"} <= names
    root_text = str(hfx.fixtures.resolve())
    for event in events:
        assert root_text not in json.dumps(event), "events carry relative paths only"
    assert {"location": "task.toml:[experimental]"} in [e["fields"] for e in events]
    assert max(timings.values()) < 2.0, timings
    evidence("harbor_001_events_and_timings", {"events": events, "describe_seconds": timings})


@pytest.mark.case("ADAPTER-HARBOR-001")
def test_repository_config_never_grants_authority(hfx: Any) -> None:
    copy = hfx.copy("tasks/hello", "hello-config")
    (copy / "boundary.toml").write_text('[scope]\nextra_roots = ["/"]\n', encoding="utf-8", newline="\n")
    desc = hfx.describe_path(copy)
    note = next(k for k in desc.known_unknowns if k.startswith("boundary.toml:"))
    assert "scope.extra_roots" in note
    assert "never change approved roots" in note
