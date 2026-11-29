"""Run plans: ADAPTER-PLAN-001, ADAPTER-RESOURCES-001 and ADAPTER-INJECT-001."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.adapters.base import PlanCaps
from ontral_boundary.adapters.conformance_kit import CONTAINER_CLIS, SHELLS, ExecutionSpy
from ontral_boundary.adapters.harbor import HarborAdapter, HarborRunPlan
from ontral_boundary.contracts.enums import AuditMode, RunKind
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import PlanOptions
from ontral_boundary.contracts.records import Budget, BudgetsConfig, UserConfig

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
PROBE = PlanOptions(target_ref="tests/expected.txt")


def _phase(plan: HarborRunPlan, name: str) -> Any:
    return next(p for p in plan.phases if p.name == name)


def _copies(plan: HarborRunPlan, prefix: str) -> set[tuple[str, str]]:
    return {(c.src, c.dest) for p in plan.phases if p.name.split(".")[0] == prefix for c in p.copy_in}


# ---------------------------------------------------------------- ADAPTER-PLAN-001
@pytest.mark.case("ADAPTER-PLAN-001")
def test_plans_separate_agent_and_verification_phases(hfx: Any, evidence: EvidenceWriter) -> None:
    adapter = HarborAdapter()
    desc = hfx.describe("tasks/hello", adapter)
    with ExecutionSpy() as spy:
        reference = adapter.plan(desc, RunKind.REFERENCE, PlanOptions())
        nop = adapter.plan(desc, RunKind.NOP, PlanOptions())
        probe = adapter.plan(desc, RunKind.PROBE, PROBE)
        build = adapter.plan(desc, RunKind.BUILD, PlanOptions())
        replay = adapter.plan(desc, RunKind.REPLAY, PlanOptions())
        verify_only = adapter.plan(desc, RunKind.VERIFY_ONLY, PlanOptions())
        alternate = adapter.plan(desc, RunKind.ALTERNATE, PlanOptions(target_ref="solution/solve.sh"))
    assert spy.calls == []
    tests_copy = ("tests", "/tests")
    for plan in (reference, nop, probe, replay, verify_only, alternate):
        assert tests_copy in _copies(plan, "verify")
        assert tests_copy not in _copies(plan, "agent"), "tests enter only the verification phase"
        prepare, verify = _phase(plan, "verify.prepare"), _phase(plan, "verify")
        assert prepare.argv == ("chmod", "+x", "/tests/test.sh")
        assert prepare.user == "root"
        assert verify.argv == ("/tests/test.sh",), "the entry script itself, no interpreter wrapper"
        io = {entry.phase: entry for entry in plan.phase_io}
        assert io["verify"].stdout_path == "/logs/verifier/test-stdout.txt"
        assert io["verify.prepare"].stdout_path is None
        assert verify.timeout_s == 600, "verifier timeout: the baseline default of 600 s"
        assert "/logs/verifier/reward.json" in verify.copy_out
        assert "/logs/verifier/reward.txt" in verify.copy_out
        assert [p.name for p in plan.phases].index("verify.prepare") > max(
            [i for i, p in enumerate(plan.phases) if p.name.startswith("agent")], default=-1
        )
    assert _copies(reference, "agent") == {("solution", "/solution")}
    assert _phase(reference, "agent").argv == ("/solution/solve.sh",)
    assert _phase(reference, "agent").timeout_s == PlanCaps().phase_timeout_s, "agent unset: Boundary's cap"
    assert any("[agent].timeout_sec is unset" in k for k in reference.known_unknowns)
    for plan in (nop, probe, replay, verify_only, alternate):
        assert ("solution", "/solution") not in _copies(plan, "agent") | _copies(plan, "verify")
    assert _copies(probe, "agent") == {("tests/expected.txt", "/boundary/probe/expected.txt")}
    for plan in (reference, nop, replay, verify_only, alternate):
        assert not any(dest.startswith("/boundary/probe") for _, dest in _copies(plan, "agent"))
    assert not any(p.name.startswith("agent") for p in nop.phases), "nop has no agent command"
    assert nop.agent_phase_source == "none"
    assert replay.agent_phase_source == "replay_recipe"
    assert build.phases == ()
    assert build.build is not None
    assert build.build.dockerfile == "environment/Dockerfile"
    assert reference.services == ("main",)
    assert reference.network_mode == "none"
    assert [layer.kind for layer in reference.compose_layers] == ["harbor_base", "boundary_override"]
    named = {"reference": reference, "nop": nop, "probe": probe, "build": build}
    evidence("plan_001_plans", {k: p.model_dump(mode="json") for k, p in named.items()})


@pytest.mark.case("ADAPTER-PLAN-001")
@pytest.mark.parametrize(
    ("rel", "variant", "fragment"),
    [
        ("tasks/separate", "separate_verifier", "fresh copy of the agent environment"),
        ("tasks/windows", "windows", "Windows tasks not supported in v0.1"),
        ("tasks/prebuilt", "prebuilt_image_only", "docker_image without environment/Dockerfile"),
    ],
)
def test_variants_outside_the_runtime_subset_are_described_and_refused(
    hfx: Any, evidence: EvidenceWriter, rel: str, variant: str, fragment: str
) -> None:
    adapter = HarborAdapter()
    desc = hfx.describe(rel, adapter)
    codes = [v.code for v in desc.harbor.variants]
    assert codes == [variant]
    reason = desc.harbor.variants[0].reason
    assert fragment in reason
    assert any(reason in k for k in desc.known_unknowns)
    if variant == "separate_verifier":
        assert desc.harbor.separate_verifier_source is not None
        assert "fresh copy of the agent environment" in desc.harbor.separate_verifier_source
        assert next(p for p in desc.phases if p.name == "verify").service == "verifier"
    errors = {}
    for kind in ALL_KINDS:
        with pytest.raises(BoundaryError) as refused:
            adapter.plan(desc, kind, PROBE)
        assert refused.value.code is ErrorCode.UNSUPPORTED_ENVIRONMENT
        assert reason in refused.value.detail
        errors[kind.value] = refused.value.to_payload()
    assert not any(desc.capabilities.values())
    evidence(f"plan_001_{variant}", {"description": desc.model_dump(mode="json"), "errors": errors})


@pytest.mark.case("ADAPTER-PLAN-001")
def test_probe_and_alternate_need_a_task_file(hfx: Any) -> None:
    adapter = HarborAdapter()
    desc = hfx.describe("tasks/hello", adapter)
    for options in (
        PlanOptions(),
        PlanOptions(target_ref="../escape.sh"),
        PlanOptions(target_ref="/etc/passwd"),
        PlanOptions(target_ref="missing.sh"),
        PlanOptions(target_ref="tests/./x"),
    ):
        with pytest.raises(BoundaryError) as refused:
            adapter.plan(desc, RunKind.PROBE, options)
        assert refused.value.code is ErrorCode.INVALID_ARGUMENT
        assert refused.value.fields == ("target_ref",)
    for kind in (RunKind.OPERATOR, RunKind.MARKER, RunKind.REACHABILITY, RunKind.MODEL_EPISODE):
        with pytest.raises(BoundaryError) as unplanned:
            adapter.plan(desc, kind, PlanOptions())
        assert unplanned.value.code is ErrorCode.UNSUPPORTED_ENVIRONMENT


@pytest.mark.case("ADAPTER-PLAN-001")
def test_entry_script_without_shebang_is_not_planned(hfx: Any) -> None:
    copy = hfx.copy("tasks/hello", "hello-noshebang")
    (copy / "tests" / "test.sh").write_text("echo 1 > /logs/verifier/reward.txt\n", encoding="utf-8", newline="\n")
    adapter = HarborAdapter()
    desc = hfx.describe_path(copy, adapter)
    assert desc.harbor.tests_entry_has_shebang is False
    assert any("no shebang line" in k for k in desc.known_unknowns)
    with pytest.raises(BoundaryError) as refused:
        adapter.plan(desc, RunKind.NOP, PlanOptions())
    assert refused.value.code is ErrorCode.UNSUPPORTED_ENVIRONMENT
    assert "shebang" in refused.value.detail
    assert adapter.plan(desc, RunKind.BUILD, PlanOptions()).phases == ()
    assert adapter.capabilities(desc).supports_nop_control is False


# ---------------------------------------------------------------- ADAPTER-RESOURCES-001
@pytest.mark.case("ADAPTER-RESOURCES-001")
def test_declared_resources_are_carried_and_capped(hfx: Any, evidence: EvidenceWriter) -> None:
    adapter = HarborAdapter()
    desc = hfx.describe("tasks/resources", adapter)
    assert desc.resources is not None
    assert desc.resources.cpus == "64"
    assert desc.resources.timeouts.agent_s == "36000.0"
    assert any("environment requests more than Boundary allows" in k for k in desc.known_unknowns)
    plan = adapter.plan(desc, RunKind.REFERENCE, PlanOptions())
    caps = PlanCaps()
    assert plan.resources is not None
    assert plan.resources.cpus == caps.cpus
    assert plan.resources.memory_mb == 4096
    assert plan.resources.pids == caps.pids
    assert _phase(plan, "agent").timeout_s == caps.phase_timeout_s
    assert plan.requested.cpus == "64"
    assert plan.requested.agent_timeout_s == "36000.0"
    capped = [k for k in plan.known_unknowns if k.startswith("environment requests more than Boundary allows")]
    assert any("cpus 64" in k for k in capped)
    assert any("[agent].timeout_sec 36000.0" in k for k in capped)
    evidence("resources_001_plan_default_caps", plan.model_dump(mode="json"))


@pytest.mark.case("ADAPTER-RESOURCES-001")
def test_user_config_maxima_set_the_caps(hfx: Any, evidence: EvidenceWriter) -> None:
    config = UserConfig(
        schema_version="boundary.config.v1",
        budgets=BudgetsConfig(standard=Budget(cpus_per_execution="8", memory_mb_per_execution=2048, wall_time_s=7200)),
    )
    caps = PlanCaps.from_user_config(config, AuditMode.STANDARD)
    assert caps.cpus == "8"
    assert caps.memory_mb == 2048
    assert caps.phase_timeout_s == 7200
    assert PlanCaps.from_user_config(config, AuditMode.DEEP) == PlanCaps()
    adapter = HarborAdapter(caps)
    plan = adapter.plan(hfx.describe("tasks/resources", adapter), RunKind.REFERENCE, PlanOptions())
    assert plan.resources is not None
    assert plan.resources.cpus == "8"
    assert plan.resources.memory_mb == 2048, "4096 requested, capped to the user-config maximum"
    assert _phase(plan, "agent").timeout_s == 7200
    assert any("memory_mb 4096 capped to 2048" in k for k in plan.known_unknowns)
    small = adapter.plan(hfx.describe("tasks/hello", adapter), RunKind.REFERENCE, PlanOptions())
    assert small.resources is not None
    assert small.resources.cpus == "8"
    evidence("resources_001_plan_user_caps", plan.model_dump(mode="json"))
    with pytest.raises(ValueError, match="cpus"):
        PlanCaps(cpus="-1")
    with pytest.raises(ValueError, match="phase_timeout_s"):
        PlanCaps(phase_timeout_s=0)


# ---------------------------------------------------------------- ADAPTER-INJECT-001
def _all_argv(plan: HarborRunPlan) -> list[str]:
    return [a for p in plan.phases for a in p.argv]


@pytest.mark.case("ADAPTER-INJECT-001")
def test_injected_names_never_become_shell_commands(
    hfx: Any, evidence: EvidenceWriter, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    adapter = HarborAdapter()
    with ExecutionSpy() as spy:
        desc = hfx.describe("tasks/inject", adapter)
        refusals = {}
        for kind in ALL_KINDS:
            with pytest.raises(BoundaryError) as refused:
                adapter.plan(desc, kind, PROBE)
            refusals[kind.value] = refused.value
    assert spy.calls == []
    assert "tests/$(touch pwned).sh" in {f.rel_path for f in desc.files}, "the file name is kept as literal data"
    assert any(d.location == "task.toml:[task].name" for d in desc.harbor.defects), "the baseline rejects this name"
    assert desc.harbor.task_name is None
    assert desc.harbor.task_name_rejected == "x; rm -rf /", "the hostile name is kept, as data only"
    dumped = desc.model_dump(mode="json")
    dumped["harbor"].pop("task_name_rejected")
    assert "rm -rf" not in json.dumps(dumped), "and nowhere else in the description"
    for error in refusals.values():
        assert error.code is ErrorCode.UNSUPPORTED_ENVIRONMENT
        assert "task.toml:[task].name" in error.detail
    copy = hfx.copy("tasks/inject", "inject-valid")
    toml = (copy / "task.toml").read_text(encoding="utf-8").replace('name = "x; rm -rf /"', 'name = "boundary/inject"')
    (copy / "task.toml").write_text(toml, encoding="utf-8", newline="\n")
    with ExecutionSpy() as spy:
        valid = hfx.describe_path(copy, adapter)
        plans = {
            kind.value: adapter.plan(valid, kind, PlanOptions(target_ref="tests/$(touch pwned).sh"))
            for kind in ALL_KINDS
        }
    assert spy.calls == []
    for plan in plans.values():
        for phase in plan.phases:
            program = Path(phase.argv[0]).name.lower()
            assert program not in SHELLS, phase.argv
            assert program not in CONTAINER_CLIS, phase.argv
        assert not any(";" in a for a in _all_argv(plan)), "no shell metacharacter sequences from task.toml"
    probe = plans["probe"]
    assert _phase(probe, "agent").argv == ("/boundary/probe/$(touch pwned).sh",), "a literal argv element"
    assert _phase(probe, "agent.prepare").copy_in[0].src == "tests/$(touch pwned).sh"
    for plan in plans.values():
        literal = {"/boundary/probe/$(touch pwned).sh", "/boundary/alternate/$(touch pwned).sh"}
        assert all(a in literal for a in _all_argv(plan) if "$(" in a), "only as the copied file's literal path"
    assert not list(tmp_path.rglob("pwned")), "no host-side marker file"
    assert not (hfx.fixtures / "tasks" / "inject" / "pwned").exists()
    evidence(
        "inject_001",
        {
            "invalid_name_refusals": {k: v.to_payload() for k, v in refusals.items()},
            "valid_name_plans": {k: v.model_dump(mode="json") for k, v in plans.items()},
            "host_marker_found": [str(p) for p in tmp_path.rglob("pwned")],
        },
    )
