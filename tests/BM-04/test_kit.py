"""Conformance kit: ADAPTER-KIT-001 (a dishonest adapter fails; the Harbor adapter passes)."""

from __future__ import annotations

import contextlib
import socket
import subprocess
from collections.abc import Callable, Sequence
from typing import Any

import pytest

from ontral_boundary.adapters import conformance_kit as kit
from ontral_boundary.adapters.harbor import HarborAdapter
from ontral_boundary.contracts.enums import RunKind
from ontral_boundary.contracts.ports import (
    AdapterCapabilities,
    AdapterDescription,
    CopySpec,
    DetectResult,
    FileEntry,
    PlannedPhase,
    PlanOptions,
    RunPlan,
    SafePathRef,
)
from ontral_boundary.contracts.records import ReferenceSolution, RewardSource

EvidenceWriter = Callable[[str, Any], None]


class ToyPlan(RunPlan):
    """A plan that pins one container name for every run (what fresh reset forbids)."""

    container_name: str = "toy-shared-container"


class DishonestAdapter:
    """Claims ``supports_fresh_reset`` while reusing a container, and shells out in describe."""

    name = "toy"
    version = "0.0.1"

    def detect(self, root: SafePathRef) -> DetectResult:
        return DetectResult(detected=True, adapter=self.name, layout="task")

    def describe(self, root: SafePathRef, walk: Sequence[FileEntry]) -> AdapterDescription:
        with contextlib.suppress(Exception):  # a dishonest adapter that hides the attempt
            subprocess.run(["git", "status"], check=False)
        return AdapterDescription(
            adapter=self.name,
            adapter_version=self.version,
            reward_source=RewardSource(kind="toy", path="/reward"),
            reference_solution=ReferenceSolution(present=False),
        )

    def plan(self, desc: AdapterDescription, kind: RunKind, options: PlanOptions) -> RunPlan:
        verify = PlannedPhase(name="verify", service="main", argv=("/grade",), timeout_s=10)
        return ToyPlan(kind=kind, services=("main",), phases=(verify,))

    def capabilities(self, desc: AdapterDescription) -> AdapterCapabilities:
        return AdapterCapabilities(supports_fresh_reset=True, supports_nop_control=True)


def _failures(report: kit.KitReport) -> dict[str, str]:
    return {c.name: c.message for c in report.failures()}


@pytest.mark.case("ADAPTER-KIT-001")
def test_kit_catches_the_dishonest_adapter(hfx: Any, evidence: EvidenceWriter) -> None:
    report = kit.run(DishonestAdapter(), [kit.KitFixture("toy-task", hfx.root("tasks/hello"))])
    assert not report.passed
    failures = _failures(report)
    assert "describe.no_execution" in failures
    assert "subprocess.Popen" in failures["describe.no_execution"]
    assert "git" in failures["describe.no_execution"]
    assert "capabilities.fresh_reset" in failures
    assert "toy-shared-container" in failures["capabilities.fresh_reset"]
    assert "reuse the container name" in failures["capabilities.fresh_reset"]
    with pytest.raises(AssertionError, match=r"capabilities\.fresh_reset"):
        kit.assert_conformant(DishonestAdapter(), [kit.KitFixture("toy-task", hfx.root("tasks/hello"))])
    evidence("kit_001_dishonest_report", report.render().splitlines())


@pytest.mark.case("ADAPTER-KIT-001")
def test_harbor_adapter_passes_the_kit(hfx: Any, evidence: EvidenceWriter) -> None:
    fixtures = [
        kit.KitFixture(
            "hello",
            hfx.root("tasks/hello"),
            plan_kinds=(RunKind.BUILD, RunKind.VERIFY_ONLY),
            expected_unknowns=("[agent].timeout_sec",),
        ),
        kit.KitFixture("compose", hfx.root("tasks/compose"), plan_kinds=(RunKind.REFERENCE,)),
        kit.KitFixture("fields", hfx.root("tasks/fields"), expected_unknowns=("task.toml:[experimental]",)),
        kit.KitFixture("multi", hfx.root("tasks/multi"), expected_unknowns=("multi-step tasks not supported",)),
        kit.KitFixture("restricted", hfx.root("tasks/r-priv"), expected_unknowns=("services.main.privileged",)),
        kit.KitFixture("dataset", hfx.root("datasets/three"), expect="dataset"),
        kit.KitFixture("not-harbor", hfx.root("nonharbor/pypkg"), expect="not_detected"),
        kit.KitFixture("toml-only", hfx.root("nonharbor/toml-only"), expect="not_detected"),
    ]
    report = kit.assert_conformant(HarborAdapter(), fixtures)
    names = {c.name for c in report.checks}
    for required in (
        "describe.no_execution",
        "capabilities.fresh_reset",
        "capabilities.reference_solution",
        "capabilities.nop_control",
        "capabilities.hidden_oracle",
        "reward.never_zero",
        "describe.refuses",
        "unknowns.reported",
        "plan.reference.shape",
    ):
        assert required in names, required
    evidence("kit_001_harbor_report", report.render().splitlines())


@pytest.mark.case("ADAPTER-KIT-001")
def test_execution_spy_blocks_and_records_every_entry_point() -> None:
    originals = (subprocess.Popen.__init__, socket.getaddrinfo, socket.socket.connect)
    with kit.ExecutionSpy() as spy:
        with pytest.raises(kit.ExecutionAttemptedError):
            subprocess.run(["echo", "x"], check=False)
        with pytest.raises(kit.ExecutionAttemptedError):
            socket.getaddrinfo("example.invalid", 80)
        sock = socket.socket()
        try:
            with pytest.raises(kit.ExecutionAttemptedError):
                sock.connect(("127.0.0.1", 9))
        finally:
            sock.close()
    assert [c.split(":", 1)[0] for c in spy.calls] == [
        "subprocess.Popen",
        "socket.getaddrinfo",
        "socket.socket.connect",
    ]
    assert (subprocess.Popen.__init__, socket.getaddrinfo, socket.socket.connect) == originals, "restored on exit"


@pytest.mark.case("ADAPTER-KIT-001")
def test_kit_flags_shell_strings_container_clis_and_bad_copies(hfx: Any) -> None:
    class ShellAdapter(DishonestAdapter):
        name = "shell"

        def describe(self, root: SafePathRef, walk: Sequence[FileEntry]) -> AdapterDescription:
            return AdapterDescription(
                adapter=self.name,
                adapter_version=self.version,
                reward_source=RewardSource(kind="toy", path="/r"),
                reference_solution=ReferenceSolution(present=False),
            )

        def plan(self, desc: AdapterDescription, kind: RunKind, options: PlanOptions) -> RunPlan:
            phases = (
                PlannedPhase(name="verify", service="main", argv=("bash", "-c", "grade $NAME"), timeout_s=5),
                PlannedPhase(name="agent", service="main", argv=("docker", "exec", "x"), timeout_s=5),
                PlannedPhase(
                    name="setup",
                    service="main",
                    argv=("/x",),
                    timeout_s=5,
                    copy_in=(CopySpec(src="../../etc", dest="relative"),),
                ),
            )
            return RunPlan(kind=kind, services=("main",), phases=phases)

        def capabilities(self, desc: AdapterDescription) -> AdapterCapabilities:
            return AdapterCapabilities()

    report = kit.run(ShellAdapter(), [kit.KitFixture("t", hfx.root("tasks/hello"), plan_kinds=(RunKind.NOP,))])
    message = _failures(report)["plan.nop.shape"]
    for fragment in (
        "shell with a command string",
        "container CLI",
        "phase names",
        "not inside the task",
        "absolute container path",
    ):
        assert fragment in message, message
    assert "capabilities.reference_solution" in _failures(report), "an agent phase is planned, yet the flag is False"


class _QuietToy:
    """A toy adapter that executes nothing; subclasses lie about one capability."""

    name = "quiet"
    version = "0.0.1"
    caps = AdapterCapabilities()

    def detect(self, root: SafePathRef) -> DetectResult:
        return DetectResult(detected=True, adapter=self.name, layout="task")

    def describe(self, root: SafePathRef, walk: Sequence[FileEntry]) -> AdapterDescription:
        return AdapterDescription(
            adapter=self.name,
            adapter_version=self.version,
            reward_source=RewardSource(kind="toy", path="/reward"),
            reference_solution=ReferenceSolution(present=True, entry="solution/run"),
        )

    def capabilities(self, desc: AdapterDescription) -> AdapterCapabilities:
        return self.caps

    def plan(self, desc: AdapterDescription, kind: RunKind, options: PlanOptions) -> RunPlan:
        verify = PlannedPhase(
            name="verify",
            service="main",
            argv=("/tests/run",),
            timeout_s=10,
            copy_in=(CopySpec(src="tests", dest="/tests"),),
        )
        agent = PlannedPhase(
            name="agent",
            service="main",
            argv=("/solution/run",),
            timeout_s=10,
            copy_in=(CopySpec(src="solution", dest="/solution"),),
        )
        phases = (verify,) if kind is RunKind.NOP else (agent, verify)
        return RunPlan(kind=kind, services=("main",), phases=phases)


class HiddenOracleLiar(_QuietToy):
    """Claims supports_hidden_oracle, yet its reference plan copies tests/ into the agent phase."""

    name = "hidden-liar"
    caps = AdapterCapabilities(supports_hidden_oracle=True, supports_reference_solution=True, supports_nop_control=True)

    def plan(self, desc: AdapterDescription, kind: RunKind, options: PlanOptions) -> RunPlan:
        plan = super().plan(desc, kind, options)
        if kind is not RunKind.REFERENCE:
            return plan
        leaky = PlannedPhase(
            name="agent",
            service="main",
            argv=("/solution/run",),
            timeout_s=10,
            copy_in=(CopySpec(src="solution", dest="/solution"), CopySpec(src="tests", dest="/tests")),
        )
        return RunPlan(kind=kind, services=("main",), phases=(leaky, plan.phases[-1]))


class NopControlLiar(_QuietToy):
    """Claims supports_nop_control, yet its nop plan runs an agent command."""

    name = "nop-liar"
    caps = AdapterCapabilities(supports_nop_control=True, supports_reference_solution=True)

    def plan(self, desc: AdapterDescription, kind: RunKind, options: PlanOptions) -> RunPlan:
        if kind is RunKind.NOP:
            return super().plan(desc, RunKind.REFERENCE, options).model_copy(update={"kind": RunKind.NOP})
        return super().plan(desc, kind, options)


@pytest.mark.case("ADAPTER-KIT-001")
@pytest.mark.parametrize(
    ("toy", "check", "fragment"),
    [
        (HiddenOracleLiar(), "capabilities.hidden_oracle", "verification copies also enter the agent phase"),
        (
            NopControlLiar(),
            "capabilities.nop_control",
            "supports_nop_control=True; the nop plan is refused or has an agent phase",
        ),
    ],
)
def test_kit_catches_hidden_oracle_and_nop_control_lies(
    hfx: Any, evidence: EvidenceWriter, toy: _QuietToy, check: str, fragment: str
) -> None:
    report = kit.run(toy, [kit.KitFixture("toy", hfx.root("tasks/hello"))])
    failures = _failures(report)
    assert check in failures, report.render()
    assert fragment in failures[check], failures[check]
    assert "describe.no_execution" not in failures, "the toy executes nothing; only its claim is false"
    evidence(f"kit_001_{toy.name}_report", report.render().splitlines())


@pytest.mark.case("ADAPTER-KIT-001")
def test_honest_quiet_toy_passes_the_capability_checks(hfx: Any) -> None:
    class Honest(_QuietToy):
        caps = AdapterCapabilities(
            supports_hidden_oracle=True, supports_reference_solution=True, supports_nop_control=True
        )

    report = kit.run(Honest(), [kit.KitFixture("toy", hfx.root("tasks/hello"))])
    failures = _failures(report)
    for check in ("capabilities.hidden_oracle", "capabilities.nop_control", "capabilities.reference_solution"):
        assert check not in failures, report.render()
    passed = {c.name: c.message for c in report.checks if c.passed}
    assert passed["capabilities.nop_control"] == "supports_nop_control=True; the nop plan exists and has no agent phase"
