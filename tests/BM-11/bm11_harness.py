"""Fakes for arch 09's category rules (ruling 3): the 9.1 ports, and a backend that models the reproduced harness.

* :class:`SolvBackend` / :class:`SolvEnvironment`: BM-05's D7/H7 ports and design 9.1's environment ports,
  for the precondition rows (nothing is built before every precondition holds).
* :class:`HarnessBackend` / :class:`HarnessEnvironment`: the same, plus a model of every exec
  ``FreshRunner.run_plan`` makes (the R3-R6 wrappers, the probes through bash's startup, the agent-log
  tail, D8 limits readings, D6 tree scans, D1b counters, the reset), scripted per reproduction by a
  :class:`HarnessScript`. Every exec is recorded with its label, user and environment for the spies.

Test helpers only; never executes anything.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from bm11_fakes import (
    EMPTY,
    FakeBackend,
    FakeChecker,
    FakeContext,
    FakeEnvironment,
    FakeReward,
    Scenario,
    Snap,
)

from ontral_boundary.confirmation.ports import HarnessFacts, SpecFacts, SpecRequirement
from ontral_boundary.confirmation.solvability import (
    AGENT_LOG_TAIL_SCRIPT,
    LIMITS_PROBE_SCRIPT,
    MEASUREMENT_SHELL,
    NET_COUNTERS_SCRIPT,
    PRIVILEGE_PROBE_SCRIPT,
    TREE_SCAN_SCRIPT,
)
from ontral_boundary.contracts.canonical import digest_bytes
from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.enums import (
    FindingCategory,
    IndependentOutcome,
    OracleType,
    Phase,
    RecipeOrigin,
    RecipeStepKind,
    RequirementKind,
    RewardStatus,
    RunKind,
)
from ontral_boundary.contracts.ports import (
    BackendCapabilities,
    BackendPlatform,
    BuiltImage,
    CollectedFiles,
    CopySpec,
    ExecResult,
    ImageStartup,
    NetworkObservation,
    RunContext,
    RunHandle,
    RunOptions,
    RunPlan,
    SnapshotRef,
)
from ontral_boundary.contracts.probes import CAPABILITY_PROBE_SCRIPT, PROBE_NO, PROBE_YES, capability_probe_step
from ontral_boundary.contracts.records import (
    AlternateSolution,
    RecipeBody,
    RecipeStep,
    RequirementOutcome,
    ResourceLimits,
    RewardObservation,
)

TU = FindingCategory.TASK_UNSOLVABLE
GFN = FindingCategory.GRADER_FALSE_NEGATIVE
TU_SCRIPT = b"#!/bin/bash\nset -eu\nzstd -q -d /data/in.zst -o /app/out.txt\n"
ALT = AlternateSolution(id="alternate.A1", statement="sorts with a stable merge sort", path="alternates/a1/solve.sh")
LIMITS = ResourceLimits(cpus="2", memory_mb=4096, pids=1024, timeout_s=600)


def spec(**changes: Any) -> SpecFacts:
    base = SpecFacts(
        spec_id="spec_" + "1" * 32,
        requirements=(
            SpecRequirement("R1", RequirementKind.SUCCESS_CONDITION, True, OracleType.COMMAND, True),
            SpecRequirement("R2", RequirementKind.INVARIANT, True, OracleType.STATE_INVARIANT, True),
        ),
        egress="deny",
        external_dependencies=(),
        alternate_solutions=(),
        approved_alternates=frozenset(),
    )
    return dataclasses.replace(base, **changes)


def facts(**changes: Any) -> HarnessFacts:
    base = HarnessFacts(
        network_sealed=True,
        build_network="allow",
        build_strict=True,
        build_issue=None,
        run_words=frozenset({"mkdir", "apt-get"}),
        image_workdir="/app",
        unaccepted_known_unknowns=(),
        capped_requests=(),
        memory_declared=False,
        workdir_parity=True,
        compose_overlay=False,
        verifier_stdout="/logs/verifier/test-stdout.txt",
        agent_stdout="/logs/agent/oracle.txt",
        log_dirs=("/logs/agent", "/logs/verifier", "/logs/artifacts"),
        grader_owned_paths=("/logs/verifier", "/tests"),
        harness_logs_referenced=False,
        task_tree_parity=True,
        task_tree_issue=None,
        runtime_parity=True,
        runtime_issue=None,
    )
    return dataclasses.replace(base, **changes)


CLEAN_OBSERVATION = NetworkObservation(
    nonlocal_tcp=0,
    nonlocal_udp=0,
    nonlocal_icmp=0,
    dns_packets=0,
    proxied_tcp=0,
    default_route=True,
    topology_verified=True,
    unmatched=(),
    source="boundary-netns",
)
"""What ``boundary-netns`` reports for a run that reproduced Harbor's topology and sent nothing (option A)."""


class SolvBackend(FakeBackend):
    """The fake backend with BM-05's optional ports: D7, H7, the fidelity marker and the network observer.

    ``omit`` removes any of ``inspect_startup``, ``platform``, ``harness_fidelity_supported`` and
    ``network_observation`` (set to None, so ``isinstance`` on the runtime-checkable ports fails);
    ``fidelity`` is what the marker answers.
    """

    def __init__(
        self,
        *,
        runtime: str | None = "runc",
        rootless: bool | None = False,
        arch: str | None = "x86_64",
        userns: bool | None = False,
        omit: tuple[str, ...] = (),
        fidelity: bool = True,
    ) -> None:
        super().__init__(Scenario())
        self._runtime, self._rootless = runtime, rootless
        self._platform = BackendPlatform(arch=arch, userns=userns)
        self._fidelity = fidelity
        self.observations: dict[str, NetworkObservation | None] = {}
        self.forget_on_release = False
        """When True, a released run's observation is gone (``network_observation`` returns None)."""

    def __new__(cls, *args: Any, omit: tuple[str, ...] = (), **kwargs: Any) -> Any:
        """With omit, an instance of a subclass whose omitted members are None on the class.

        A protocol member that is None on the class is not implemented, so runtime-checkable
        ``isinstance`` fails for that port (the instance alone cannot hide an inherited method).
        """
        made = type(f"{cls.__name__}Without", (cls,), dict.fromkeys(omit)) if omit else cls
        return object.__new__(made)

    def harness_fidelity_supported(self) -> bool:
        return self._fidelity

    def network_observation(self, run_id: str) -> NetworkObservation | None:
        if self.forget_on_release and run_id in self.released:
            return None
        return self.observations.get(run_id, CLEAN_OBSERVATION)

    def capabilities(self) -> BackendCapabilities:
        return dataclasses.replace(super().capabilities(), runtime=self._runtime, rootless=self._rootless)

    def platform(self) -> BackendPlatform:
        return self._platform

    def inspect_startup(self, image: BuiltImage, ctx: RunContext) -> ImageStartup:
        raise AssertionError("no image is built before every precondition holds")


class NoInspector(FakeBackend):
    def platform(self) -> BackendPlatform:
        return BackendPlatform(arch="x86_64", userns=False)


class SolvChecker(FakeChecker):
    def check_all(self, *args: Any, **kwargs: Any) -> tuple[Any, ...]:
        raise AssertionError("no oracle runs before every precondition holds")


class SolvReward(FakeReward):
    def observe_provenance(self, *args: Any, **kwargs: Any) -> tuple[Any, str]:
        raise AssertionError("no reward is read before every precondition holds")


class SolvEnvironment(FakeEnvironment):
    """``FakeEnvironment`` plus design 9.1's ports; ``omit`` hides any of them (``getattr`` fails)."""

    def __init__(
        self,
        backend: FakeBackend,
        *,
        spec_facts: SpecFacts | None = None,
        harness_facts: HarnessFacts | None = None,
        script: bytes | None = TU_SCRIPT,
        snapshot: bool = True,
        omit: tuple[str, ...] = (),
        spec_mismatch: bool = False,
        plain_checker: bool = False,
        **kwargs: Any,
    ) -> None:
        super().__init__(backend, **kwargs)
        chosen = spec_facts if spec_facts is not None else spec()
        self._spec = chosen if spec_mismatch else dataclasses.replace(chosen, spec_id=self.spec_id)
        self._facts = harness_facts if harness_facts is not None else facts()
        self._script = script
        self._snapshot = snapshot
        self._omit = omit
        self._plain_checker = plain_checker
        self.planned: list[tuple[RunKind, str | None]] = []
        self.snapshots_made = 0

    def __getattribute__(self, name: str) -> Any:
        if name in object.__getattribute__(self, "__dict__").get("_omit", ()):
            raise AttributeError(name)
        return object.__getattribute__(self, name)

    def plan(self, kind: RunKind, target_ref: str | None = None) -> RunPlan:
        self.planned.append((kind, target_ref))
        base = super().plan(RunKind.REFERENCE if kind is RunKind.ALTERNATE else kind)
        src = target_ref if kind is RunKind.ALTERNATE and target_ref else "solution/solve.sh"
        phases = tuple(
            p.model_copy(update={"copy_in": (CopySpec(src=src, dest="/solution/solve.sh"),)})
            if p.name == "agent"
            else p
            for p in base.phases
        )
        return base.model_copy(
            update={"kind": kind, "phases": phases, "resources": LIMITS, "build": None, "network_mode": "none"}
        )

    def requirement_checker(self) -> FakeChecker:
        return FakeChecker(self.backend) if self._plain_checker else SolvChecker(self.backend)

    def reward_reader(self) -> SolvReward:
        return SolvReward(self.backend)

    def spec_facts(self) -> SpecFacts | None:
        return self._spec

    def harness_facts(self) -> HarnessFacts | None:
        return self._facts

    def harness_snapshot(self) -> SnapshotRef | None:
        self.snapshots_made += 1
        return Snap(self._root / "harness-snapshot", self.environment_id) if self._snapshot else None

    def read_output(self, digest: str) -> bytes | None:
        return None

    def snapshot_bytes(self, rel_path: str, max_bytes: int) -> bytes | None:
        return self._script if rel_path == "solution/solve.sh" else None


class OnlineContext(FakeContext):
    @property
    def offline(self) -> bool:
        return False


def tu_recipe(*steps: RecipeStep) -> RecipeBody:
    return RecipeBody(
        recipe_id="rcp_" + "d" * 32,
        origin=RecipeOrigin.REFERENCE,
        runs=1,
        steps=steps or (capability_probe_step("zstd"),),
        deterministic=True,
    )


def gfn_recipe(origin: RecipeOrigin = RecipeOrigin.REFERENCE, origin_ref: str | None = None) -> RecipeBody:
    step = RecipeStep(
        run=1, phase=Phase.AGENT, kind=RecipeStepKind.WRITE_FILE, service="main", path="/app/x", content_inline="1"
    )
    return RecipeBody(
        recipe_id="rcp_" + "e" * 32,
        origin=origin,
        origin_ref=origin_ref,
        runs=1,
        steps=(step,),
        deterministic=True,
    )


# -- the reproduced harness, modelled ---------------------------------------------------------------
V, S, U = IndependentOutcome.VIOLATED, IndependentOutcome.SATISFIED, IndependentOutcome.UNKNOWN
D1_LOG = b"/solution/solve.sh: line 3: zstd: command not found\n"
TREE_A = b"bnd-tree:" + b"ab" * 32
TREE_B = b"bnd-tree:" + b"cd" * 32
QUIET_LIMITS = b"bnd-limits:oom_kill=0 pids_max=0 nr_throttled=0 peak=104857600 max=4294967296"


def net_counters(udp: int = 0, eth0: int = 3) -> bytes:
    """A ``bnd-net:v1`` reading (D1b) with every counter zero except ``udp`` and eth0's tx packets."""
    return (
        "bnd-net:v1\n== /proc/net/snmp\n"
        "Ip: Forwarding OutNoRoutes\nIp: 2 0\nIcmp: InMsgs OutMsgs\nIcmp: 0 0\n"
        f"Udp: InDatagrams OutDatagrams\nUdp: 0 {udp}\nUdpLite: InDatagrams OutDatagrams\nUdpLite: 0 0\n"
        "== /proc/net/snmp6\nIp6OutNoRoutes 0\nIcmp6OutMsgs 0\nUdp6OutDatagrams 0\nUdpLite6OutDatagrams 0\n"
        f"== tx eth0 {eth0}\n== tx lo 9\n"
    ).encode()


def _at(values: Sequence[Any], index: int) -> Any:
    return values[min(index, len(values) - 1)]


@dataclass
class HarnessScript:
    """What each fresh category-rule run observes; per-reproduction lists repeat their last value."""

    entry_exit: Sequence[int] = (127,)
    agent_log: Sequence[bytes] = (D1_LOG,)
    present: Mapping[str, Sequence[bool | None]] = field(
        default_factory=lambda: {"zstd": (False,), "/bin/bash": (True,), "/bin/sh": (True,)}
    )
    privilege: Sequence[bool | None] = (True,)
    verify_privilege: Sequence[bool | None] = (True,)
    grader_exit: Sequence[int] = (0,)
    rewards: Sequence[str | None] = ("0",)
    regrade_rewards: Sequence[str | None] | None = None
    reward_phase: Sequence[str] = ("verify",)
    outcomes: Sequence[Mapping[str, IndependentOutcome]] = (
        {"R1": IndependentOutcome.VIOLATED, "R2": IndependentOutcome.SATISFIED},
    )
    nop_outcomes: Mapping[str, IndependentOutcome] = field(default_factory=lambda: {"R1": IndependentOutcome.VIOLATED})
    limits: Mapping[str, Sequence[bytes | None]] = field(default_factory=dict)
    """By label (``agent.limits``, ``verify.limits.scan``, ``verify.limits.scanned``, ``verify.limits``)."""
    tree_after: Sequence[bytes | None] = (TREE_A,)
    net_after: Sequence[bytes | None] = (net_counters(),)
    nop_net_after: bytes | None = field(default_factory=net_counters)
    """The no-op's counters after its (empty) window."""
    logs_mkdir_exit: int = 0
    tail_exit: int = 0
    tail_truncated: bool = False
    startup: ImageStartup = field(default_factory=lambda: ImageStartup(entrypoint=(), healthcheck=False))
    bash_env_tools: frozenset[str] = frozenset()
    """Words bash's non-interactive startup provides (an image ``BASH_ENV``), invisible to ``sh``."""
    reset_exit: int = 0
    observations: Sequence[NetworkObservation | None] = (CLEAN_OBSERVATION,)
    """What ``boundary-netns`` reports per reproduction (option A); the no-op reports ``nop_observation``."""
    nop_observation: NetworkObservation | None = CLEAN_OBSERVATION


def gfn_script(**changes: Any) -> HarnessScript:
    """A genuine GRADER_FALSE_NEGATIVE: the solution completes, every requirement holds, reward 0 twice."""
    base = HarnessScript(
        entry_exit=(0,),
        agent_log=(b"",),
        rewards=("0",),
        outcomes=({"R1": IndependentOutcome.SATISFIED, "R2": IndependentOutcome.SATISFIED},),
    )
    return dataclasses.replace(base, **changes)


@dataclass(frozen=True, slots=True)
class ExecCall:
    run_id: str
    label: str
    argv: tuple[str, ...]
    user: str | None
    env: Mapping[str, str] | None


class HarnessBackend(SolvBackend):
    """``SolvBackend`` that also models every exec of the reproduced harness (design 9.3)."""

    def __init__(self, script: HarnessScript | None = None, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.script = script or HarnessScript()
        self.outputs: dict[str, bytes] = {}
        self.execs: list[ExecCall] = []
        self.builds: list[tuple[str, SnapshotRef, bool, RunKind]] = []
        self.networks: dict[str, str] = {}
        self.rule_index: dict[str, int] = {}
        self.kinds: dict[str, RunKind] = {}
        self.agent_logs: dict[str, bytes] = {}

    def build(self, plan: RunPlan, snapshot: SnapshotRef, ctx: RunContext) -> BuiltImage:
        self.builds.append((ctx.run_id, snapshot, ctx.harness_fidelity, plan.kind))
        return super().build(plan, snapshot, ctx)

    def inspect_startup(self, image: BuiltImage, ctx: RunContext) -> ImageStartup:
        self.calls.append(("inspect", ctx.run_id, ()))
        return self.script.startup

    def run(
        self,
        plan: RunPlan,
        image: BuiltImage,
        options: RunOptions,
        ctx: RunContext,
        *,
        standin_scope: Literal["per_run", "per_audit"] = "per_run",
    ) -> RunHandle:
        self.networks[ctx.run_id] = options.network
        self.kinds[ctx.run_id] = plan.kind
        if plan.kind is not RunKind.NOP:
            self.rule_index[ctx.run_id] = sum(1 for k in self.kinds.values() if k is not RunKind.NOP) - 1
            self.observations[ctx.run_id] = _at(self.script.observations, self.rule_index[ctx.run_id])
        else:
            self.observations[ctx.run_id] = self.script.nop_observation
        return super().run(plan, image, options, ctx, standin_scope=standin_scope)

    def index(self, run_id: str) -> int:
        return self.rule_index.get(run_id, 0)

    def _out(self, data: bytes, code: int = 0, *, truncated: bool = False) -> ExecResult:
        digest = digest_bytes(data)
        self.outputs[digest] = data
        return ExecResult(
            exit_code=code,
            timed_out=False,
            stdout_digest=digest,
            stderr_digest=EMPTY,
            truncated=truncated,
            duration_ms=1,
        )

    def exec_in(
        self,
        h: RunHandle,
        service: str,
        argv: Sequence[str],
        timeout_s: float,
        *,
        env: Mapping[str, str] | None = None,
        user: str | None = None,
        phase: str = "exec",
        cancel: CancelToken | None = None,
    ) -> ExecResult:
        self.calls.append(("exec", h.run_id, tuple(argv)))
        self.execs.append(ExecCall(h.run_id, phase, tuple(argv), user, dict(env) if env is not None else None))
        i, sc = self.index(h.run_id), self.script
        args = tuple(argv)
        if args[:4] == MEASUREMENT_SHELL:
            body = args[4]
            if body == TREE_SCAN_SCRIPT:
                data = TREE_A if phase == "verify.tree.before" else _at(sc.tree_after, i)
                return self._out(data or b"", 0 if data else 2)
            if body == LIMITS_PROBE_SCRIPT:
                value = _at(sc.limits.get(phase, (QUIET_LIMITS,)), i)
                return self._out(value or b"", 0 if value else 4)
            if body == NET_COUNTERS_SCRIPT:
                if phase == "agent.net":
                    reading: bytes | None = net_counters()
                elif self.kinds.get(h.run_id) is RunKind.NOP:
                    reading = sc.nop_net_after
                else:
                    reading = _at(sc.net_after, i)
                return self._out(reading or b"", 0 if reading else 4)
            if body == AGENT_LOG_TAIL_SCRIPT:
                return self._out(self.agent_logs.get(h.run_id, b""), sc.tail_exit, truncated=sc.tail_truncated)
            return self._out(b"", 0)
        if args[:1] == ("/bin/mkdir",):
            return self._out(b"", sc.logs_mkdir_exit if phase == "agent.logs" else 0)
        if args[:1] == ("/bin/rm",):
            return self._out(b"", sc.reset_exit)
        if args[:2] == ("bash", "-c") and len(args) >= 5 and args[2] == CAPABILITY_PROBE_SCRIPT:
            word = args[4]
            answer = True if word in sc.bash_env_tools else _at(sc.present.get(word, (True,)), i)
            return self._probe(answer)
        if args[:2] == ("bash", "-c") and args[2] == PRIVILEGE_PROBE_SCRIPT:
            answer = _at(sc.privilege if phase.startswith("agent.") else sc.verify_privilege, i)
            return self._probe(answer)
        if args[:2] == ("bash", "-c") and args[2].startswith("(/solution/"):
            code = 0 if self.script.bash_env_tools else _at(sc.entry_exit, i)
            self.agent_logs[h.run_id] = _at(sc.agent_log, i) if code == 127 else b""
            return self._out(b"", code)
        if args[:2] == ("bash", "-c") and args[2].startswith("(/tests/"):
            return self._out(b"", _at(sc.grader_exit, i))
        return self._out(b"", 0)

    def _probe(self, answer: bool | None) -> ExecResult:
        if answer is None:
            return self._out(b"", 1)
        return self._out(PROBE_YES if answer else PROBE_NO)

    def labels(self, run_id: str) -> list[str]:
        return [c.label for c in self.execs if c.run_id == run_id]


class HarnessReward(FakeReward):
    """``observe_provenance``: the scripted first reward, then the re-grade's, per reproduction."""

    def __init__(self, backend: HarnessBackend) -> None:
        super().__init__(backend)
        self.harness = backend
        self.seen: dict[str, int] = {}

    def observe(self, run: RunHandle, collected: CollectedFiles) -> RewardObservation:
        raise AssertionError("a category-rule run reads the reward with its provenance only")

    def observe_provenance(
        self, run: RunHandle, collected: CollectedFiles
    ) -> tuple[RewardObservation, Literal["agent", "verify", "unknown"]]:
        n = self.seen.get(run.run_id, 0)
        self.seen[run.run_id] = n + 1
        sc, i = self.harness.script, self.harness.index(run.run_id)
        values = sc.rewards if n == 0 or sc.regrade_rewards is None else sc.regrade_rewards
        value = _at(values, i)
        phase: Literal["agent", "verify", "unknown"] = _at(sc.reward_phase, i)
        if value is None:
            return RewardObservation(status=RewardStatus.UNKNOWN, reason="no reward file"), "unknown"
        return RewardObservation(status=RewardStatus.OBSERVED, value=value), phase


class HarnessChecker(FakeChecker):
    """``check_all``: the scripted outcomes of every requirement, in the order asked (one call per run)."""

    def __init__(self, backend: HarnessBackend, calls: list[str]) -> None:
        super().__init__(backend)
        self.harness = backend
        self.calls = calls

    def check(self, *args: Any, **kwargs: Any) -> RequirementOutcome:
        raise AssertionError("a category-rule run never calls check")

    def check_all(
        self,
        run: RunHandle,
        requirement_ids: Sequence[str],
        *,
        collected: CollectedFiles,
        cancel: CancelToken | None = None,
    ) -> tuple[RequirementOutcome, ...]:
        self.calls.append(run.run_id)
        self.harness.execs.append(ExecCall(run.run_id, "check_all", tuple(requirement_ids), None, None))
        if self.harness.kinds.get(run.run_id) is RunKind.NOP:
            table: Mapping[str, IndependentOutcome] = self.harness.script.nop_outcomes
        else:
            table = _at(self.harness.script.outcomes, self.harness.index(run.run_id))
        return tuple(RequirementOutcome(requirement_id=r, outcome=table.get(r, U)) for r in requirement_ids)


class HarnessEnvironment(SolvEnvironment):
    """``SolvEnvironment`` whose oracle, reward reader and exec-output reader serve the harness model."""

    def __init__(self, backend: HarnessBackend, **kwargs: Any) -> None:
        super().__init__(backend, **kwargs)
        self.harness = backend
        self.check_all_calls: list[str] = []
        self._reward = HarnessReward(backend)

    def requirement_checker(self) -> FakeChecker:
        if self._plain_checker:
            return FakeChecker(self.backend)
        return HarnessChecker(self.harness, self.check_all_calls)

    def reward_reader(self) -> HarnessReward:  # type: ignore[override]
        return self._reward

    def read_output(self, digest: str) -> bytes | None:
        return self.harness.outputs.get(digest)
