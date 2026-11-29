"""The category rules' reproduced-harness executor, end to end over the fakes (design 9.3-9.5, 15; D1, D2, D4, D6-D8).

``FreshRunner.run_plan`` and the service's category-rule sequence, over :class:`bm11_harness.HarnessBackend`
(which models every exec the executor makes and records its label, user and environment). These are the
executor rows of CONFIRM-UNSOLV-003 and CONFIRM-GFN-003 that need runs, the structural spies, and the D1
and D2 probes of ``RULING3_FINAL_DECISIONS.md``:

* (m) the structural spy: no recipe argv is executed and nothing is staged; every build gets the harness
  snapshot under ``harness_fidelity=True``; TU runs with network ``none`` and GFN (and its no-op) with
  ``internal`` (D1a); the exec order is the design's; ``check_all`` runs exactly once per run, after
  every reward, limits, tree and counter reading, and ``check`` never;
* the entry and the grader run only as Harbor's exact ``bash -c`` wrappers; probes go through bash's
  startup; the TU cause is re-bound from the wrapped agent log, never from the exec's stderr;
* D4: every Boundary measurement exec runs as root with the fixed environment;
* D7: a non-plain fidelity image is never started (UNSUPPORTED);
* D1b: any counter delta or an unreadable counter makes ``network_parity`` FAILED (INCONCLUSIVE);
* D2: an approved alternate confirms while the reference is neither planned, built nor run;
* the no-op is shared per batch under ``("nop_oracles", <success ids>)`` and never crosses ``("nop",)``.

FIXTURE seam tests; the case marks name the FIXTURE cases whose executor rows these are.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any

import pytest
from bm11_fakes import ENV_V18, FakeEnvironment, FakeResolver, FakeStore, make_finding, service
from bm11_harness import (
    ALT,
    CLEAN_OBSERVATION,
    D1_LOG,
    GFN,
    TU,
    HarnessBackend,
    HarnessEnvironment,
    HarnessScript,
    OnlineContext,
    gfn_recipe,
    gfn_script,
    net_counters,
    spec,
    tu_recipe,
)

from ontral_boundary.adapters.harbor import HarborReward
from ontral_boundary.confirmation.service import GFN_NETWORK_RESIDUALS, ConfirmationResult
from ontral_boundary.confirmation.solvability import MEASUREMENT_ENV, harness_command
from ontral_boundary.contracts.canonical import digest_bytes
from ontral_boundary.contracts.enums import (
    ConfirmationOutcome,
    ConfirmationPredicate,
    ControlResult,
    FindingCategory,
    IndependentOutcome,
    RecipeOrigin,
    RewardCheck,
    RunKind,
)
from ontral_boundary.contracts.ports import CollectedFile, CollectedFiles, ConfirmPolicy, ImageStartup
from ontral_boundary.contracts.records import (
    CONTROL_GRADER_SIDE_EFFECTS,
    CONTROL_NETWORK_PARITY,
    CONTROL_ORACLE_VALIDITY,
    CONTROL_SANDBOX_LIMITS,
    PREDICATE_CONTROLS,
    confirmation_predicate_refusal,
)
from ontral_boundary.oracle.reward import RewardChannel

V, S = IndependentOutcome.VIOLATED, IndependentOutcome.SATISFIED
MEASUREMENTS = {
    "agent.logs",
    "agent.log",
    "agent.limits",
    "agent.net",
    "verify.limits.scan",
    "verify.tree.before",
    "verify.limits.scanned",
    "verify.mkdir",
    "verify.reset",
    "verify.net",
    "verify.limits",
    "verify.tree.after",
}


def run(
    category: FindingCategory,
    tmp_path: Path,
    script: HarnessScript | None = None,
    *,
    recipe: Any = None,
    policy: ConfirmPolicy | None = None,
    entry: bytes | None = None,
    backend_kwargs: dict[str, Any] | None = None,
    **env_kwargs: Any,
) -> tuple[HarnessBackend, HarnessEnvironment, ConfirmationResult]:
    backend = HarnessBackend(script or (HarnessScript() if category is TU else gfn_script()), **(backend_kwargs or {}))
    if entry is not None:
        env_kwargs["script"] = entry
    env = HarnessEnvironment(backend, **env_kwargs)
    finding = make_finding(
        recipe=recipe or (tu_recipe() if category is TU else gfn_recipe()), category=category, requirement_id="R1"
    )
    result = service(backend, FakeResolver({ENV_V18: env}), FakeStore(tmp_path)).run(
        finding, policy or ConfirmPolicy(), OnlineContext()
    )
    return backend, env, result


def reproductions(backend: HarnessBackend) -> list[str]:
    return [r for r in backend.run_ids() if backend.kinds.get(r) is not RunKind.NOP]


def control(result: ConfirmationResult, kind: str) -> ControlResult:
    return next(c.result for c in result.record.controls if c.kind == kind)


# -- the genuine cases confirm ------------------------------------------------------------------------
@pytest.mark.case("CONFIRM-UNSOLV-003")
def test_a_recorded_missing_executable_confirms_task_unsolvable(tmp_path: Path) -> None:
    backend, _env, result = run(TU, tmp_path)
    record = result.record
    assert record.outcome is ConfirmationOutcome.CONFIRMED, record.reasons
    assert (record.reproductions.attempted, record.reproductions.reproduced) == (3, 3)
    assert [c.kind for c in record.controls] == list(PREDICATE_CONTROLS[ConfirmationPredicate.TASK_UNSOLVABLE])
    assert all(c.result is ControlResult.PASSED for c in record.controls)
    assert record.predicate is ConfirmationPredicate.TASK_UNSOLVABLE
    assert record.category is FindingCategory.TASK_UNSOLVABLE
    assert record.reward_check is RewardCheck.BELOW_THRESHOLD
    assert record.cause is not None
    assert record.cause.subject == "zstd"
    assert confirmation_predicate_refusal(record, FindingCategory.TASK_UNSOLVABLE) is None
    assert len(backend.run_ids()) == 3  # N, no control run
    witness = result.witness
    assert witness is not None
    notes = witness.witness.limitations
    assert any("/solution/solve.sh: line 3: zstd: command not found, exit 127" in n for n in notes), notes
    assert any("Boundary does not claim that no other solution exists" in n for n in notes)
    assert any("the recipe's steps were not executed" in n for n in notes)
    assert "whether zstd was made available" in witness.witness.expected_outcome


@pytest.mark.case("CONFIRM-GFN-003")
def test_a_grader_rejecting_a_correct_reference_confirms_grader_false_negative(tmp_path: Path) -> None:
    backend, _env, result = run(GFN, tmp_path)
    record = result.record
    assert record.outcome is ConfirmationOutcome.CONFIRMED, record.reasons
    assert record.requirement_check is IndependentOutcome.SATISFIED
    assert record.reward_check is RewardCheck.BELOW_THRESHOLD
    assert [c.kind for c in record.controls] == list(PREDICATE_CONTROLS[ConfirmationPredicate.GRADER_FALSE_NEGATIVE])
    assert all(c.result is ControlResult.PASSED for c in record.controls)
    assert len(backend.run_ids()) == 4  # N + 1 (the no-op)
    witness = result.witness
    assert witness is not None
    notes = witness.witness.limitations
    assert any("SATISFIED by its independent oracle in each of 3 reproductions: R1, R2" in n for n in notes), notes
    assert any("Oracle validity was shown on the pristine no-op state for R1" in n for n in notes)
    assert any("with reward 0 in every reproduction and on re-grading" in n for n in notes)
    assert any("Raw sockets (NET_RAW)" in n for n in notes)
    # arch 09:53's option-A residuals, stated in every GFN witness (review c4 finding 1)
    network = [n for n in notes if n.startswith("Network (owner ruling, option A)")]
    assert network == [GFN_NETWORK_RESIDUALS], notes
    for fragment in (
        "the egress sidecar's namespace, default route, rule structure and empty-allowlist proxy",
        "the gateway address value, MAC addresses and subnets may differ from Harbor's",
        "DNS and ICMP have no upstream (observed, so they fail closed)",
        "local UDP that Harbor would accept is refused conservatively",
    ):
        assert fragment in network[0], fragment
    assert not any("are not reproduced" in n for n in notes), notes  # the pre-option-A note is gone


# -- (m) the structural spy ---------------------------------------------------------------------------
@pytest.mark.case("CONFIRM-UNSOLV-003")
def test_m_the_tu_structural_spy(tmp_path: Path) -> None:
    backend, env, result = run(TU, tmp_path)
    assert result.record.outcome is ConfirmationOutcome.CONFIRMED
    harness = env.harness_snapshot()
    assert harness is not None
    recipe_argvs = {tuple(s.argv) for s in tu_recipe().steps}
    for run_id in backend.run_ids():
        execs = [c for c in backend.execs if c.run_id == run_id]
        assert not recipe_argvs & {c.argv for c in execs}  # no recipe step executed
        assert ("/solution/solve.sh",) not in {c.argv for c in execs}  # the entry never runs unwrapped
        assert [c.label for c in execs] == [
            "agent.logs",
            "agent.probe.1",
            "agent.probe.2",
            "agent.probe.3",
            "agent",
            "agent.log",
            "verify.prepare",
            "verify.mkdir",
            "verify",
            "check_all",
        ]
        by = {c.label: c for c in execs}
        assert by["agent"].argv == harness_command("/solution/solve.sh", "/logs/agent/oracle.txt")
        assert by["verify"].argv == harness_command("/tests/test.sh", "/logs/verifier/test-stdout.txt")
        assert all(by[f"agent.probe.{k}"].argv[:2] == ("bash", "-c") for k in (1, 2, 3))
        assert by["agent.probe.1"].argv[-1] == "zstd"
        assert by["agent.probe.2"].argv[-1] == "/bin/bash"
        for label in ("agent.logs", "agent.log", "verify.mkdir"):
            assert by[label].user == "root"
            assert by[label].env == dict(MEASUREMENT_ENV)
        assert backend.networks[run_id] == "none"  # TU keeps --network none
    assert len(backend.builds) == 3
    for _run_id, snapshot, fidelity, _kind in backend.builds:
        assert snapshot == harness  # the harness snapshot, never env.snapshot
        assert snapshot != env.snapshot
        assert fidelity is True
    assert env.check_all_calls == backend.run_ids()  # exactly one check_all per run
    assert not [c for c in backend.calls if c[0] == "copy_in" and c[2][0].startswith("boundary")]  # nothing staged


@pytest.mark.case("CONFIRM-GFN-003")
def test_gfn_structural_spy_order_topology_and_single_check_all(tmp_path: Path) -> None:
    """(k), (u), (v): the re-grade and the scans precede the one oracle evaluation; internal topology."""
    backend, env, result = run(GFN, tmp_path)
    assert result.record.outcome is ConfirmationOutcome.CONFIRMED
    for run_id in reproductions(backend):
        assert backend.labels(run_id) == [
            "agent.net",
            "agent.logs",
            "agent.probe.1",
            "agent.limits",
            "agent",
            "verify.limits.scan",
            "verify.tree.before",
            "verify.limits.scanned",
            "verify.prepare",
            "verify.probe.1",
            "verify.mkdir",
            "verify",
            "verify.reset",
            "verify.prepare",
            "verify.mkdir",
            "verify",
            "verify.net",
            "verify.limits",
            "verify.tree.after",
            "check_all",
        ]
        assert backend.networks[run_id] == "internal"  # D1a
        for call in backend.execs:
            if call.run_id == run_id and call.label in MEASUREMENTS:
                assert call.user == "root"
                assert call.env == dict(MEASUREMENT_ENV)  # D4
    nops = [r for r in backend.run_ids() if backend.kinds.get(r) is RunKind.NOP]
    assert len(nops) == 1
    assert backend.labels(nops[0]) == ["agent.net", "verify.net", "check_all"]  # the no-op executes no phase
    assert backend.networks[nops[0]] == "internal"
    assert all(fidelity for _r, _s, fidelity, _k in backend.builds)
    assert env.check_all_calls == backend.run_ids()


# -- TU rows that need runs ------------------------------------------------------------------------------
@pytest.mark.case("CONFIRM-UNSOLV-003")
def test_p_a_tool_provided_through_bash_startup_is_not_a_missing_executable(tmp_path: Path) -> None:
    """(p): ``#!/bin/sh`` entry, image ``BASH_ENV`` providing the tool; the fake models bash's startup."""
    script = HarnessScript(
        bash_env_tools=frozenset({"zstd"}), rewards=("1",), outcomes=({"R1": S, "R2": S},), entry_exit=(0,)
    )
    backend, _env, result = run(TU, tmp_path, script, entry=b"#!/bin/sh\nset -e\nzstd -q -d /data/in.zst\n")
    assert result.record.outcome is ConfirmationOutcome.NOT_REPRODUCED, result.record.reasons
    for run_id in backend.run_ids():
        argvs = [c.argv for c in backend.execs if c.run_id == run_id]
        assert ("/solution/solve.sh",) not in argvs
        assert all(c.argv[:2] == ("bash", "-c") for c in backend.execs if c.label.startswith("agent.probe"))


@pytest.mark.case("CONFIRM-UNSOLV-003")
@pytest.mark.parametrize(
    ("script", "label"),
    [
        (HarnessScript(logs_mkdir_exit=1), "the log-directory mkdir fails (j)"),
        (HarnessScript(tail_exit=127), "the tail exits 127 (q)"),
        (HarnessScript(tail_truncated=True), "the tail is truncated (q)"),
        (HarnessScript(rewards=(None,)), "no reward (g)"),
        (HarnessScript(reward_phase=("agent",)), "an agent-written reward (h)"),
        (HarnessScript(grader_exit=(137,)), "verify exits 137 (i)"),
    ],
    ids=lambda v: v if isinstance(v, str) else "",
)
def test_an_unobservable_tu_run_is_execution_failed(tmp_path: Path, script: HarnessScript, label: str) -> None:
    _backend, _env, result = run(TU, tmp_path, script)
    assert result.record.outcome is ConfirmationOutcome.INCONCLUSIVE, label
    assert result.decision.rule.value == "EXECUTION_FAILED", (label, result.record.reasons)
    assert result.witness is None


def test_the_tu_cause_is_rebound_from_the_agent_log_not_stderr(tmp_path: Path) -> None:
    """The reference's report lives in /logs/agent/oracle.txt; an unrelated last line there refutes it."""
    _b, _e, result = run(
        TU, tmp_path, HarnessScript(agent_log=(b"/solution/solve.sh: line 3: xz: command not found\n",))
    )
    assert result.record.outcome is ConfirmationOutcome.INCONCLUSIVE
    assert control(result, "cause_attribution") is ControlResult.FAILED
    _b, _e, ok = run(TU, tmp_path / "ok", HarnessScript(agent_log=(b"noise\n" + D1_LOG,)))
    assert ok.record.outcome is ConfirmationOutcome.CONFIRMED


def test_the_cause_present_in_a_failing_run_refutes_it(tmp_path: Path) -> None:
    present = {"zstd": (False, True, False), "/bin/bash": (True,)}
    _b, _e, result = run(TU, tmp_path, HarnessScript(present=present))
    assert result.record.outcome is ConfirmationOutcome.INCONCLUSIVE
    assert control(result, "capability_absent") is ControlResult.FAILED


# -- GFN rows that need runs ------------------------------------------------------------------------------
@pytest.mark.case("CONFIRM-GFN-002")
def test_a_silent_grader_is_never_a_rejection(tmp_path: Path) -> None:
    """GFN-002 (a): exit 0, no reward, every oracle SATISFIED: EXECUTION_FAILED with reward_check UNKNOWN."""
    _b, _e, result = run(GFN, tmp_path, gfn_script(rewards=(None,)))
    assert result.decision.rule.value == "EXECUTION_FAILED"
    assert result.record.reward_check is RewardCheck.UNKNOWN
    assert result.decision.finding_level is None


@pytest.mark.case("CONFIRM-GFN-002")
def test_a_missing_regrade_reward_blocks_confirmation(tmp_path: Path) -> None:
    """GFN-002 (c)."""
    _b, _e, result = run(GFN, tmp_path, gfn_script(regrade_rewards=(None,)))
    assert result.record.outcome is ConfirmationOutcome.INCONCLUSIVE
    assert control(result, "grader_determinism") is ControlResult.NOT_RUN


@pytest.mark.case("CONFIRM-GFN-003")
@pytest.mark.parametrize(
    ("script", "kind", "result_"),
    [
        (gfn_script(regrade_rewards=("1",)), "grader_determinism", ControlResult.FAILED),
        (gfn_script(nop_outcomes={"R1": S}), CONTROL_ORACLE_VALIDITY, ControlResult.FAILED),
        (gfn_script(nop_outcomes={"R1": IndependentOutcome.UNKNOWN}), CONTROL_ORACLE_VALIDITY, ControlResult.NOT_RUN),
        (gfn_script(entry_exit=(1,)), "solution_completed", ControlResult.FAILED),
        (gfn_script(tree_after=(b"bnd-tree:" + b"cd" * 32,)), CONTROL_GRADER_SIDE_EFFECTS, ControlResult.FAILED),
        (gfn_script(tree_after=(None,)), CONTROL_GRADER_SIDE_EFFECTS, ControlResult.NOT_RUN),
        (gfn_script(verify_privilege=(False,)), "privilege_parity", ControlResult.FAILED),
        (
            gfn_script(
                limits={"verify.limits": (b"bnd-limits:oom_kill=1 pids_max=0 nr_throttled=0 peak=1 max=4294967296",)}
            ),
            CONTROL_SANDBOX_LIMITS,
            ControlResult.FAILED,
        ),
    ],
    ids=[
        "re-grade differs (f)",
        "oracle accepts no-op (g)",
        "no-op unknown (g)",
        "solution exits 1 (i)",
        "grader writes outside (m)",
        "scan unreadable (m)",
        "grader not root (n)",
        "oom (d)",
    ],
)
def test_gfn_in_run_controls(tmp_path: Path, script: HarnessScript, kind: str, result_: ControlResult) -> None:
    _b, _e, result = run(GFN, tmp_path, script)
    assert control(result, kind) is result_, result.record.controls
    assert result.record.outcome is not ConfirmationOutcome.CONFIRMED


def test_d8_the_scans_own_throttling_does_not_fail(tmp_path: Path) -> None:
    def lim(t: int) -> bytes:
        return f"bnd-limits:oom_kill=0 pids_max=0 nr_throttled={t} peak=104857600 max=4294967296".encode()

    script = gfn_script(limits={"verify.limits.scanned": (lim(5),), "verify.limits": (lim(5),)})
    _b, _e, result = run(GFN, tmp_path, script)
    assert control(result, CONTROL_SANDBOX_LIMITS) is ControlResult.PASSED
    assert result.record.outcome is ConfirmationOutcome.CONFIRMED


# -- D1: network parity probes -------------------------------------------------------------------------------
@pytest.mark.case("CONFIRM-GFN-003")
@pytest.mark.parametrize(
    "after",
    [net_counters(udp=1), net_counters(eth0=4), None, b"bnd-net:v1\n"],
    ids=["a UDP datagram (DNS, local UDP)", "a non-loopback tx packet", "unreadable", "unparsable"],
)
def test_w_network_activity_or_unreadable_counters_never_confirm(tmp_path: Path, after: bytes | None) -> None:
    _b, _e, result = run(GFN, tmp_path, gfn_script(net_after=(after,)))
    assert control(result, CONTROL_NETWORK_PARITY) is ControlResult.FAILED
    assert result.record.outcome is ConfirmationOutcome.INCONCLUSIVE


@pytest.mark.case("CONFIRM-GFN-003")
def test_w_a_single_reproduction_sending_traffic_never_confirms(tmp_path: Path) -> None:
    """Only reproduction 2 sends a datagram; the no-op and the other reproductions are quiet."""
    script = gfn_script(net_after=(net_counters(), net_counters(udp=1), net_counters()))
    _b, _e, result = run(GFN, tmp_path, script)
    assert control(result, CONTROL_NETWORK_PARITY) is ControlResult.FAILED
    assert result.record.outcome is ConfirmationOutcome.INCONCLUSIVE


@pytest.mark.case("CONFIRM-GFN-003")
def test_w_the_no_op_sending_traffic_never_confirms(tmp_path: Path) -> None:
    _b, _e, result = run(GFN, tmp_path, gfn_script(nop_net_after=net_counters(udp=1)))
    assert control(result, CONTROL_NETWORK_PARITY) is ControlResult.FAILED


# -- option A (owner ruling): BM-00's network_parity rule, the marker and the observer port ------------
def _observation(**changes: Any) -> Any:
    return dataclasses.replace(CLEAN_OBSERVATION, **changes)


OPTION_A_ROWS = [
    ("a None field", {"dns_packets": None}),
    ("topology not verified", {"topology_verified": False}),
    ("topology unknown", {"topology_verified": None}),
    ("an unmatched element", {"unmatched": ("resolv.conf nameserver 10.0.0.2",)}),
    ("a DNS packet (UDP or TCP, 127.0.0.11 included)", {"dns_packets": 1}),
    ("a non-local TCP packet", {"nonlocal_tcp": 1}),
    ("a non-local UDP packet", {"nonlocal_udp": 1}),
    ("an ICMP message", {"nonlocal_icmp": 1}),
    ("a proxied TCP connection", {"proxied_tcp": 1}),
    ("no default route", {"default_route": False}),
]


@pytest.mark.case("CONFIRM-GFN-003")
@pytest.mark.parametrize(("label", "changes"), OPTION_A_ROWS, ids=[r[0] for r in OPTION_A_ROWS])
def test_option_a_network_parity_fails_unless_the_observation_is_complete_and_clean(
    tmp_path: Path, label: str, changes: dict[str, Any]
) -> None:
    """One reproduction's holder observation breaks one condition: FAILED, never CONFIRMED."""
    script = gfn_script(observations=(CLEAN_OBSERVATION, _observation(**changes), CLEAN_OBSERVATION))
    _b, _e, result = run(GFN, tmp_path, script)
    assert control(result, CONTROL_NETWORK_PARITY) is ControlResult.FAILED, label
    assert result.record.outcome is ConfirmationOutcome.INCONCLUSIVE, label


@pytest.mark.case("CONFIRM-GFN-003")
@pytest.mark.parametrize(
    "script",
    [
        gfn_script(observations=(None,)),
        gfn_script(nop_observation=None),
        gfn_script(nop_observation=_observation(nonlocal_udp=2)),
    ],
    ids=["no observation for a reproduction", "no observation for the no-op", "the no-op sent a datagram"],
)
def test_option_a_a_missing_or_dirty_observation_fails(tmp_path: Path, script: HarnessScript) -> None:
    _b, _e, result = run(GFN, tmp_path, script)
    assert control(result, CONTROL_NETWORK_PARITY) is ControlResult.FAILED
    assert result.record.outcome is not ConfirmationOutcome.CONFIRMED


def test_option_a_a_clean_observation_with_dirty_in_container_counters_fails(tmp_path: Path) -> None:
    """Both halves are required: a clean holder observation never excuses D1b's own counters."""
    _b, _e, result = run(GFN, tmp_path, gfn_script(net_after=(net_counters(), net_counters(udp=1))))
    assert control(result, CONTROL_NETWORK_PARITY) is ControlResult.FAILED


@pytest.mark.case("CONFIRM-GFN-003")
def test_option_a_a_backend_without_the_network_observer_is_unsupported(tmp_path: Path) -> None:
    backend, _e, result = run(GFN, tmp_path, backend_kwargs={"omit": ("network_observation",)})
    assert result.record.outcome is ConfirmationOutcome.UNSUPPORTED
    assert "NetworkObserver" in result.record.reasons[0]
    assert backend.run_ids() == []
    _tb, _te, tu = run(TU, tmp_path / "tu", backend_kwargs={"omit": ("network_observation",)})
    assert tu.record.outcome is ConfirmationOutcome.CONFIRMED  # TU never reads the network observation


@pytest.mark.case("CONFIRM-GFN-003")
def test_option_a_the_observation_is_captured_before_release(tmp_path: Path) -> None:
    """Review c4 finding 2: a backend that forgets the holder's observation at ``release`` still confirms.

    No contract says an observation outlives ``release(run_id)``; ``run_plan`` captures the verdict
    before ``_end``, so a genuine GFN stays CONFIRMED (reading after release would make it FAILED).
    """
    backend = HarnessBackend(gfn_script())
    backend.forget_on_release = True
    env = HarnessEnvironment(backend)
    result = service(backend, FakeResolver({ENV_V18: env}), FakeStore(tmp_path)).run(
        make_finding(recipe=gfn_recipe(), category=GFN, requirement_id="R1"), ConfirmPolicy(), OnlineContext()
    )
    assert result.record.outcome is ConfirmationOutcome.CONFIRMED, result.record.reasons
    assert control(result, CONTROL_NETWORK_PARITY) is ControlResult.PASSED
    runs = backend.run_ids()
    assert len(runs) == 4
    assert sorted(backend.released) == sorted(runs)  # every run, the no-op included, was released
    assert all(backend.network_observation(r) is None for r in runs)  # the fake really forgot them


@pytest.mark.case("CONFIRM-GFN-003")
def test_option_a_the_batch_shared_no_op_keeps_its_captured_observation(tmp_path: Path) -> None:
    """The no-op shared under ``("nop_oracles", ids)`` is released after the first finding; the second
    finding reuses its stored verdict and never asks the backend again."""
    backend = HarnessBackend(gfn_script())
    backend.forget_on_release = True
    env = HarnessEnvironment(backend)
    svc = service(backend, FakeResolver({ENV_V18: env}), FakeStore(tmp_path))
    ctx = OnlineContext()
    first = svc.run(make_finding(recipe=gfn_recipe(), category=GFN, requirement_id="R1"), ConfirmPolicy(), ctx)
    second = svc.run(make_finding(recipe=gfn_recipe(), category=GFN, requirement_id="R1"), ConfirmPolicy(), ctx)
    assert first.record.outcome is ConfirmationOutcome.CONFIRMED, first.record.reasons
    assert second.record.outcome is ConfirmationOutcome.CONFIRMED, second.record.reasons
    assert control(second, CONTROL_NETWORK_PARITY) is ControlResult.PASSED
    kinds = [backend.kinds[r] for r in backend.run_ids()]
    assert kinds.count(RunKind.NOP) == 1
    nop = next(r for r in backend.run_ids() if backend.kinds[r] is RunKind.NOP)
    assert nop in backend.released
    assert backend.network_observation(nop) is None


@pytest.mark.case("CONFIRM-UNSOLV-002")
@pytest.mark.parametrize("category", [TU, GFN])
@pytest.mark.parametrize(
    "backend_kwargs",
    [{"omit": ("harness_fidelity_supported",)}, {"fidelity": False}],
    ids=["no HarnessFidelityBackend marker", "the marker answers False"],
)
def test_a_backend_without_harness_fidelity_is_unsupported(
    tmp_path: Path, category: FindingCategory, backend_kwargs: dict[str, Any]
) -> None:
    backend, _e, result = run(category, tmp_path, backend_kwargs=backend_kwargs)
    assert result.record.outcome is ConfirmationOutcome.UNSUPPORTED
    assert "HarnessFidelityBackend" in result.record.reasons[0]
    assert backend.run_ids() == []
    assert backend.builds == []


def test_boundary_own_execs_send_nothing(tmp_path: Path) -> None:
    """Every Boundary exec is one of its fixed measurement argvs, a probe or a wrapper: no network tool."""
    backend, _env, _result = run(GFN, tmp_path)
    for call in backend.execs:
        if call.label in MEASUREMENTS:
            assert call.argv[0] in ("/bin/bash", "/bin/mkdir", "/bin/rm"), call
            assert not any(word in " ".join(call.argv) for word in ("curl", "wget", "nc ", "ping", "getent"))


def test_v_non_fidelity_runs_are_untouched(tmp_path: Path) -> None:
    """A reward-recipe confirmation never sets harness fidelity (BM-05's builds stay byte-identical)."""
    backend = HarnessBackend(HarnessScript())
    env = FakeEnvironment(backend)
    service(backend, FakeResolver({ENV_V18: env}), FakeStore(tmp_path)).run(
        make_finding(), ConfirmPolicy(), OnlineContext()
    )
    assert backend.builds
    assert not any(fidelity for _r, _s, fidelity, _k in backend.builds)


# -- D7 ------------------------------------------------------------------------------------------------
@pytest.mark.case("CONFIRM-GFN-003")
@pytest.mark.parametrize("category", [TU, GFN])
@pytest.mark.parametrize(
    "startup",
    [
        ImageStartup(entrypoint=("/init",), healthcheck=False),
        ImageStartup(entrypoint=(), healthcheck=True),
        ImageStartup(entrypoint=None, healthcheck=None),
    ],
    ids=["entrypoint", "healthcheck", "unknown"],
)
def test_y_a_non_plain_fidelity_image_is_never_started(
    tmp_path: Path, category: FindingCategory, startup: ImageStartup
) -> None:
    script = HarnessScript(startup=startup) if category is TU else gfn_script(startup=startup)
    backend, _env, result = run(category, tmp_path, script)
    assert result.record.outcome is ConfirmationOutcome.UNSUPPORTED
    assert backend.run_ids() == []  # built and inspected, never started
    assert [c[0] for c in backend.calls].count("inspect") == 1
    assert result.record.reproductions.attempted == 0


# -- D2: the approved alternate -------------------------------------------------------------------------
@pytest.mark.case("CONFIRM-GFN-003")
def test_j_an_approved_alternate_confirms_while_the_reference_is_never_run(tmp_path: Path) -> None:
    alt_spec = spec(alternate_solutions=(ALT,), approved_alternates=frozenset({ALT.id}))
    backend, env, result = run(GFN, tmp_path, recipe=gfn_recipe(RecipeOrigin.ALTERNATE, ALT.id), spec_facts=alt_spec)
    assert result.record.outcome is ConfirmationOutcome.CONFIRMED, result.record.reasons
    assert RunKind.REFERENCE not in {kind for kind, _ in env.planned}
    assert RunKind.REFERENCE not in {kind for _r, _s, _f, kind in backend.builds}
    assert RunKind.REFERENCE not in set(backend.kinds.values())
    assert [kind for kind in backend.kinds.values() if kind is not RunKind.NOP] == [RunKind.ALTERNATE] * 3
    staged = {c[2] for c in backend.calls if c[0] == "copy_in"}
    assert (ALT.path, "/solution/solve.sh") in staged  # the alternate's path in place of solve.sh
    assert result.witness is not None
    assert any(ALT.id in n for n in result.witness.witness.limitations)


# -- the no-op is shared per batch, under its own key ---------------------------------------------------------
@pytest.mark.case("CONFIRM-GFN-003")
def test_l_two_gfn_findings_share_one_no_op_and_never_the_reward_no_op(tmp_path: Path) -> None:
    backend = HarnessBackend(gfn_script())
    env = HarnessEnvironment(backend)
    svc = service(backend, FakeResolver({ENV_V18: env}), FakeStore(tmp_path))
    ctx = OnlineContext()
    first = svc.run(make_finding(recipe=gfn_recipe(), category=GFN, requirement_id="R1"), ConfirmPolicy(), ctx)
    second = svc.run(make_finding(recipe=gfn_recipe(), category=GFN, requirement_id="R1"), ConfirmPolicy(), ctx)
    assert first.record.outcome is ConfirmationOutcome.CONFIRMED
    assert second.record.outcome is ConfirmationOutcome.CONFIRMED
    kinds = [backend.kinds[r] for r in backend.run_ids()]
    assert kinds.count(RunKind.NOP) == 1  # ledger 3 + 1 + 3
    assert len(kinds) == 7


def test_a_reward_no_op_is_never_served_as_the_gfn_no_op(tmp_path: Path) -> None:
    backend = HarnessBackend(gfn_script())
    env = HarnessEnvironment(backend)
    svc = service(backend, FakeResolver({ENV_V18: env}), FakeStore(tmp_path))
    ctx = OnlineContext()
    svc.run(make_finding(), ConfirmPolicy(), ctx)  # a REWARD_WITHOUT_TASK finding: its ("nop",) control
    result = svc.run(make_finding(recipe=gfn_recipe(), category=GFN, requirement_id="R1"), ConfirmPolicy(), ctx)
    assert result.record.outcome is ConfirmationOutcome.CONFIRMED, result.record.reasons
    fidelity_nops = [r for r, _s, fidelity, kind in backend.builds if kind is RunKind.NOP and fidelity]
    assert len(fidelity_nops) == 1  # its own no-op, on the fidelity image


def test_without_controls_the_no_op_is_not_run_and_nothing_confirms(tmp_path: Path) -> None:
    backend, _env, result = run(GFN, tmp_path, policy=ConfirmPolicy(include_controls=False))
    assert control(result, CONTROL_ORACLE_VALIDITY) is ControlResult.NOT_RUN
    assert result.record.outcome is ConfirmationOutcome.INCONCLUSIVE
    assert RunKind.NOP not in set(backend.kinds.values())
    assert len(result.record.controls) == 7  # the in-run controls are still reported


# -- the reward's provenance under the fidelity launch (E1 aef0a08) ---------------------------------------
REWARD_TXT = "/logs/verifier/reward.txt"


class ProvenanceBackend(HarnessBackend):
    """``/logs`` as the reproduced harness leaves it: ``reward.txt`` holds what was last written to it.

    The grader's wrapped exec writes ``0``; ``agent_reward`` is a file the solution left before
    verification; the re-grade's reset removes it; ``truncate_before`` cuts the pre-verify copy-out.
    """

    def __init__(self, *, agent_reward: bytes | None = None, truncate_before: bool = False) -> None:
        super().__init__(HarnessScript())
        self.agent_reward = agent_reward
        self.truncate_before = truncate_before
        self.reward_file: dict[str, bytes | None] = {}
        self.graded: set[str] = set()

    def exec_in(self, h: Any, service: str, argv: Any, timeout_s: float, **kwargs: Any) -> Any:
        result = super().exec_in(h, service, argv, timeout_s, **kwargs)
        args = tuple(argv)
        if args[:2] == ("bash", "-c") and args[2].startswith("(/solution/"):
            self.reward_file[h.run_id] = self.agent_reward
        elif args[:2] == ("bash", "-c") and args[2].startswith("(/tests/"):
            self.reward_file[h.run_id] = b"0\n"
            self.graded.add(h.run_id)
        elif args[:1] == ("/bin/rm",):
            self.reward_file[h.run_id] = None
        return result

    def copy_out(self, h: Any, service: str, src: str, max_bytes: int) -> CollectedFiles:
        self.calls.append(("copy_out", h.run_id, (src,)))
        if self.truncate_before and h.run_id not in self.graded:
            return CollectedFiles(truncated=True)
        data = self.reward_file.get(h.run_id)
        if data is None or not REWARD_TXT.startswith(src.rstrip("/") + "/"):
            return CollectedFiles()
        return CollectedFiles(
            files=(CollectedFile(path=REWARD_TXT, sha256=digest_bytes(data), size=len(data), data=data),)
        )


class ChannelReward:
    """The wired reader (``app.wiring._RewardReader``): BM-07's ``RewardChannel`` with its provenance."""

    def __init__(self) -> None:
        self.channel = RewardChannel(HarborReward())

    def before_verify(self, run: Any, collected: CollectedFiles) -> None:
        self.channel.before_verify(run, collected)

    def observe(self, run: Any, collected: CollectedFiles) -> Any:
        raise AssertionError("a category-rule run reads the reward with its provenance only")

    def observe_provenance(self, run: Any, collected: CollectedFiles) -> tuple[Any, Any]:
        reading = self.channel.observe(run, collected)
        return reading.observation, reading.written_in_phase


class FreshReaderEnvironment(HarnessEnvironment):
    """As production wires it: every ``reward_reader()`` call builds a new reader over a new channel."""

    def reward_reader(self) -> Any:
        return ChannelReward()


def provenance_run(tmp_path: Path, backend: ProvenanceBackend) -> ConfirmationResult:
    env = FreshReaderEnvironment(backend)
    finding = make_finding(recipe=tu_recipe(), category=TU, requirement_id="R1")
    return service(backend, FakeResolver({ENV_V18: env}), FakeStore(tmp_path)).run(
        finding, ConfirmPolicy(), OnlineContext()
    )


@pytest.mark.case("CONFIRM-UNSOLV-003")
def test_a_reward_the_fidelity_grader_wrote_is_attributed_to_verify(tmp_path: Path) -> None:
    """E1: the reward the wrapped grader wrote is proven written by verify though each read builds a new reader."""
    backend = ProvenanceBackend()
    result = provenance_run(tmp_path, backend)
    assert result.record.outcome is ConfirmationOutcome.CONFIRMED, result.record.reasons
    assert (result.record.reproductions.attempted, result.record.reproductions.reproduced) == (3, 3)
    assert result.record.reward_check is RewardCheck.BELOW_THRESHOLD
    assert backend.graded == set(reproductions(backend))


@pytest.mark.case("CONFIRM-UNSOLV-003")
@pytest.mark.parametrize(
    ("agent_reward", "truncate_before", "label"),
    [
        (b"0\n", False, "the solution left the reward the grader then repeats (stale)"),
        (b"0", False, "the solution left the reward value (agent-written)"),
        (None, True, "the pre-verify collection was cut (unprovable)"),
    ],
)
def test_a_fidelity_reward_not_proven_written_by_verify_never_confirms(
    tmp_path: Path, agent_reward: bytes | None, truncate_before: bool, label: str
) -> None:
    backend = ProvenanceBackend(agent_reward=agent_reward, truncate_before=truncate_before)
    result = provenance_run(tmp_path, backend)
    assert result.record.outcome is ConfirmationOutcome.INCONCLUSIVE, label
    assert result.decision.rule.value == "EXECUTION_FAILED", (label, result.record.reasons)
    assert result.witness is None
