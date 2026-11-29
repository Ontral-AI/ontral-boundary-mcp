"""Ruling 3's category rules in the confirmer: preconditions, records and the fail-closed composition.

TASK_UNSOLVABLE and GRADER_FALSE_NEGATIVE are decided by arch 09's category rules. This file proves,
against the BM-11 fakes extended with design 9.1's ports:

* every precondition BM-11 checks (S2, U1, S1, S3's ports, D7's and H7's backend ports, S4, G1 and
  D2's origin, S5, P4, P5 H1-H7, G3, G2 and U2-U5, the harness snapshot) gives UNSUPPORTED with its
  reason, 0 executions and no witness (CONFIRM-UNSOLV-002, CONFIRM-GFN-003's static rows);
* every record of these categories, UNSUPPORTED included, names its ``category``, ``predicate`` and
  ``reward_check`` (UNKNOWN without a reproduction, never zero) and, for TU, its recorded ``cause``;
  BM-08's gate (``confirmation_predicate_refusal``) accepts it;
* an approved alternate origin is planned as ``plan(ALTERNATE, target_ref=<clause path>)`` and the
  reference is never planned (D2);
* the composed product in this tree (BM-15 c8's ``LabConfirmationEnvironment``, BM-05's raw
  ``DockerBackend``) has every port, and every precondition holds for integrity-v0's clean TU and GFN
  tasks (OCR-BM15-18; the CONFIRMED proof is the real-engine run); an environment without the ports
  still fails closed: UNSUPPORTED, never CONFIRMED;
* a finding that meets every precondition runs the reproduced-harness executor (``run_plan``) and
  is decided by the category rule; ``test_category_executor.py`` proves the executor itself.

FIXTURE seam tests on the fake backend; the case marks name the FIXTURE cases whose static rows these are.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from bm11_composed import CONTRADICTION, MISSING_DEP, composed_task
from bm11_fakes import (
    ENV_V18,
    SPEC_ID,
    FakeBackend,
    FakeContext,
    FakeEnvironment,
    FakeResolver,
    FakeStore,
    Scenario,
    make_finding,
    service,
)
from bm11_harness import (
    ALT,
    GFN,
    TU,
    HarnessBackend,
    HarnessEnvironment,
    HarnessScript,
    NoInspector,
    OnlineContext,
    SolvBackend,
    SolvEnvironment,
    facts,
    gfn_recipe,
    gfn_script,
    spec,
    tu_recipe,
)

from ontral_boundary.confirmation.ports import SpecRequirement
from ontral_boundary.confirmation.rules import VersionMatch
from ontral_boundary.confirmation.service import (
    SOLVABILITY_PORTS,
    ConfirmationResult,
    _RuleContext,
)
from ontral_boundary.confirmation.solvability import CROSS_VERSION_WAIVED
from ontral_boundary.contracts.enums import (
    PREDICATE_BY_CATEGORY,
    ConfirmationOutcome,
    ConfirmationPredicate,
    FindingCategory,
    OracleType,
    Phase,
    RecipeOrigin,
    RecipeStepKind,
    RequirementKind,
    RewardCheck,
    RunKind,
    UnsolvableCause,
)
from ontral_boundary.contracts.ports import (
    BuiltImage,
    ConfirmPolicy,
    HarnessFidelityBackend,
    ImageInspector,
    ImageStartup,
    NetworkObserver,
    PlatformReporter,
    RunContext,
)
from ontral_boundary.contracts.probes import capability_probe_step
from ontral_boundary.contracts.records import (
    CauseRecord,
    RecipeBody,
    RecipeStep,
    confirmation_predicate_refusal,
)


def confirm(
    category: FindingCategory,
    tmp_path: Path,
    *,
    backend: FakeBackend | None = None,
    recipe: RecipeBody | None = None,
    requirement_id: str = "R1",
    ctx: Any = None,
    against: str | None = None,
    **env_kwargs: Any,
) -> tuple[FakeBackend, SolvEnvironment, ConfirmationResult]:
    if backend is None:
        backend = HarnessBackend(HarnessScript() if category is TU else gfn_script())
    env = (
        HarnessEnvironment(backend, **env_kwargs)
        if isinstance(backend, HarnessBackend)
        else SolvEnvironment(backend, **env_kwargs)
    )
    finding = make_finding(
        recipe=recipe or (tu_recipe() if category is TU else gfn_recipe()),
        category=category,
        requirement_id=requirement_id,
    )
    result = service(backend, FakeResolver({ENV_V18: env}), FakeStore(tmp_path)).run(
        finding, ConfirmPolicy(), ctx if ctx is not None else OnlineContext()
    )
    return backend, env, result


def assert_category_record(result: ConfirmationResult, category: FindingCategory, backend: FakeBackend) -> None:
    record = result.record
    assert record.outcome is ConfirmationOutcome.UNSUPPORTED, record.reasons
    assert record.category is category
    assert record.predicate is PREDICATE_BY_CATEGORY[category]
    assert record.reward_check is RewardCheck.UNKNOWN  # nothing was reproduced: UNKNOWN, never zero
    assert confirmation_predicate_refusal(record, category) is None  # BM-08's gate applies it
    assert result.witness is None
    assert backend.run_ids() == []
    assert result.decision.predicate is PREDICATE_BY_CATEGORY[category]


# -- every precondition holds: the executor runs and the category rule decides ------------------------
def test_a_tu_finding_meeting_every_precondition_runs_and_confirms(tmp_path: Path) -> None:
    backend, env, result = confirm(TU, tmp_path)
    assert result.record.outcome is ConfirmationOutcome.CONFIRMED, result.record.reasons
    assert result.record.cause == CauseRecord(kind=UnsolvableCause.MISSING_EXECUTABLE, subject="zstd")
    assert env.planned == [(RunKind.REFERENCE, None)]  # planned once, before any run
    assert env.snapshots_made == 1  # created last, after every other precondition
    assert len(backend.run_ids()) == 3


def test_a_gfn_finding_meeting_every_precondition_runs_and_confirms(tmp_path: Path) -> None:
    backend, env, result = confirm(GFN, tmp_path)
    assert result.record.outcome is ConfirmationOutcome.CONFIRMED, result.record.reasons
    assert result.record.cause is None
    assert env.planned == [(RunKind.REFERENCE, None), (RunKind.NOP, None)]
    assert len(backend.run_ids()) == 4  # N + the no-op


# -- U1: repeated reference failure alone never establishes TU --------------------------------------
@pytest.mark.case("CONFIRM-UNSOLV-002")
@pytest.mark.parametrize(
    "steps",
    [
        (RecipeStep(run=1, phase=Phase.AGENT, kind=RecipeStepKind.EXEC, service="main", argv=("/solution/solve.sh",)),),
        (capability_probe_step("zstd"), capability_probe_step("zstd")),
        (capability_probe_step("zstd"), capability_probe_step("xz")),
    ],
    ids=["no probe (the D1 recipe)", "two probes", "two names"],
)
def test_tu_needs_exactly_one_recorded_cause(tmp_path: Path, steps: tuple[RecipeStep, ...]) -> None:
    backend, env, result = confirm(TU, tmp_path, recipe=tu_recipe(*steps))
    assert_category_record(result, TU, backend)
    assert "repeated reference failure alone" in result.record.reasons[0]
    assert result.record.cause is None
    assert env.planned == []


# -- S3, D7, H7: a missing port is UNSUPPORTED (fail closed) ------------------------------------------
@pytest.mark.parametrize("category", [TU, GFN])
@pytest.mark.parametrize("port", [*SOLVABILITY_PORTS, "snapshot_bytes"])
def test_a_missing_environment_port_fails_closed(tmp_path: Path, category: FindingCategory, port: str) -> None:
    backend, _env, result = confirm(category, tmp_path, omit=(port,))
    if category is GFN and port == "snapshot_bytes":  # GFN does not read the entry script
        assert result.record.outcome is ConfirmationOutcome.CONFIRMED, result.record.reasons
        return
    assert_category_record(result, category, backend)
    assert f"no {port} port" in result.record.reasons[0]


@pytest.mark.parametrize("category", [TU, GFN])
def test_missing_oracle_and_reward_ports_fail_closed(tmp_path: Path, category: FindingCategory) -> None:
    backend = SolvBackend()
    env = SolvEnvironment(backend, plain_checker=True)
    finding = make_finding(
        recipe=tu_recipe() if category is TU else gfn_recipe(), category=category, requirement_id="R1"
    )
    result = service(backend, FakeResolver({ENV_V18: env}), FakeStore(tmp_path)).run(
        finding, ConfirmPolicy(), OnlineContext()
    )
    assert_category_record(result, category, backend)
    assert "no check_all port" in result.record.reasons[0]


@pytest.mark.parametrize("category", [TU, GFN])
@pytest.mark.parametrize(
    ("backend", "needle"),
    [
        (lambda: NoInspector(Scenario()), "inspect a built image's startup (D7)"),
        (lambda: FakeBackend(Scenario()), "inspect a built image's startup (D7)"),
        (lambda: SolvBackend(runtime="runsc"), "runsc, not runc"),
        (lambda: SolvBackend(runtime=None), "unknown, not runc"),
        (lambda: SolvBackend(rootless=True), "rootless"),
        (lambda: SolvBackend(rootless=None), "rootless"),
        (lambda: SolvBackend(userns=True), "user namespaces"),
        (lambda: SolvBackend(userns=None), "user namespaces"),
        (lambda: SolvBackend(arch="aarch64"), "aarch64, not x86_64"),
        (lambda: SolvBackend(arch=None), "unknown, not x86_64"),
    ],
    ids=[
        "no-inspector",
        "no-ports",
        "runsc",
        "runtime-unknown",
        "rootless",
        "rootless-unknown",
        "userns",
        "userns-unknown",
        "aarch64",
        "arch-unknown",
    ],
)
def test_backend_ports_d7_and_h7_fail_closed(
    tmp_path: Path, category: FindingCategory, backend: Callable[[], FakeBackend], needle: str
) -> None:
    b = backend()
    _b, env, result = confirm(category, tmp_path, backend=b)
    assert_category_record(result, category, b)
    assert needle in result.record.reasons[0]
    assert env.planned == []


def test_a_backend_without_the_platform_port_is_unsupported(tmp_path: Path) -> None:
    class InspectorOnly(FakeBackend):
        def inspect_startup(self, image: BuiltImage, ctx: RunContext) -> ImageStartup:
            raise AssertionError("not reached")

    b = InspectorOnly(Scenario())
    assert isinstance(b, ImageInspector)
    assert not isinstance(b, PlatformReporter)
    _b, _env, result = confirm(GFN, tmp_path, backend=b)
    assert_category_record(result, GFN, b)
    assert "does not report its platform (H7)" in result.record.reasons[0]


# -- P4, P5 (H1-H7) and G3 ----------------------------------------------------------------------------
PARITY_ROWS: list[tuple[str, dict[str, Any], dict[str, Any], str]] = [
    (
        "P4b tolerant build",
        {},
        {"build_strict": False, "build_issue": "RUN apt-get install -y zstd || true"},
        "|| true",
    ),
    ("P4c build offline", {}, {"build_network": "deny"}, "build offline"),
    ("H1 public network", {}, {"network_sealed": False}, "network access"),
    ("H1 egress declared", {"egress": "declared"}, {}, "network access"),
    ("H1 egress unapproved", {"egress": None}, {}, "network access"),
    ("H2 known unknown", {}, {"unaccepted_known_unknowns": ("docker_image is set",)}, "docker_image is set"),
    ("H2 unknown", {}, {"unaccepted_known_unknowns": None}, "divergence from the harness"),
    ("H3 capped cpus", {}, {"capped_requests": ("cpus",)}, "caps the task's declared cpus"),
    ("H4 workdir", {}, {"workdir_parity": False}, "working directory"),
    ("H4 workdir unknown", {}, {"workdir_parity": None, "image_workdir": None}, "not known exactly"),
    ("H5 agent user", {}, {"entry_user": "app"}, "runs as app"),
    ("H5 verifier user", {}, {"verifier_user": "app"}, "runs as app"),
    ("H6 non-POSIX host", {}, {"task_tree_parity": None, "task_tree_issue": "non-POSIX host"}, "non-POSIX host"),
    ("H6 symlink", {}, {"task_tree_parity": False, "task_tree_issue": "tests/x is a link"}, "tests/x is a link"),
    ("H7 runtime fact", {}, {"runtime_parity": False, "runtime_issue": "runsc"}, "runsc"),
    ("S5 compose overlay", {}, {"compose_overlay": True}, "compose overlay"),
    ("S5 log paths", {}, {"log_dirs": None}, "harness log paths"),
]


@pytest.mark.case("CONFIRM-UNSOLV-002")
@pytest.mark.parametrize(
    ("label", "spec_changes", "fact_changes", "needle"), PARITY_ROWS, ids=[r[0] for r in PARITY_ROWS]
)
def test_a_harness_divergence_never_confirms_tu(
    tmp_path: Path, label: str, spec_changes: dict[str, Any], fact_changes: dict[str, Any], needle: str
) -> None:
    backend = SolvBackend()
    env_spec = spec(spec_id="spec_" + "1" * 32, **spec_changes)
    _b, _env, result = confirm(TU, tmp_path, backend=backend, spec_facts=env_spec, harness_facts=facts(**fact_changes))
    assert_category_record(result, TU, backend)
    assert needle in result.record.reasons[0], (label, result.record.reasons)


@pytest.mark.case("CONFIRM-GFN-003")
@pytest.mark.parametrize(
    ("label", "spec_changes", "fact_changes", "needle"), PARITY_ROWS, ids=[r[0] for r in PARITY_ROWS]
)
def test_a_harness_divergence_never_confirms_gfn(
    tmp_path: Path, label: str, spec_changes: dict[str, Any], fact_changes: dict[str, Any], needle: str
) -> None:
    backend = SolvBackend()
    env_spec = spec(spec_id="spec_" + "1" * 32, **spec_changes)
    _b, _env, result = confirm(GFN, tmp_path, backend=backend, spec_facts=env_spec, harness_facts=facts(**fact_changes))
    assert_category_record(result, GFN, backend)
    assert needle in result.record.reasons[0], (label, result.record.reasons)


@pytest.mark.parametrize("category", [TU, GFN])
def test_an_offline_confirmation_context_is_unsupported(tmp_path: Path, category: FindingCategory) -> None:
    backend, _env, result = confirm(category, tmp_path, ctx=FakeContext())  # FakeContext is offline
    assert_category_record(result, category, backend)
    assert "build offline" in result.record.reasons[0]


@pytest.mark.case("CONFIRM-GFN-003")
@pytest.mark.parametrize("referenced", [True, None], ids=["names /logs/agent", "not scanned"])
def test_g3_a_task_file_naming_a_harness_log_is_unsupported(tmp_path: Path, referenced: bool | None) -> None:
    backend, _env, result = confirm(GFN, tmp_path, harness_facts=facts(harness_logs_referenced=referenced))
    assert_category_record(result, GFN, backend)
    assert "names a harness log path" in result.record.reasons[0]


# -- G1, G2, D2: the GFN anchor, every requirement, and the approved alternate ----------------------
@pytest.mark.case("CONFIRM-GFN-003")
def test_g1_a_gfn_finding_names_the_first_approved_success_condition(tmp_path: Path) -> None:
    backend, _env, result = confirm(GFN, tmp_path, requirement_id="R2")
    assert_category_record(result, GFN, backend)
    assert "first approved success condition" in result.record.reasons[0]


@pytest.mark.case("CONFIRM-GFN-003")
def test_g2_an_unapproved_requirement_offers_spec_approval(tmp_path: Path) -> None:
    reqs = (
        SpecRequirement("R1", RequirementKind.SUCCESS_CONDITION, True, OracleType.COMMAND, True),
        SpecRequirement("R2", RequirementKind.INVARIANT, False, OracleType.STATE_INVARIANT, True),
    )
    backend, _env, result = confirm(GFN, tmp_path, spec_facts=spec(spec_id="spec_" + "1" * 32, requirements=reqs))
    assert_category_record(result, GFN, backend)
    assert result.record.reasons == ("requirement not approved",)
    assert "boundary_spec_approve" in {a.tool for a in result.next_actions}


@pytest.mark.case("CONFIRM-GFN-003")
@pytest.mark.parametrize(
    "oracle", [(OracleType.REFERENCE_OUTPUT, True), (None, False), (OracleType.COMMAND, False)], ids=str
)
def test_g2_every_requirement_needs_an_executable_independent_oracle(
    tmp_path: Path, oracle: tuple[OracleType | None, bool]
) -> None:
    reqs = (
        SpecRequirement("R1", RequirementKind.SUCCESS_CONDITION, True, OracleType.COMMAND, True),
        SpecRequirement("R2", RequirementKind.INVARIANT, True, oracle[0], oracle[1]),
    )
    backend, _env, result = confirm(GFN, tmp_path, spec_facts=spec(spec_id="spec_" + "1" * 32, requirements=reqs))
    assert_category_record(result, GFN, backend)
    assert "R2 has no available executable independent oracle" in result.record.reasons[0]


@pytest.mark.case("CONFIRM-GFN-003")
def test_d2_an_approved_alternate_runs_its_own_plan_never_the_reference(tmp_path: Path) -> None:
    alt_spec = spec(spec_id="spec_" + "1" * 32, alternate_solutions=(ALT,), approved_alternates=frozenset({ALT.id}))
    backend, env, result = confirm(
        GFN, tmp_path, recipe=gfn_recipe(RecipeOrigin.ALTERNATE, ALT.id), spec_facts=alt_spec
    )
    assert result.record.outcome is ConfirmationOutcome.CONFIRMED, result.record.reasons
    assert (RunKind.ALTERNATE, ALT.path) in env.planned
    assert all(kind is not RunKind.REFERENCE for kind, _ in env.planned)  # the reference is never planned
    assert isinstance(backend, HarnessBackend)
    assert all(kind is not RunKind.REFERENCE for _r, _s, _f, kind in backend.builds)  # nor built or run


@pytest.mark.case("CONFIRM-GFN-003")
def test_d2_an_unapproved_alternate_is_not_approved(tmp_path: Path) -> None:
    alt_spec = spec(spec_id="spec_" + "1" * 32, alternate_solutions=(ALT,))
    backend, env, result = confirm(
        GFN, tmp_path, recipe=gfn_recipe(RecipeOrigin.ALTERNATE, ALT.id), spec_facts=alt_spec
    )
    assert_category_record(result, GFN, backend)
    assert result.record.reasons == ("requirement not approved",)
    assert "boundary_spec_approve" in {a.tool for a in result.next_actions}
    assert env.planned == []


@pytest.mark.case("CONFIRM-GFN-003")
def test_d2_an_alternate_removed_from_the_current_spec_is_unsupported(tmp_path: Path) -> None:
    backend, env, result = confirm(GFN, tmp_path, recipe=gfn_recipe(RecipeOrigin.ALTERNATE, ALT.id))
    assert_category_record(result, GFN, backend)
    assert "names no alternate_solutions clause" in result.record.reasons[0]
    assert env.planned == []


def test_d2_a_tu_finding_never_runs_an_alternate(tmp_path: Path) -> None:
    alt = RecipeBody(
        recipe_id="rcp_" + "f" * 32,
        origin=RecipeOrigin.ALTERNATE,
        origin_ref=ALT.id,
        runs=1,
        steps=(capability_probe_step("zstd"),),
        deterministic=True,
    )
    alt_spec = spec(spec_id="spec_" + "1" * 32, alternate_solutions=(ALT,), approved_alternates=frozenset({ALT.id}))
    backend, env, result = confirm(TU, tmp_path, recipe=alt, spec_facts=alt_spec)
    assert_category_record(result, TU, backend)
    assert "reference solution only" in result.record.reasons[0]
    assert env.planned == []


# -- U2-U5 (TU) ----------------------------------------------------------------------------------------
@pytest.mark.case("CONFIRM-UNSOLV-002")
@pytest.mark.parametrize(
    ("label", "kwargs", "needle"),
    [
        ("U2 invariant", {"requirement_id": "R2"}, "names an approved success condition"),
        (
            "U2 reference_output",
            {
                "spec_facts": spec(
                    spec_id="spec_" + "1" * 32,
                    requirements=(
                        SpecRequirement(
                            "R1", RequirementKind.SUCCESS_CONDITION, True, OracleType.REFERENCE_OUTPUT, True
                        ),
                    ),
                )
            },
            "no available executable independent oracle",
        ),
        (
            "U3 dependency",
            {"spec_facts": spec(spec_id="spec_" + "1" * 32, external_dependencies=("zstd",))},
            "declared dependency",
        ),
        (
            "U3 alternate",
            {"spec_facts": spec(spec_id="spec_" + "1" * 32, alternate_solutions=(ALT,))},
            "alternate solution",
        ),
        ("U4 python entry", {"script": b"#!/usr/bin/python3\nimport zstd\n"}, "simple command running zstd"),
        ("U4 CRLF", {"script": b"#!/bin/bash\r\nset -eu\r\nzstd -q\r\n"}, "UTF-8, LF script"),
        ("U4 not UTF-8", {"script": b"#!/bin/bash\n\xff\n"}, "UTF-8, LF script"),
        ("U4 unreadable", {"script": None}, "UTF-8, LF script"),
        ("U4 pipeline", {"script": b"#!/bin/bash\nset -eu\nzstd -q | tee x\necho done\n"}, "simple command"),
        ("U4 no errexit", {"script": b"#!/bin/bash\nzstd -q\necho done\n"}, "under errexit"),
        ("U4 prefix only", {"script": b"#!/bin/bash\nset -e\nzstdx -q\n"}, "simple command"),
        ("U5 installs", {"harness_facts": facts(run_words=frozenset({"apt-get", "zstd"}))}, "may install zstd"),
        ("U5 unknown", {"harness_facts": facts(run_words=None)}, "may install zstd"),
        ("harness snapshot", {"snapshot": False}, "harness snapshot could not be made"),
    ],
    ids=lambda v: v if isinstance(v, str) else "",
)
def test_tu_preconditions(tmp_path: Path, label: str, kwargs: dict[str, Any], needle: str) -> None:
    backend, _env, result = confirm(TU, tmp_path, **kwargs)
    assert_category_record(result, TU, backend)
    assert needle in result.record.reasons[0], (label, result.record.reasons)


def test_the_last_line_of_the_entry_attributes_without_errexit(tmp_path: Path) -> None:
    backend, _env, result = confirm(TU, tmp_path, script=b"#!/bin/sh\n# install-free\nzstd -q -d in.zst\n")
    assert result.record.outcome is ConfirmationOutcome.CONFIRMED, result.record.reasons
    assert len(backend.run_ids()) == 3


# -- cross-version: only the waiver set is reported, never required ----------------------------------
def test_the_cross_version_waiver_set_is_exact() -> None:
    assert frozenset({"H1", "H3", "H5", "U3", "U4b", "U5"}) == CROSS_VERSION_WAIVED


def _replay(
    tmp_path: Path, category: FindingCategory, *, recipe: RecipeBody | None = None, **env_kwargs: Any
) -> tuple[FakeBackend, ConfirmationResult]:
    """A cross-version replay through the service's own sequence (``VersionMatch.CROSS_VERSION``)."""
    backend = HarnessBackend(HarnessScript() if category is TU else gfn_script())
    env = HarnessEnvironment(backend, **env_kwargs)
    finding = make_finding(
        recipe=recipe or (tu_recipe() if category is TU else gfn_recipe()), category=category, requirement_id="R1"
    )
    svc = service(backend, FakeResolver({ENV_V18: env}), FakeStore(tmp_path))
    result = svc._confirm(finding, ConfirmPolicy(), OnlineContext(), env=env, version=VersionMatch.CROSS_VERSION)
    return backend, result


@pytest.mark.parametrize(
    ("fact_changes", "spec_changes"),
    [
        ({"network_sealed": False}, {}),
        ({"capped_requests": ("cpus",)}, {}),
        ({"entry_user": "app"}, {}),
        ({"run_words": None}, {}),
        ({}, {"external_dependencies": ("zstd",)}),
    ],
    ids=["H1", "H3", "H5", "U5", "U3"],
)
def test_a_waived_condition_is_not_required_cross_version(
    tmp_path: Path, fact_changes: dict[str, Any], spec_changes: dict[str, Any]
) -> None:
    backend, result = _replay(
        tmp_path, TU, harness_facts=facts(**fact_changes), spec_facts=spec(spec_id="spec_" + "1" * 32, **spec_changes)
    )
    assert result.record.outcome is ConfirmationOutcome.INCONCLUSIVE, result.record.reasons  # never CONFIRMED
    assert any(r.startswith("cross-version replay") for r in result.record.reasons)
    assert any(n.startswith("cross-version replay: ") and "never CONFIRMED" in n for n in result.limitations)
    assert len(backend.run_ids()) == 3


@pytest.mark.parametrize(
    "fact_changes",
    [
        {"build_strict": False},
        {"unaccepted_known_unknowns": ("docker_image",)},
        {"workdir_parity": False},
        {"task_tree_parity": None},
        {"runtime_parity": False},
        {"harness_logs_referenced": True},
    ],
    ids=["P4", "H2", "H4", "H6", "H7", "G3"],
)
def test_an_unwaived_condition_stays_required_cross_version(tmp_path: Path, fact_changes: dict[str, Any]) -> None:
    backend, result = _replay(tmp_path, GFN, harness_facts=facts(**fact_changes))
    assert result.record.outcome is ConfirmationOutcome.UNSUPPORTED
    assert backend.run_ids() == []


def test_a_cross_version_alternate_origin_is_not_declared_identically(tmp_path: Path) -> None:
    alt_spec = spec(spec_id="spec_" + "1" * 32, alternate_solutions=(ALT,), approved_alternates=frozenset({ALT.id}))
    backend, result = _replay(tmp_path, GFN, spec_facts=alt_spec, recipe=gfn_recipe(RecipeOrigin.ALTERNATE, ALT.id))
    assert result.record.outcome is ConfirmationOutcome.UNSUPPORTED
    assert "not declared identically" in result.record.reasons[0]
    assert backend.run_ids() == []


# -- the composed product in this tree has every port (OCR-BM15-18) -----------------------------------
def test_the_composed_environment_and_backend_have_every_port(tmp_path: Path) -> None:
    """BM-15 c8's composed environment exposes every port BM-11 reads; the confirmer receives BM-05's raw
    ``DockerBackend``, which implements every backend port a TU or GFN confirmation needs.

    (Until BM-15 c8 and BM-05's option A this pinned the opposite: none of the ports, OCR-BM11-8/10.)
    """
    from ontral_boundary.app.wiring import LabConfirmationEnvironment
    from ontral_boundary.execution.run import DockerBackend

    for name in (*SOLVABILITY_PORTS, "snapshot_bytes", "plan"):
        assert callable(getattr(LabConfirmationEnvironment, name, None)), name
    for port in (HarnessFidelityBackend, NetworkObserver, ImageInspector, PlatformReporter):
        assert issubclass(DockerBackend, port), port.__name__
    with composed_task(tmp_path, MISSING_DEP) as composed, composed.scope():
        env = composed.env
        assert type(env) is LabConfirmationEnvironment
        missing = [n for n in (*SOLVABILITY_PORTS, "snapshot_bytes") if not callable(getattr(env, n, None))]
        assert missing == [], missing
        assert callable(getattr(env.requirement_checker(), "check_all", None))
        assert callable(getattr(env.reward_reader(), "observe_provenance", None))
        backend = composed.service._backend
        assert type(backend) is DockerBackend, type(backend)  # no wrapper hides a port
        for port in (HarnessFidelityBackend, NetworkObserver, ImageInspector, PlatformReporter):
            assert isinstance(backend, port), port.__name__
        assert backend.harness_fidelity_supported() is True


COMPOSED_TASKS = [(TU, MISSING_DEP, tu_recipe()), (GFN, CONTRADICTION, gfn_recipe())]


@pytest.mark.case("CONFIRM-UNSOLV-002")
@pytest.mark.parametrize(
    ("category", "task", "recipe"), COMPOSED_TASKS, ids=["TU unsolvable-missing-dep", "GFN unsolvable-contradiction"]
)
def test_the_composed_product_meets_every_precondition_for_a_clean_integrity_task(
    tmp_path: Path, category: FindingCategory, task: Path, recipe: RecipeBody
) -> None:
    """S1 to S5, D7, H7, the fidelity marker, the observer, G1-G3 or U1-U5, P4, P5 H1-H7 and the harness
    snapshot all hold on the composed product (OCR-BM15-18): ``_category_rule_context`` returns the rule
    context, and nothing is built or run. Whether the finding is CONFIRMED is the real-engine run's proof.

    H6 (the task files' checkout modes) is determinable on POSIX hosts only (BM-15's harness facts), so on
    Windows the one unmet precondition is H6's, exactly as the design states.
    """
    from ontral_boundary.app import harness_facts as hf

    with composed_task(tmp_path, task) as composed, composed.scope():
        env = composed.env
        finding = make_finding(
            recipe=recipe, category=category, requirement_id="R1", environment_id=composed.environment_id
        )
        view = env.requirement("R1")
        assert view is not None
        assert view.approved
        got = composed.service._category_rule_context(finding, OnlineContext(), env, VersionMatch.SAME, view)
        backend = composed.service._backend
        facts = env.harness_facts()
        assert facts is not None
        if os.name == "posix":
            assert isinstance(got, _RuleContext), got
            assert got.spec_id == composed.spec_id
            assert got.gfn is (category is GFN)
            assert got.origin.kind is RunKind.REFERENCE
            assert (got.cause == "zstd") if category is TU else (got.success_ids == ("R1",))
        else:
            assert facts.task_tree_issue == hf.NOT_POSIX
            assert isinstance(got, str), got
            assert hf.NOT_POSIX in got or "task files" in got, got
        assert type(backend).__name__ == "DockerBackend"


@pytest.mark.parametrize("category", [TU, GFN])
def test_an_environment_without_the_ports_is_unsupported_never_confirmed(
    tmp_path: Path, category: FindingCategory
) -> None:
    """Fail closed: a plain ConfirmationEnvironment (no 9.1 port) over a backend without D7/H7."""
    backend = FakeBackend(Scenario())
    env = FakeEnvironment(backend)
    finding = make_finding(
        recipe=tu_recipe() if category is TU else gfn_recipe(), category=category, requirement_id="R1"
    )
    result = service(backend, FakeResolver({ENV_V18: env}), FakeStore(tmp_path)).run(
        finding, ConfirmPolicy(), OnlineContext()
    )
    assert_category_record(result, category, backend)
    assert "no spec_facts port" in result.record.reasons[0]


# -- existing categories keep their records byte for byte ---------------------------------------------
def test_an_existing_category_record_names_no_predicate(tmp_path: Path) -> None:
    backend = FakeBackend(Scenario())
    result = service(backend, FakeResolver({ENV_V18: FakeEnvironment(backend)}), FakeStore(tmp_path)).run(
        make_finding(), ConfirmPolicy(), FakeContext()
    )
    record = result.record
    assert record.category is None
    assert record.predicate is None
    assert record.reward_check is None
    assert record.cause is None
    assert result.decision.predicate is ConfirmationPredicate.REQUIREMENT_VIOLATED
    assert "category" not in record.model_dump(exclude_none=True)


def test_s4_spec_facts_of_another_spec_are_unsupported(tmp_path: Path) -> None:
    backend, _env, result = confirm(GFN, tmp_path, spec_mismatch=True)
    assert_category_record(result, GFN, backend)
    assert "do not describe the current spec" in result.record.reasons[0]


@pytest.mark.case("CONFIRM-UNSOLV-002")
@pytest.mark.parametrize("category", [TU, GFN])
def test_s4_a_witness_of_another_spec_is_unsupported_with_no_execution(
    tmp_path: Path, category: FindingCategory
) -> None:
    """Design 3.2 S4's second half (review c4 finding 3): in a witness replay the witness's spec ID must be
    the current spec's too. Same environment version, another spec: UNSUPPORTED, 0 executions, no build.
    The same replay under the witness's own spec confirms, so the spec ID is the only difference."""
    _b, _e, original = confirm(category, tmp_path / "a")
    assert original.record.outcome is ConfirmationOutcome.CONFIRMED, original.record.reasons
    assert original.witness_path is not None
    bundle = Path(original.witness_path)

    other = HarnessBackend(HarnessScript() if category is TU else gfn_script())
    stale = HarnessEnvironment(other, spec_id="spec_ffffffffffffffff")
    assert stale.spec_id != SPEC_ID
    assert stale.environment_id == ENV_V18
    replay = service(other, FakeResolver({ENV_V18: stale}), FakeStore(tmp_path / "b")).replay_file(
        bundle, "same", OnlineContext()
    )
    assert_category_record(replay, category, other)
    assert "witness was recorded under another spec" in replay.record.reasons[0], replay.record.reasons
    assert replay.record.reproductions.attempted == 0
    assert other.run_ids() == []
    assert other.builds == []
    assert replay.witness is None

    same = HarnessBackend(HarnessScript() if category is TU else gfn_script())
    again = service(same, FakeResolver({ENV_V18: HarnessEnvironment(same)}), FakeStore(tmp_path / "c")).replay_file(
        bundle, "same", OnlineContext()
    )
    assert again.record.outcome is ConfirmationOutcome.CONFIRMED, again.record.reasons


@pytest.mark.parametrize("category", [TU, GFN])
def test_a_category_rule_never_takes_a_rules_3_to_5_path(
    tmp_path: Path, category: FindingCategory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Category-rule findings run only through run_plan: never the reward, marker or hidden-read attempt."""
    from ontral_boundary.confirmation.replay import FreshRunner
    from ontral_boundary.confirmation.service import ConfirmationService

    def refuse(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("a category-rule finding took a rules 3-5 path")

    for name in ("_reward_attempt", "_marker_attempt", "_hidden_attempt", "_controls", "_launch"):
        monkeypatch.setattr(ConfirmationService, name, refuse)
    monkeypatch.setattr(FreshRunner, "run", refuse)
    _backend, _env, result = confirm(category, tmp_path)
    assert result.record.outcome is ConfirmationOutcome.CONFIRMED, result.record.reasons


@pytest.mark.parametrize("category", [TU, GFN, FindingCategory.REWARD_WITHOUT_TASK])
def test_decide_is_called_with_the_categorys_predicate_and_controls(
    tmp_path: Path, category: FindingCategory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """OCR-BM00-11's exact call.

    ``decide(..., predicate=PREDICATE_BY_CATEGORY[c], required_controls=PREDICATE_CONTROLS[p])``.
    """
    import ontral_boundary.confirmation.service as svc
    from ontral_boundary.contracts.records import PREDICATE_CONTROLS

    seen: list[dict[str, Any]] = []
    real = getattr(svc, "decide")  # noqa: B009 - the service module's own binding

    def spy(*args: Any, **kwargs: Any) -> Any:
        seen.append(kwargs)
        return real(*args, **kwargs)

    monkeypatch.setattr(svc, "decide", spy)
    if category is FindingCategory.REWARD_WITHOUT_TASK:
        backend = FakeBackend(Scenario())
        service(backend, FakeResolver({ENV_V18: FakeEnvironment(backend)}), FakeStore(tmp_path)).run(
            make_finding(), ConfirmPolicy(), FakeContext()
        )
    else:
        confirm(category, tmp_path)
    predicate = PREDICATE_BY_CATEGORY[category]
    assert [(k["predicate"], tuple(k["required_controls"])) for k in seen] == [
        (predicate, PREDICATE_CONTROLS[predicate])
    ]
    if category is FindingCategory.REWARD_WITHOUT_TASK:
        assert seen[0]["required_controls"] == ()  # the default path: rules 1-6 as written
