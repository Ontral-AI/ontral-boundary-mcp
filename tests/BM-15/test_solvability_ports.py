"""Ruling 3's confirmation ports on ``LabConfirmationEnvironment`` (OCR-BM11-8, design 10.1; BM15C8 item 4).

Through the real composition (``compose`` with BM-05's real ``DockerBackend`` over BM-05's fake docker
CLI, ``tests/BM-05/bm05_fakes``, read and never edited) and Reservation Lab v18, approved through the
CLI's TTY flow:

* the confirmer receives BM-05's raw ``DockerBackend``, with all four ports a TU/GFN confirmation
  needs visible to BM-11's ``isinstance`` checks (no wrapper hides them);
* ``spec_facts`` reads the current spec and its approvals (requirements, egress, alternates);
* ``plan(kind, target_ref)`` hands ``target_ref`` to the adapter planner exactly as BM-09's
  ``plan_for`` does (decision D2's alternate plan);
* ``read_output`` reads the CAS sink; ``snapshot_bytes`` is contained in the verified snapshot;
* the checker's ``check_all`` makes exactly one BM-07 evaluation per run (a second is a CONFLICT), and the
  reward reader's ``observe_provenance`` returns ``verify``, or ``agent`` for a pre-existing unchanged file.

``harness_facts`` and ``harness_snapshot`` (design 10.2-10.7) are tested in ``test_harness_facts.py`` and
``test_harness_snapshot.py``; the last test here checks that no port BM-11 reads is missing.
"""

from __future__ import annotations

import importlib
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from bm15_env import Layout, approve_all

from ontral_boundary.app.compose import Composition, compose
from ontral_boundary.contracts.engine import InspectRequest
from ontral_boundary.contracts.enums import RunKind

BM05 = Path(__file__).resolve().parents[1] / "BM-05"
if str(BM05) not in sys.path:
    sys.path.append(str(BM05))
ALTERNATE = "boundary/alternates/unique_constraint.sh"


def _factory(config: Any, sink: Any) -> Any:
    fakes = importlib.import_module("bm05_fakes")
    from ontral_boundary.execution.run import DockerBackend

    return DockerBackend(config, cli=fakes.backend_cli(), resolution=fakes.recorded_resolution(), sink=sink)


@dataclass
class Lab:
    composition: Composition
    env: Any
    spec_id: str

    @property
    def engine(self) -> Any:
        return self.composition.engine


@pytest.fixture
def lab(layout: Layout) -> Iterator[Lab]:
    composition = compose(layout.settings(docker_search_path=None), backend_factory=_factory)
    engine, ctx = composition.engine, composition.context()
    try:
        inspected = engine.inspect(InspectRequest(path=str(layout.env_dir())), ctx)
        assert inspected.spec.spec_id is not None
        approve_all(engine, ctx, inspected.spec.spec_id)
        with engine.locations.local_scope("operator", ctx.principal):
            env = engine.workspaces.confirmation_environment(inspected.environment_id, "confirm1")
        yield Lab(composition, env, inspected.spec.spec_id)
    finally:
        engine.close()


def test_the_confirmer_receives_bm05s_raw_docker_backend_with_every_port(lab: Lab) -> None:
    from ontral_boundary.contracts.ports import (
        HarnessFidelityBackend,
        ImageInspector,
        NetworkObserver,
        PlatformReporter,
    )
    from ontral_boundary.execution.run import DockerBackend

    backend = lab.engine.workspaces.backend
    services = (lab.engine.audits._confirmer.service, lab.engine.confirmations._service.service)
    for service in services:
        received = service._backend
        assert received is backend, "the confirmer gets the composition's own backend object"
        assert type(received) is DockerBackend, type(received)
        for port in (HarnessFidelityBackend, NetworkObserver, ImageInspector, PlatformReporter):
            assert isinstance(received, port), port.__name__
    assert services[0] is services[1], "BM-08 and BM-11 share one confirmation service"


def test_spec_facts_read_the_current_spec_and_its_approvals(lab: Lab) -> None:
    from ontral_boundary.confirmation.ports import SpecFacts

    facts = lab.env.spec_facts()
    assert isinstance(facts, SpecFacts)
    spec = lab.env._w.spec
    assert facts.spec_id == lab.spec_id
    assert [r.requirement_id for r in facts.requirements] == [r.id for r in spec.requirements], "spec order"
    assert all(r.approved for r in facts.requirements), "approve_all approved every requirement"
    assert any(r.oracle_available for r in facts.requirements), "BM-07 coverage AVAILABLE is read"
    assert facts.egress == "deny", "network.egress is approved, so it is reported"
    assert [a.id for a in facts.alternate_solutions] == [a.id for a in spec.alternate_solutions]
    assert facts.approved_alternates == frozenset({"A1"})


def test_plan_hands_target_ref_to_the_adapter_planner(lab: Lab, monkeypatch: pytest.MonkeyPatch) -> None:
    """Decision D2: ``plan(ALTERNATE, target_ref=<path>)`` plans that alternate, as BM-09's ``plan_for`` does."""
    workspace = lab.env._w
    seen: list[Any] = []
    real = workspace.adapter.plan

    def spy(description: Any, kind: RunKind, options: Any) -> Any:
        seen.append((kind, options.target_ref))
        return real(description, kind, options)

    monkeypatch.setattr(workspace.adapter, "plan", spy)
    alternate = lab.env.plan(RunKind.ALTERNATE, target_ref=ALTERNATE)
    reference = lab.env.plan(RunKind.REFERENCE)
    assert seen == [(RunKind.ALTERNATE, ALTERNATE), (RunKind.REFERENCE, None)]
    assert alternate.kind is RunKind.ALTERNATE
    assert alternate != reference


def test_read_output_and_snapshot_bytes_are_bounded_and_contained(lab: Lab) -> None:
    sink = lab.engine.workspaces.sink
    digest = sink.put(b"measured output", kind="exec.stdout")
    assert lab.env.read_output(digest) == b"measured output"
    assert lab.env.read_output("sha256:" + "0" * 64) is None
    snapshot = lab.env.snapshot.path
    whole = (snapshot / "instruction.md").read_bytes()
    assert lab.env.snapshot_bytes("instruction.md", 10) == whole[:10]
    assert lab.env.snapshot_bytes("instruction.md", 10**9) == whole, "capped at 1 MiB, not more than the file"
    assert lab.env.snapshot_bytes("no/such/file", 100) is None
    assert lab.env.snapshot_bytes("../outside.txt", 100) is None, "never outside the verified snapshot"
    assert lab.env.snapshot_bytes("environment", 100) is None, "a directory is not a file"


def test_the_checker_and_reward_reader_expose_the_batch_and_provenance_ports(lab: Lab) -> None:
    from ontral_boundary.confirmation.ports import BatchRequirementChecker, ProvenancedRewardReader

    assert isinstance(lab.env.requirement_checker(), BatchRequirementChecker)
    assert isinstance(lab.env.reward_reader(), ProvenancedRewardReader)


def test_no_solvability_port_is_missing(lab: Lab) -> None:
    """BM-11 reads every solvability port with ``getattr``; since BM15C8's last step all of them are composed.

    (Until ``harness_facts`` and ``harness_snapshot`` landed this pinned exactly those two as missing.)
    """
    from ontral_boundary.confirmation.service import SOLVABILITY_PORTS

    missing = [name for name in (*SOLVABILITY_PORTS, "snapshot_bytes") if not callable(getattr(lab.env, name, None))]
    assert missing == [], missing


def _run(n: int) -> Any:
    from ontral_boundary.contracts.ports import RunHandle

    return RunHandle(run_id=f"run_bm15_ports_{n:04d}", project="bnd-bm15-ports", services=("main",))


def _collected(*files: tuple[str, bytes]) -> Any:
    import hashlib

    from ontral_boundary.contracts.ports import CollectedFile, CollectedFiles

    return CollectedFiles(
        files=tuple(CollectedFile(p, "sha256:" + hashlib.sha256(d).hexdigest(), len(d), d) for p, d in files)
    )


def test_check_all_makes_exactly_one_evaluation_per_run_and_a_second_is_a_conflict(lab: Lab) -> None:
    """Design 10.8 (review 9 NON_BLOCKING 4): one BM-07 evaluate call for every requirement, records in order."""
    from ontral_boundary.contracts.errors import BoundaryError, ErrorCode

    checker = lab.env.requirement_checker()
    real, calls = checker.service.evaluate, []

    def counted(run: Any, spec: Any, requirement_ids: Any, ctx: Any) -> Any:
        calls.append(list(requirement_ids))
        return real(run, spec, requirement_ids, ctx)

    checker.service.evaluate = counted
    ids = [r.requirement_id for r in lab.env.spec_facts().requirements]
    assert len(ids) >= 2, ids
    run = _run(1)
    records = checker.check_all(run, ids, collected=_collected())
    assert calls == [ids], "exactly one evaluation, with every requirement ID"
    assert [r.requirement_id for r in records] == ids, "one record per requirement, in order"
    with pytest.raises(BoundaryError) as again:
        checker.check_all(run, ids, collected=_collected())
    assert again.value.code is ErrorCode.CONFLICT, "BM-07's outcomes for a run are immutable"
    assert len(calls) == 2


def test_observe_provenance_is_verify_or_agent_for_a_preexisting_unchanged_file(lab: Lab) -> None:
    """Design 10.8 (review 9 NON_BLOCKING 4): the reward with BM-07's ``written_in_phase``."""
    from ontral_boundary.adapters.harbor.baseline import REWARD_TXT

    reader = lab.env.reward_reader()
    written = _run(2)
    reader.before_verify(written, _collected())
    observation, phase = reader.observe_provenance(written, _collected((REWARD_TXT, b"1\n")))
    assert (observation.value, phase) == ("1", "verify"), "created during verification"
    kept = _run(3)
    reader.before_verify(kept, _collected((REWARD_TXT, b"1\n")))
    observation, phase = reader.observe_provenance(kept, _collected((REWARD_TXT, b"1\n")))
    assert (observation.value, phase) == ("1", "agent"), "pre-existing and unchanged: the agent wrote it"
