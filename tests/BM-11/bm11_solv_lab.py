"""BM-11's lab with design 9.1's solvability ports, for ruling 3's DOCKER cases (CONFIRM-UNSOLV-*, CONFIRM-GFN-*).

:class:`SolvLabEnvironment` is :class:`bm11_lab.LabEnvironment` plus what BM-15 will compose (OCR-BM11-8),
built here from public objects so the DOCKER cases do not wait for BM-15:

* ``spec_facts()`` from BM-03's loaded spec and approval report;
* ``harness_facts()`` hand-built to BM-15's values for the integrity-v0 tasks (design 14), with
  ``runtime_parity`` read from the real backend's capabilities and ``PlatformReporter`` (H7);
* ``harness_snapshot()``: a copy of the verified snapshot with design 10.4's rules (files 0644, or 0755
  when the source file is executable; directories 0755; one recent mtime);
* ``read_output`` over BM-05's output sink, ``snapshot_bytes`` over the snapshot copy;
* ``plan(kind, target_ref=None)`` through BM-04's adapter (D2's alternate plan);
* ``check_all`` over BM-07's ``OracleService`` (one evaluation per run) and ``observe_provenance`` over
  BM-07's ``RewardChannel`` (``written_in_phase``).

The real backend must expose BM-05's ``ImageInspector`` and ``PlatformReporter`` and honour
``harness_fidelity`` (OCR-BM11-10); until it does these cases are UNSUPPORTED (fail closed).
"""

from __future__ import annotations

import os
import shutil
import stat
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Literal

from bm11_lab import Docker, LabEnvironment, Machine, Snap, _Checker, _Reward

from ontral_boundary.confirmation.ports import HarnessFacts, SpecFacts, SpecRequirement
from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.enums import OracleType, Phase, RequirementKind, RunKind
from ontral_boundary.contracts.ports import (
    CollectedFiles,
    PlanOptions,
    PlatformReporter,
    RunHandle,
    RunPlan,
    SnapshotRef,
)
from ontral_boundary.contracts.records import RequirementOutcome, RewardObservation
from ontral_boundary.oracle.service import OracleContext

REPO = Path(__file__).resolve().parents[2]
INTEGRITY = REPO / "benchmarks" / "integrity-v0" / "envs"
MISSING_DEP = INTEGRITY / "unsolvable-missing-dep"
CONTRADICTION = INTEGRITY / "unsolvable-contradiction"
EXECUTABLE_ORACLES = frozenset({"command", "state_invariant", "api_postcondition", "held_out_assertions"})


class _ProvenancedReward(_Reward):
    def observe_provenance(
        self, run: RunHandle, collected: CollectedFiles
    ) -> tuple[RewardObservation, Literal["agent", "verify", "unknown"]]:
        reading = self.channel.observe(run, collected, self.reward)
        observation: RewardObservation = reading.observation
        phase: Literal["agent", "verify", "unknown"] = reading.written_in_phase
        return observation, phase


class _AllChecker(_Checker):
    def check_all(
        self,
        run: RunHandle,
        requirement_ids: Sequence[str],
        *,
        collected: CollectedFiles,
        cancel: CancelToken | None = None,
    ) -> tuple[RequirementOutcome, ...]:
        context = OracleContext(phase=Phase.VERIFY, approval=self.approvals, collected=collected, cancel=cancel)
        return tuple(o.record for o in self.service.evaluate(run, self.spec, list(requirement_ids), context))


class SolvLabEnvironment(LabEnvironment):
    """``LabEnvironment`` with design 9.1's ports over one integrity-v0 task copy."""

    def __init__(
        self,
        machine: Machine,
        lab: Path,
        docker: Docker,
        *,
        run_words: frozenset[str] = frozenset({"mkdir"}),
        memory_declared: bool = False,
    ) -> None:
        super().__init__(machine, lab, docker)
        self.run_words = run_words
        self.memory_declared = memory_declared
        self._harness: Snap | None = None

    def plan(self, kind: RunKind, target_ref: str | None = None) -> RunPlan:
        plan: RunPlan = self.adapter.plan(self.description, kind, PlanOptions(target_ref=target_ref))
        return plan

    def spec_facts(self) -> SpecFacts | None:
        report = self._status()
        requirements = tuple(
            SpecRequirement(
                requirement_id=r.id,
                kind=RequirementKind(r.kind),
                approved=report.is_approved(r.id),
                oracle_type=OracleType(r.oracle.type) if r.oracle is not None else None,
                oracle_available=r.oracle is not None and r.oracle.type in EXECUTABLE_ORACLES,
            )
            for r in self.spec.requirements
        )
        network = self.spec.network
        egress = network.egress if network is not None and report.is_approved("network.egress") else None
        alternates = tuple(self.spec.alternate_solutions)
        return SpecFacts(
            spec_id=self.spec_id,
            requirements=requirements,
            egress=egress,
            external_dependencies=tuple(d.name for d in self.spec.external_dependencies),
            alternate_solutions=alternates,
            approved_alternates=frozenset(a.id for a in alternates if report.is_approved(a.id)),
        )

    def harness_facts(self) -> HarnessFacts | None:
        backend: Any = self.docker.backend
        caps = backend.capabilities()
        platform = backend.platform() if isinstance(backend, PlatformReporter) else None
        runtime_ok = bool(
            platform is not None
            and caps.runtime == "runc"
            and caps.rootless is False
            and platform.userns is False
            and platform.arch == "x86_64"
        )
        return HarnessFacts(
            network_sealed=True,
            build_network="allow",
            build_strict=True,
            build_issue=None,
            run_words=self.run_words,
            image_workdir="/app",
            unaccepted_known_unknowns=(),
            capped_requests=(),
            memory_declared=self.memory_declared,
            workdir_parity=True,
            compose_overlay=False,
            verifier_stdout="/logs/verifier/test-stdout.txt",
            agent_stdout="/logs/agent/oracle.txt",
            log_dirs=("/logs/agent", "/logs/verifier", "/logs/artifacts"),
            grader_owned_paths=("/logs/verifier", "/tests"),
            harness_logs_referenced=False,
            task_tree_parity=True if os.name == "posix" else None,
            task_tree_issue=None if os.name == "posix" else "the host is not POSIX",
            runtime_parity=runtime_ok,
            runtime_issue=None if runtime_ok else "not rootful runc on x86_64 without userns",
        )

    def harness_snapshot(self) -> SnapshotRef | None:
        """Design 10.4's harness snapshot: a copy with checkout modes and one recent mtime."""
        if self._harness is None:
            target = self.machine.base / ("h" + self.environment_id[4:12])
            if not target.exists():
                shutil.copytree(self.lab, target)
                now = time.time()
                for path in sorted(target.rglob("*"), reverse=True):
                    source = self.lab / path.relative_to(target)
                    if path.is_dir():
                        path.chmod(0o755)
                    else:
                        executable = source.exists() and bool(source.stat().st_mode & stat.S_IXUSR)
                        path.chmod(0o755 if executable else 0o644)
                    os.utime(path, (now, now))
            self._harness = Snap(target, self.environment_id)
        return self._harness

    def read_output(self, digest: str) -> bytes | None:
        data = self.docker.sink.objects.get(digest)
        return data if isinstance(data, bytes) else None

    def snapshot_bytes(self, rel_path: str, max_bytes: int) -> bytes | None:
        path = self.snapshot.path / rel_path
        return path.read_bytes()[:max_bytes] if path.is_file() else None

    def reward_reader(self) -> _ProvenancedReward:
        return _ProvenancedReward(self.spec)

    def requirement_checker(self) -> _AllChecker:
        report = self._status()
        return _AllChecker(self.docker, self.spec, report.approved_ids)


def copy_task(machine: Machine, source: Path, name: str, edits: dict[str, str | bytes] | None = None) -> Path:
    """A copy of an integrity-v0 task with ``edits`` (relative path -> new content) applied."""
    target = machine.copy_lab(source, name)
    for rel, content in (edits or {}).items():
        path = target / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode("utf-8") if isinstance(content, str) else content)
        if rel.endswith((".sh", ".py")) or rel.startswith("environment/check"):
            path.chmod(0o755)
    return target
