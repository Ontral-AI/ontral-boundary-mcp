"""Run plans for Harbor tasks: argument vectors and copy specs only, executed by BM-05.

Phase layout mirrors the baseline's single-step trial (``trial/single_step.py``,
``agents/oracle.py``, ``verifier/verifier.py``):

* ``agent.prepare`` / ``agent``: only for ``reference`` (``solution/`` copied to ``/solution``),
  ``alternate`` and ``probe`` (one Boundary-selected file copied to ``/boundary/<kind>/``). The
  entry is made executable as root, then run as ``[agent].user``. ``nop``, ``replay`` and
  ``verify_only`` have no agent command; ``replay`` gets its agent-phase steps from the recipe
  (BM-11).
* ``verify.prepare`` / ``verify``: ``tests/`` is copied to ``/tests`` only now, ``chmod +x
  /tests/test.sh`` runs as root, then ``/tests/test.sh`` runs as ``[verifier].user`` with
  ``[verifier].env``. Its stdout and stderr go to ``/logs/verifier/test-stdout.txt``.
* ``build``: only the build definition and the compose layer order.

No argv element is a shell string. Repository-derived values (a probe file name) appear only as
literal argv elements or copy paths. Every plan for a variant outside the v0.1 runtime subset,
an invalid task or a task with a restricted compose feature is refused before anything is
planned.
"""

from __future__ import annotations

import math
import posixpath
from decimal import Decimal
from typing import Final, Literal

from ontral_boundary.contracts.enums import RunKind
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import AdapterDescription, BuildSpec, CopySpec, PlannedPhase, PlanOptions
from ontral_boundary.contracts.records import ResourceLimits

from ..base import KnownUnknowns, PlanCaps, masked, masked_clip, masked_display, unsupported
from . import baseline as hb
from .description import (
    ComposeLayer,
    HarborDescription,
    HarborDetails,
    HarborRunPlan,
    PhaseIO,
    RequestedResources,
)

PLANNED_KINDS: Final = (
    RunKind.BUILD,
    RunKind.NOP,
    RunKind.REFERENCE,
    RunKind.PROBE,
    RunKind.ALTERNATE,
    RunKind.REPLAY,
    RunKind.VERIFY_ONLY,
)
VERIFY_COLLECT: Final = (hb.REWARD_JSON, hb.REWARD_TXT, hb.TEST_STDOUT, hb.SCAFFOLD_REWARDS_JSON)
BOUNDARY_OVERRIDE: Final = (
    "BM-05 override: Boundary labels, internal-only networks, no published ports, no bind mounts, external volumes "
    "replaced by Boundary-owned stand-ins, no-new-privileges, NET_RAW dropped, pids, memory and CPU limits"
)
AgentSource = Literal["none", "reference_solution", "probe", "alternate", "replay_recipe"]
_SOURCE: Final[dict[RunKind, AgentSource]] = {
    RunKind.REFERENCE: "reference_solution",
    RunKind.PROBE: "probe",
    RunKind.ALTERNATE: "alternate",
    RunKind.REPLAY: "replay_recipe",
}


def build_plan(
    desc: AdapterDescription, kind: RunKind, options: PlanOptions, caps: PlanCaps, adapter_version: str
) -> HarborRunPlan:
    """The run plan for ``kind``, or a ``BoundaryError`` that says why the task cannot be planned.

    Raises:
        INVALID_ARGUMENT: ``desc`` is not a Harbor description, is a dataset (one task per
            audit: select a task ID), has lost its environment values through a dump, or a
            ``probe``/``alternate`` plan has no valid ``options.target_ref``.
        SCOPE_VIOLATION: the compose overlay uses a restricted feature (the key is named).
        UNSUPPORTED_ENVIRONMENT: the run kind is not planned by this adapter, the task is invalid,
            it is a variant outside the v0.1 runtime subset, it has no reference solution
            (``reference``) or an entry script cannot be executed the baseline's way.
    """
    details = _details(desc)
    _refuse_unplannable(details, kind)
    for declared in details.env:
        literal = set(declared.keys) - set(declared.templated)
        if literal - set(details.env_values.get(declared.source, {})):
            raise BoundaryError(
                ErrorCode.INVALID_ARGUMENT,
                "this description was reloaded from a dump, which never carries task.toml environment values; "
                "re-run describe to plan it",
            )
    notes = KnownUnknowns(mask=True)
    timeouts = details.timeouts
    if timeouts is None:  # pragma: no cover - every described task has timeouts
        raise unsupported("task has no timeouts")
    verify_s, verify_capped = _seconds(Decimal(timeouts.verifier_s), caps.phase_timeout_s)
    agent_s, agent_capped = _seconds(Decimal(timeouts.agent_s) if timeouts.agent_s else None, caps.phase_timeout_s)
    build_s, build_capped = _seconds(Decimal(timeouts.build_s), caps.build_timeout_s)
    prepare_s = min(caps.prepare_timeout_s, verify_s)
    phases: list[PlannedPhase] = []
    stdout: dict[str, str] = {}
    source: AgentSource = _SOURCE.get(kind, "none")
    if kind in (RunKind.REFERENCE, RunKind.PROBE, RunKind.ALTERNATE):
        agent_phases, agent_stdout = _agent_phases(details, kind, options, desc, timeout=agent_s, prepare=prepare_s)
        phases += agent_phases
        if agent_stdout is not None:
            stdout["agent"] = agent_stdout
        if timeouts.agent_s is None:
            notes.add(
                "[agent].timeout_sec is unset (Harbor applies no agent timeout); Boundary applies its cap of "
                f"{agent_s} s"
            )
        if agent_capped:
            notes.add(
                f"environment requests more than Boundary allows: [agent].timeout_sec {timeouts.agent_s} s capped "
                f"to {agent_s} s"
            )
    if kind is not RunKind.BUILD:
        phases += _verify_phases(details, verify_s, prepare_s)
        stdout["verify"] = hb.TEST_STDOUT
        notes.add(hb.VERIFIER_WRAPPER_NOTE)
        if verify_capped:
            notes.add(
                f"environment requests more than Boundary allows: [verifier].timeout_sec {timeouts.verifier_s} s "
                f"capped to {verify_s} s"
            )
    if build_capped:
        notes.add(
            f"environment requests more than Boundary allows: build_timeout_sec {timeouts.build_s} s capped to "
            f"{build_s} s"
        )
    resources = _resources(desc, caps, notes, phases, build_s)
    topology = details.topology
    services = tuple(s.name for s in topology.services) if topology and topology.services else (hb.MAIN_SERVICE,)
    return HarborRunPlan(
        kind=kind,
        services=services,
        build=_build_spec(details),
        phases=tuple(phases),
        resources=resources,
        network_mode="internal" if len(services) > 1 else "none",
        adapter_version=adapter_version,
        format_version=desc.format_version or hb.FORMAT_VERSION,
        compose_layers=_layers(details),
        agent_phase_source=source,
        build_timeout_s=build_s,
        requested=RequestedResources(
            cpus=desc.resources.cpus if isinstance(desc, HarborDescription) and desc.resources else None,
            memory_mb=desc.resources.memory_mb if isinstance(desc, HarborDescription) and desc.resources else None,
            agent_timeout_s=timeouts.agent_s,
            verifier_timeout_s=timeouts.verifier_s,
            build_timeout_s=timeouts.build_s,
        ),
        collect=VERIFY_COLLECT if kind is not RunKind.BUILD else (),
        known_unknowns=notes.items(),
        phase_io=tuple(PhaseIO(phase=p.name, stdout_path=stdout.get(p.name), cwd=details.workdir) for p in phases),
    )


def _build_spec(details: HarborDetails) -> BuildSpec:
    """The effective build of ``main`` after the overlay: its context and Dockerfile (task-relative).

    When the overlay gives ``main`` an image instead of a build, ``dockerfile`` is ``None`` and the
    context is the compose project directory (``environment``).
    """
    topology = details.topology
    main = topology.services[0] if topology and topology.services else None
    if main is None or main.name != hb.MAIN_SERVICE:
        return BuildSpec(context=hb.ENVIRONMENT_DIR, dockerfile=details.dockerfile, compose_file=details.compose_file)
    return BuildSpec(
        context=main.build_context or hb.ENVIRONMENT_DIR, dockerfile=main.dockerfile, compose_file=details.compose_file
    )


def _details(desc: AdapterDescription) -> HarborDetails:
    if not isinstance(desc, HarborDescription) or desc.adapter != "harbor":
        raise BoundaryError(
            ErrorCode.INVALID_ARGUMENT, "the description was not produced by the Harbor adapter; run describe first"
        )
    return desc.harbor


def _refuse_unplannable(details: HarborDetails, kind: RunKind) -> None:
    if details.layout == "dataset":
        listed = ", ".join(details.dataset_tasks[:10]) + (" ..." if len(details.dataset_tasks) > 10 else "")
        raise BoundaryError(
            ErrorCode.INVALID_ARGUMENT,
            f"this is a Harbor dataset of {len(details.dataset_tasks)} tasks ({masked_display(listed, 200)}); "
            "v0.1 audits one task per audit, so select one task_id and inspect that task directory",
            fields=("task_ids",),
        )
    if kind not in PLANNED_KINDS:
        raise unsupported(f"run kind {kind.value!r} is not planned by the Harbor adapter v0.1")
    if details.restricted:
        first = details.restricted[0]
        more = f" (and {len(details.restricted) - 1} more restricted features)" if len(details.restricted) > 1 else ""
        raise BoundaryError(ErrorCode.SCOPE_VIOLATION, masked(f"{hb.COMPOSE_FILE}: {first.key}: {first.reason}{more}"))
    if details.defects:
        first_defect = details.defects[0]
        more = f" (and {len(details.defects) - 1} more defects)" if len(details.defects) > 1 else ""
        raise unsupported(f"task is not runnable: {first_defect.location}: {first_defect.problem}{more}")
    if details.variants:
        names = ", ".join(v.reason for v in details.variants)
        raise unsupported(f"outside the v0.1 runtime subset: {names}")
    if kind is RunKind.REFERENCE:
        if details.solution_entry is None:
            raise unsupported("no reference solution (solution/solve.sh is absent), so no reference run is planned")
        if details.solution_entry_has_shebang is not True:
            raise unsupported(_shebang_reason(details.solution_entry, details.solution_entry_has_shebang))
    if kind is not RunKind.BUILD and details.tests_entry_has_shebang is not True:
        raise unsupported(_shebang_reason(details.tests_entry or hb.LINUX_TEST_ENTRY, details.tests_entry_has_shebang))


def _shebang_reason(entry: str, has: bool | None) -> str:
    if has is None:
        return f"{entry} could not be inspected for a shebang line, so it is not planned"
    return (
        f"{entry} has no shebang line: Harbor's bash wrapper would interpret it, Boundary executes it directly, so the "
        "behaviour is not reproduced"
    )


def _agent_phases(
    details: HarborDetails, kind: RunKind, options: PlanOptions, desc: AdapterDescription, *, timeout: int, prepare: int
) -> tuple[list[PlannedPhase], str | None]:
    env = dict(details.env_values.get("environment", {}))
    if kind is RunKind.REFERENCE:
        entry_dest = posixpath.join(hb.CONTAINER_SOLUTION, "solve.sh")
        copy = CopySpec(src=hb.SOLUTION_DIR, dest=hb.CONTAINER_SOLUTION)
        stdout = hb.ORACLE_LOG
        env = {"DEBIAN_FRONTEND": "noninteractive", **env, **details.env_values.get("solution", {})}
    else:
        target = _target_ref(options, desc, kind)
        folder = f"/boundary/{kind.value}"
        entry_dest = posixpath.join(folder, posixpath.basename(target))
        copy = CopySpec(src=target, dest=entry_dest)
        stdout = None
        if kind is RunKind.ALTERNATE:
            env = {**env, **details.env_values.get("solution", {})}
    return [
        PlannedPhase(
            name="agent.prepare",
            service=hb.MAIN_SERVICE,
            argv=("chmod", "+x", entry_dest),
            user="root",
            timeout_s=prepare,
            copy_in=(copy,),
        ),
        PlannedPhase(
            name="agent",
            service=hb.MAIN_SERVICE,
            argv=(entry_dest,),
            user=details.agent_user,
            env=env,
            timeout_s=timeout,
            copy_out=(hb.CONTAINER_ARTIFACTS,),
        ),
    ], stdout


def _verify_phases(details: HarborDetails, timeout: int, prepare: int) -> list[PlannedPhase]:
    entry = posixpath.join(hb.CONTAINER_TESTS, "test.sh")
    env = {**details.env_values.get("environment", {}), **details.env_values.get("verifier", {})}
    return [
        PlannedPhase(
            name="verify.prepare",
            service=hb.MAIN_SERVICE,
            argv=("chmod", "+x", entry),
            user="root",
            timeout_s=prepare,
            copy_in=(CopySpec(src=hb.TESTS_DIR, dest=hb.CONTAINER_TESTS),),
        ),
        PlannedPhase(
            name="verify",
            service=hb.MAIN_SERVICE,
            argv=(entry,),
            user=details.verifier_user,
            env=env,
            timeout_s=timeout,
            copy_out=VERIFY_COLLECT,
        ),
    ]


def _target_ref(options: PlanOptions, desc: AdapterDescription, kind: RunKind) -> str:
    target = options.target_ref
    if target is None:
        raise BoundaryError(
            ErrorCode.INVALID_ARGUMENT,
            f"a {kind.value} plan needs options.target_ref (the file to run)",
            fields=("target_ref",),
        )
    normalized = posixpath.normpath(target)
    if (
        target != normalized
        or target.startswith("/")
        or "\\" in target
        or normalized in (".", "..")
        or normalized.startswith("../")
        or any(ord(ch) < 32 for ch in target)
    ):
        raise BoundaryError(
            ErrorCode.INVALID_ARGUMENT,
            "options.target_ref must be a normalized relative path inside the task",
            fields=("target_ref",),
        )
    if target not in {f.rel_path for f in desc.files}:
        raise BoundaryError(
            ErrorCode.INVALID_ARGUMENT,
            f"options.target_ref {masked_display(target, 80)!r} is not a file of the described task",
            fields=("target_ref",),
        )
    return target


def _seconds(value: Decimal | None, cap: int) -> tuple[int, bool]:
    """Whole seconds (rounded up, at least 1) and whether ``cap`` was applied; unset gives the cap."""
    if value is None:
        return cap, False
    seconds = max(1, math.ceil(value))
    if seconds > cap:
        return cap, True
    return seconds, False


def _resources(
    desc: AdapterDescription, caps: PlanCaps, notes: KnownUnknowns, phases: list[PlannedPhase], build_s: int
) -> ResourceLimits:
    declared = desc.resources if isinstance(desc, HarborDescription) else None
    cpus = caps.cpus
    if declared is not None and declared.cpus is not None:
        if Decimal(declared.cpus) > Decimal(caps.cpus):
            notes.add(f"environment requests more than Boundary allows: cpus {declared.cpus} capped to {caps.cpus}")
        else:
            cpus = declared.cpus
    memory = caps.memory_mb
    if declared is not None and declared.memory_mb is not None:
        if declared.memory_mb > caps.memory_mb:
            notes.add(
                f"environment requests more than Boundary allows: memory_mb {declared.memory_mb} capped to "
                f"{caps.memory_mb}"
            )
        else:
            memory = declared.memory_mb
    else:
        notes.add(f"memory_mb is unset (Harbor applies no limit); Boundary applies its cap of {caps.memory_mb} MB")
    total = sum(p.timeout_s for p in phases) or build_s
    return ResourceLimits(cpus=cpus, memory_mb=memory, pids=caps.pids, timeout_s=min(86400, max(1, total)))


def _layers(details: HarborDetails) -> tuple[ComposeLayer, ...]:
    built = details.dockerfile or "the overlay's main.build or main.image"
    layers = [
        ComposeLayer(
            order=1,
            kind="harbor_base",
            detail=masked_clip(
                f"main: built from {hb.ENVIRONMENT_DIR}/ with {built}; command {' '.join(hb.BASE_MAIN_COMMAND)} "
                f"(as {hb.BASE_COMPOSE_BUILD})"
            ),
        )
    ]
    if details.compose_file is not None:
        layers.append(
            ComposeLayer(
                order=2,
                kind="task_overlay",
                path=details.compose_file,
                detail="merged over the base; other services are sidecars on main's network",
            )
        )
    layers.append(ComposeLayer(order=len(layers) + 1, kind="boundary_override", detail=masked_clip(BOUNDARY_OVERRIDE)))
    return tuple(layers)


__all__ = ["BOUNDARY_OVERRIDE", "PLANNED_KINDS", "VERIFY_COLLECT", "build_plan"]
