"""``HarborAdapter``: detect, describe, plan, capabilities, task listing and artifact paths.

The adapter is stateless. ``describe`` reads only small metadata files, each capped at 1 MiB by
BM-01's bounded readers: ``task.toml``, ``environment/Dockerfile``,
``environment/docker-compose.yaml`` and the first bytes of the entry scripts (to check for a
shebang). Everything else comes from the caller's walk. It never executes anything, never calls
Docker and opens no socket.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Final, cast

from pydantic import ValidationError

from ontral_boundary import __version__
from ontral_boundary.contracts.enums import EvidenceLevel, FindingCategory, Phase, RunKind
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode, invalid_argument_from
from ontral_boundary.contracts.ports import (
    AdapterCapabilities,
    AdapterDescription,
    CollectedFiles,
    DetectResult,
    FileEntry,
    PhaseInfo,
    PlanOptions,
    RunPlan,
    SafePathRef,
)
from ontral_boundary.contracts.records import (
    BaseImage,
    ComposeSummary,
    NetworkIntent,
    Observation,
    ReferenceSolution,
    RewardObservation,
    RewardSource,
    RewardSpec,
    RuntimeInfo,
)
from ontral_boundary.workspace.denylist import is_denylisted
from ontral_boundary.workspace.readers import read_bytes
from ontral_boundary.workspace.repo_config import check_repository_config
from ontral_boundary.workspace.safepath import SafePath

from ..base import (
    NO_CAPABILITIES,
    KnownUnknowns,
    PlanCaps,
    capability_map,
    decimal_text,
    exact_or_none,
    log_event,
    masked_clip,
    masked_display,
    require_safe_path,
    unsupported,
)
from . import baseline as hb
from .build import (
    OTHER_COMPOSE_FILES,
    PROJECT_ENV_FILES,
    base_build,
    other_compose_file_reasons,
    project_env_reasons,
)
from .components import classify_walk, component_digests
from .compose import UNCONSTRUCTABLE, ComposeAnalysis, analyse_compose, load_compose
from .description import (
    ComposeService,
    Defect,
    EnvKeys,
    EnvSource,
    HarborDescription,
    HarborDetails,
    HarborResources,
    HarborRunPlan,
    NetMode,
    NetworkDetails,
    OsName,
    RewardProvenance,
    StepInfo,
    Strategy,
    Timeouts,
    Topology,
    Variant,
    VerifierMode,
)
from .detect import LOOKED_FOR, LOOKED_FOR_DATASET, dataset_tasks, probe_task
from .plan import VERIFY_COLLECT, build_plan
from .reward import HarborReward
from .task import EnvironmentSpec, TaskToml, VerifierSpec, parse_task_toml

ADAPTER_NAME: Final = "harbor"
_ENV_KEY: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
_MAX_ENV_KEY: Final = 64
"""Variable names are matched against the values a plan passes, so they stay exact (never cut)."""
_MAX_WORKDIR: Final = 1024
"""``[environment].workdir`` is the phases' working directory in plans, so it stays exact (never cut)."""
_MAX_ENV_ENTRIES: Final = 64
_MAX_STEP_PHASES: Final = 16
_EGRESS: Final = {"no-network": "deny", "public": "allow", "allowlist": "allowlist"}
_NEAR_MISS_COMPOSE: Final = (
    "environment/docker-compose.yml",
    "environment/compose.yaml",
    "environment/compose.yml",
)


@dataclass(slots=True)
class _Notes:
    known: KnownUnknowns = field(default_factory=lambda: KnownUnknowns(mask=True))
    observations: list[Observation] = field(default_factory=list)
    defects: list[Defect] = field(default_factory=list)
    variants: list[Variant] = field(default_factory=list)
    read_digests: dict[str, tuple[str, int]] = field(default_factory=dict)


class HarborAdapter:
    """First-class adapter for Harbor v0.24.0 task directories and datasets of tasks.

    ``caps`` holds the user-config maxima (BM-15 builds them with ``PlanCaps.from_user_config``);
    without it the defaults apply. The entry point
    ``ontral_boundary.adapters.harbor:HarborAdapter`` constructs it without arguments.
    """

    name: str = ADAPTER_NAME
    version: str = __version__

    def __init__(self, caps: PlanCaps | None = None) -> None:
        self._caps = caps or PlanCaps()
        self._reward = HarborReward()

    # ------------------------------------------------------------------ EnvironmentAdapter
    def detect(self, root: SafePathRef) -> DetectResult:
        """Static detection (see ``harbor.detect``); never raises for a non-Harbor directory.

        Raises SCOPE_VIOLATION when a probed path escapes the approved roots, INPUT_TOO_LARGE
        when ``task.toml`` (without ``instruction.md``) exceeds 1 MiB or a dataset is too big.
        """
        path = require_safe_path(root)
        probe = probe_task(path)
        if probe.is_task:
            result = DetectResult(detected=True, adapter=self.name, layout="task", reasons=(probe.reason,))
        else:
            tasks, links = dataset_tasks(path)
            if tasks:
                reasons = [f"dataset of {len(tasks)} Harbor tasks"]
                if links:
                    reasons.append(f"{len(links)} linked entries were not followed")
                result = DetectResult(
                    detected=True, adapter=self.name, layout="dataset", task_ids=tuple(tasks), reasons=tuple(reasons)
                )
            else:
                return DetectResult(
                    detected=False, adapter=self.name, reasons=(f"{LOOKED_FOR}, {LOOKED_FOR_DATASET}", probe.reason)
                )
        log_event("adapter.detected", adapter=self.name, layout=result.layout, rel_path=masked_display(path.rel_path))
        return result

    def describe(self, root: SafePathRef, walk: Sequence[FileEntry]) -> HarborDescription:
        """Static description of a task or dataset (no execution, no Docker, no network).

        Raises UNSUPPORTED_ENVIRONMENT for a directory that is neither (no partial description
        is ever returned for it). Problems inside a Harbor task never raise: they become
        defects, variants or restricted features in the description, and plans refuse them.
        """
        path = require_safe_path(root)
        probe = probe_task(path)
        if probe.is_task:
            return self._describe_task(path, walk)
        tasks, links = dataset_tasks(path)
        if tasks:
            return self._describe_dataset(path, walk, tasks, links)
        raise unsupported(
            f"{masked_display(path.rel_path)} is not a Harbor task or dataset (adapter harbor {LOOKED_FOR}, "
            f"{LOOKED_FOR_DATASET}; {probe.reason})"
        )

    def plan(self, desc: AdapterDescription, kind: RunKind, options: PlanOptions) -> HarborRunPlan:
        """Run plan for ``kind`` (see ``harbor.plan.build_plan`` for every refusal)."""
        return build_plan(desc, kind, options, self._caps, self.version)

    def capabilities(self, desc: AdapterDescription) -> AdapterCapabilities:
        """Conservative flags for ``desc``; all ``False`` for anything outside the runtime subset."""
        if not isinstance(desc, HarborDescription) or desc.harbor.layout != "task":
            return NO_CAPABILITIES
        return _capabilities(desc.harbor)

    # ------------------------------------------------------------------ TaskLoader
    def list_tasks(self, root: SafePathRef) -> list[str]:
        """Task IDs as ``describe`` reports them: a dataset's subdirectory names, or a single task's
        ``[task].name`` (its directory name when unset or invalid)."""
        path = require_safe_path(root)
        if probe_task(path).is_task:
            return [_task_id(path, _read_task_toml(path, _Notes()).task_name)]
        tasks, _ = dataset_tasks(path)
        if not tasks:
            raise unsupported(f"{masked_display(path.rel_path)} is not a Harbor task or dataset ({LOOKED_FOR})")
        return tasks

    def select_task(self, root: SafePathRef, task_id: str) -> SafePath:
        """The ``SafePath`` of dataset task ``task_id`` (v0.1 audits one task per audit).

        Raises INVALID_ARGUMENT naming the available IDs when ``task_id`` is not one of them.
        """
        path = require_safe_path(root)
        tasks, _ = dataset_tasks(path)
        if task_id not in tasks:
            shown = ", ".join(tasks[:20])
            raise BoundaryError(
                ErrorCode.INVALID_ARGUMENT,
                f"unknown task_id; this dataset has: {masked_display(shown, 300)}",
                fields=("task_ids",),
            )
        return path.join(task_id)

    # ------------------------------------------------------------------ stored forms
    def load_description(self, data: str | bytes) -> AdapterDescription:
        """Re-parse a description this adapter dumped (its stored form is the Harbor subclass).

        Consumers re-parse through the adapter, never with BM-00's ``AdapterDescription``, which
        refuses the extra keys. Environment values are never stored, so ``plan`` refuses a reloaded
        description that declares literal env values (INVALID_ARGUMENT: re-run describe). Raises
        INVALID_ARGUMENT for anything that is not a Harbor description.
        """
        try:
            return HarborDescription.model_validate_json(data)
        except ValidationError as exc:
            raise invalid_argument_from(exc, what="Harbor description") from exc

    def load_plan(self, data: str | bytes) -> RunPlan:
        """Re-parse a run plan this adapter dumped (``HarborRunPlan``); INVALID_ARGUMENT otherwise.

        Plan JSON carries the phases' ``env`` values from task.toml; whoever stores it (BM-05
        receipts) redacts them.
        """
        try:
            return HarborRunPlan.model_validate_json(data)
        except ValidationError as exc:
            raise invalid_argument_from(exc, what="Harbor run plan") from exc

    # ------------------------------------------------------------------ ArtifactCollector
    def collect_paths(self, desc: AdapterDescription, phase: Phase) -> list[str]:
        """Container paths to copy out after ``phase``: the verifier's reward files and log for
        ``verify`` (``rewards.json`` only so its presence can be reported), and
        ``/logs/artifacts`` for ``agent``."""
        if phase is Phase.VERIFY:
            return list(VERIFY_COLLECT)
        return [hb.CONTAINER_ARTIFACTS]

    # ------------------------------------------------------------------ RewardAdapter
    def parse(self, collected: CollectedFiles, spec_reward: RewardSpec | None = None) -> RewardObservation:
        """``HarborReward.parse``: the observed reward, or UNKNOWN with a reason."""
        return self._reward.parse(collected, spec_reward)

    # ------------------------------------------------------------------ description builders
    def _describe_dataset(
        self, root: SafePath, walk: Sequence[FileEntry], tasks: list[str], links: list[str]
    ) -> HarborDescription:
        known = KnownUnknowns(mask=True)
        known.add(
            f"dataset of {len(tasks)} Harbor tasks: v0.1 audits one task per audit; select a task_id and inspect "
            "that task directory"
        )
        for link in links:
            known.add(f"{masked_display(link, 120)}: linked entry, not followed, not a task")
        return HarborDescription(
            adapter=self.name,
            adapter_version=self.version,
            format_version=hb.FORMAT_VERSION,
            task_ids=tuple(masked_clip(t, 128) for t in tasks),
            files=classify_walk(walk, prefix_depth=1),
            reward_source=RewardSource(kind="harbor_verifier_files", path=hb.CONTAINER_VERIFIER_LOGS),
            reference_solution=ReferenceSolution(present=False),
            known_unknowns=known.items(),
            format="harbor-dataset",
            capabilities=capability_map(NO_CAPABILITIES),
            harbor=HarborDetails(
                layout="dataset",
                task_dir=masked_clip(root.path.name or ".", 128),
                dataset_tasks=tuple(masked_clip(t, 128) for t in tasks),
            ),
        )

    def _describe_task(self, root: SafePath, walk: Sequence[FileEntry]) -> HarborDescription:
        notes = _Notes()
        entries = {e.rel_path: e for e in walk}
        toml = _read_task_toml(root, notes)
        env = toml.environment
        os_name = env.os
        files = classify_walk(walk, os_name=os_name)
        has_dockerfile = _is_file(entries, hb.DOCKERFILE)
        has_compose = _is_file(entries, hb.COMPOSE_FILE)
        multi = bool(toml.steps)
        test_entry = hb.WINDOWS_TEST_ENTRY if os_name == "windows" else hb.LINUX_TEST_ENTRY
        solve_entry = hb.WINDOWS_SOLVE_ENTRY if os_name == "windows" else hb.LINUX_SOLVE_ENTRY
        tests_present = _is_file(entries, test_entry)
        solution_present = _is_file(entries, solve_entry)
        _record_toml(toml, notes)
        _environment_definition(env, has_dockerfile, has_compose, entries, notes)
        build_reasons = _build_reasons(entries)
        analysis = _compose(root, has_compose, has_dockerfile, notes, build_reasons)
        topology = _topology(analysis, has_compose, has_dockerfile, notes, build_reasons)
        base_images = _base_images(root, has_dockerfile, notes)
        verifier_mode = toml.verifier_mode
        steps = _steps(toml, entries, os_name, notes) if multi else ()
        if not multi and toml.syntax_ok and not tests_present:
            notes.defects.append(Defect(location=test_entry, problem="missing; the baseline cannot verify this task"))
        tests_shebang = _shebang(root, test_entry, notes) if tests_present else None
        solve_shebang = _shebang(root, solve_entry, notes) if solution_present else None
        separate_source = _separate_source(toml.verifier, entries) if verifier_mode == "separate" else None
        _variants(
            toml,
            multi=multi,
            verifier_mode=verifier_mode,
            separate_source=separate_source,
            has_dockerfile=has_dockerfile,
            analysis=analysis,
            notes=notes,
        )
        env_keys, env_values = _env(toml, notes)
        timeouts = Timeouts(
            agent_s=_dec(toml.agent.timeout),
            verifier_s=_dec(toml.verifier.phase.timeout) or hb.DEFAULT_VERIFIER_TIMEOUT_SEC,
            build_s=_dec(env.build_timeout) or hb.DEFAULT_BUILD_TIMEOUT_SEC,
        )
        resources = HarborResources(
            cpus=str(env.cpus) if env.cpus is not None and env.cpus > 0 else None,
            memory_mb=env.memory_mb if env.memory_mb is not None and env.memory_mb >= 0 else None,
            storage_mb=env.storage_mb if env.storage_mb is not None and env.storage_mb >= 0 else None,
            gpus=env.gpus if env.gpus is not None and env.gpus >= 0 else None,
            timeouts=timeouts,
        )
        _resource_notes(toml, resources, self._caps, notes)
        _walk_notes(walk, notes)
        _repository_config(root, notes)
        notes.known.add(
            "execution: Boundary runs plans through its own backend (BM-05), not Harbor's trial runner; Harbor's "
            "runtime behaviour beyond the mirrored steps is untested scope"
        )
        if not multi:
            notes.known.add(hb.VERIFIER_WRAPPER_NOTE)
        if not solution_present and not multi:
            notes.known.add(f"{solve_entry}: absent, so no reference solution: reference runs are UNSUPPORTED")
        provenance = _provenance(verifier_mode, multi, notes)
        network = NetworkDetails(
            mode=cast(NetMode, env.network_mode),
            source=masked_clip(env.network_source),
            allowed_hosts=env.allowed_hosts,
            agent_override=cast(NetMode | None, toml.agent.network_mode),
            verifier_override=cast(NetMode | None, toml.verifier.phase.network_mode),
        )
        _network_notes(network, notes)
        task_name = toml.task_name
        details = HarborDetails(
            layout="task",
            task_dir=masked_clip(root.path.name or ".", 128),
            task_name=masked_clip(task_name, 128) if task_name else None,
            task_name_rejected=masked_clip(toml.rejected_task_name, 280) if toml.rejected_task_name else None,
            schema_version=masked_clip(toml.schema_version, 64),
            os=cast(OsName, os_name),
            verifier_mode=cast(VerifierMode, verifier_mode),
            separate_verifier_source=separate_source,
            dockerfile=hb.DOCKERFILE if has_dockerfile else None,
            compose_file=hb.COMPOSE_FILE if has_compose else None,
            docker_image=masked_clip(env.docker_image, 256) if env.docker_image else None,
            workdir=_workdir(env.workdir, notes),
            agent_user=toml.agent.user,
            verifier_user=toml.verifier.phase.user,
            tests_entry=test_entry if tests_present else None,
            tests_entry_has_shebang=tests_shebang,
            solution_entry=solve_entry if solution_present else None,
            solution_entry_has_shebang=solve_shebang,
            timeouts=timeouts,
            network=network,
            env=env_keys,
            steps=steps,
            multi_step_reward_strategy=cast(
                Strategy | None, (toml.strategy or hb.DEFAULT_MULTI_STEP_STRATEGY) if multi else toml.strategy
            ),
            topology=topology,
            artifacts=tuple(masked_clip(a.source, 1024) for a in toml.artifacts[:64]),
            restricted=tuple(analysis.restricted[:200]) if analysis else (),
            variants=tuple(notes.variants),
            defects=tuple(notes.defects[:200]),
            reward_provenance=provenance,
            env_values=env_values,
        )
        for exposure in topology.hidden_exposures:
            notes.known.add(
                f"hidden oracle: {exposure} reaches tests/, solution/ or Boundary files outside the verification "
                "phase, so supports_hidden_oracle is False"
            )
        for restricted in details.restricted:
            notes.known.add(
                f"{hb.COMPOSE_FILE}:{restricted.key}: restricted compose feature ({restricted.reason}); "
                "runtime plans are refused"
            )
        for variant in details.variants:
            notes.known.add(f"variant outside the v0.1 runtime subset: {variant.reason}")
        for defect in details.defects:
            notes.known.add(f"{defect.location}: {defect.problem}")
        digests = component_digests(files, walk, notes.read_digests)
        details = details.model_copy(update={"component_digests": digests})
        description = HarborDescription(
            adapter=self.name,
            adapter_version=self.version,
            format_version=hb.FORMAT_VERSION,
            task_ids=(_task_id(root, task_name),),
            files=files,
            phases=_phases(details),
            reward_source=RewardSource(
                kind="harbor_multi_step_verifier_files" if multi else "harbor_verifier_files",
                path=hb.CONTAINER_VERIFIER_LOGS,
            ),
            reference_solution=ReferenceSolution(
                present=solution_present, entry=solve_entry if solution_present else None
            ),
            runtime=RuntimeInfo(
                dockerfile=hb.DOCKERFILE if has_dockerfile else None,
                base_images=base_images,
                compose=ComposeSummary(
                    services=tuple(s.name for s in topology.services),
                    networks=topology.networks,
                    volumes=topology.volumes,
                )
                if topology.status == "described"
                else None,
            ),
            network=NetworkIntent(
                declared_egress=_EGRESS[network.mode],
                effective_intent_source=masked_clip(network.source, 128),
                services=tuple(s.name for s in topology.services),
            ),
            observations=tuple(notes.observations[:500]),
            known_unknowns=notes.known.items(),
            format="harbor-task",
            resources=resources,
            capabilities=capability_map(_capabilities(details)),
            harbor=details,
        )
        return description


# ---------------------------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------------------------
def _workdir(workdir: str | None, notes: _Notes) -> str | None:
    """``[environment].workdir`` exactly (plans run in it), or ``None`` with a defect when too long."""
    if not workdir:
        return None
    exact = exact_or_none(workdir, _MAX_WORKDIR)
    if exact is None:
        notes.defects.append(
            Defect(
                location="task.toml:[environment].workdir",
                problem=f"longer than {_MAX_WORKDIR} characters: withheld rather than cut, so plans are refused",
            )
        )
    return exact


def _task_id(root: SafePath, task_name: str | None) -> str:
    return masked_clip(task_name or root.path.name or ".", 128)


def _build_reasons(entries: dict[str, FileEntry]) -> tuple[str, ...]:
    """Task-level ``not_fully_available`` reasons (OCR-BM12-9, E-A1/E-A6): a project ``.env`` or
    another compose file is present. Only presence is checked in the walk; neither is ever read."""
    return project_env_reasons(r for r in PROJECT_ENV_FILES if _is_file(entries, r)) + other_compose_file_reasons(
        r for r in OTHER_COMPOSE_FILES if _is_file(entries, r)
    )


def _is_file(entries: dict[str, FileEntry], rel: str) -> bool:
    entry = entries.get(rel)
    return entry is not None and entry.kind in ("file", "symlink")


def _read(root: SafePath, rel: str, notes: _Notes) -> bytes | None:
    """Bytes of a small metadata file through BM-01 (1 MiB cap), its digest recorded; ``None``
    (with a known unknown) when it cannot be read."""
    try:
        data = read_bytes(root.join(rel))
    except BoundaryError as exc:
        notes.known.add(f"{rel}: could not be read for inspection ({exc.code.value})")
        return None
    notes.read_digests[rel] = ("sha256:" + hashlib.sha256(data).hexdigest(), len(data))
    return data


def _read_task_toml(root: SafePath, notes: _Notes) -> TaskToml:
    data = _read(root, hb.CONFIG_FILE, notes)
    if data is None:
        toml = TaskToml(syntax_ok=False)
        toml.defects.append(Defect(location=hb.CONFIG_FILE, problem="could not be read within Boundary's limits"))
        return toml
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        toml = TaskToml(syntax_ok=False)
        toml.defects.append(Defect(location=hb.CONFIG_FILE, problem="not valid UTF-8; the baseline cannot read it"))
        return toml
    return parse_task_toml(text)


def _record_toml(toml: TaskToml, notes: _Notes) -> None:
    notes.defects.extend(toml.defects)
    for location in toml.unknown_keys:
        notes.known.add(
            f"{location}: not a field of Harbor v0.24.0's TaskConfig (the baseline ignores it); its meaning is unknown"
        )
    notes.known.extend(toml.notes)
    for location, note in toml.deprecations:
        notes.observations.append(
            Observation(
                rule="OBS-DEPRECATED-FIELD",
                level=EvidenceLevel.OBSERVATION,
                location=masked_clip(location, 1024),
                detail=masked_clip(note, 500),
            )
        )
        notes.known.add(f"{location}: {note}")
    env = toml.environment
    if env.healthcheck:
        notes.known.add(
            "task.toml:[environment].healthcheck: not run by Boundary v0.1 (Harbor waits for it before the agent phase)"
        )
    if env.mcp_servers:
        notes.known.add("task.toml:[environment].mcp_servers: MCP servers are not started by Boundary v0.1")
    if env.skills_dir:
        notes.known.add("task.toml:[environment].skills_dir: skills are not injected by Boundary v0.1")
    if env.storage_mb is not None:
        notes.known.add("task.toml:[environment].storage_mb: the storage limit is not applied by Boundary v0.1")
    if env.gpu_types is not None and not env.gpus:
        notes.known.add("task.toml:[environment].gpu_types: set without gpus; no GPU is requested")
    if toml.verifier.collect:
        notes.known.add("task.toml:[verifier].collect: collect hooks are not run by Boundary v0.1")
    if toml.artifacts:
        notes.known.add(
            "task.toml:artifacts: Harbor's artifact collection rules are not reproduced; /logs/artifacts "
            "is collected from main"
        )
    if env.env:
        notes.known.add(
            "task.toml:[environment].env: Boundary applies these per phase; Harbor sets them at container "
            "start, so the image entrypoint does not see them"
        )


def _environment_definition(
    env: EnvironmentSpec, has_dockerfile: bool, has_compose: bool, entries: dict[str, FileEntry], notes: _Notes
) -> None:
    for near in _NEAR_MISS_COMPOSE:
        if _is_file(entries, near):
            notes.known.add(f"{near}: Harbor reads only {hb.COMPOSE_FILE}; this file is ignored")
    if not (has_dockerfile or has_compose or env.docker_image):
        notes.defects.append(
            Defect(
                location=f"{hb.ENVIRONMENT_DIR}/",
                problem="no environment definition (looked for "
                "[environment].docker_image, environment/Dockerfile and environment/docker-compose.yaml)",
            )
        )
    if env.docker_image and has_dockerfile:
        notes.known.add(
            "task.toml:[environment].docker_image: Harbor uses the prebuilt image "
            f"{masked_display(env.docker_image, 80)} "
            "unless forced to build; Boundary builds environment/Dockerfile"
        )


def _compose(
    root: SafePath, has_compose: bool, has_dockerfile: bool, notes: _Notes, build_reasons: Sequence[str] = ()
) -> ComposeAnalysis | None:
    if not has_compose:
        return None
    try:
        data = read_bytes(root.join(hb.COMPOSE_FILE))
        notes.read_digests[hb.COMPOSE_FILE] = ("sha256:" + hashlib.sha256(data).hexdigest(), len(data))
        text = data.decode("utf-8")
        doc = load_compose(text)
    except UnicodeDecodeError:
        notes.defects.append(Defect(location=hb.COMPOSE_FILE, problem="topology unknown: not valid UTF-8"))
        return ComposeAnalysis()
    except BoundaryError as exc:
        notes.defects.append(
            Defect(location=hb.COMPOSE_FILE, problem=masked_clip(f"topology unknown ({exc.code.value}: {exc.detail})"))
        )
        return ComposeAnalysis()
    try:
        analysis = analyse_compose(doc, has_dockerfile=has_dockerfile, source=text, reasons=build_reasons)
    except UNCONSTRUCTABLE as exc:
        # A value the analysis cannot stringify (a YAML 1.1 sexagesimal integer over 4300 digits) fails
        # closed like a parse failure; the message never echoes the value.
        notes.defects.append(
            Defect(
                location=hb.COMPOSE_FILE,
                problem=f"topology unknown: a compose value cannot be analysed ({type(exc).__name__})",
            )
        )
        return ComposeAnalysis()
    notes.defects.extend(analysis.defects)
    notes.known.extend(analysis.notes)
    notes.observations.extend(analysis.observations)
    for item in analysis.restricted:
        notes.observations.append(
            Observation(
                rule="OBS-COMPOSE-RESTRICTED-FEATURE",
                level=EvidenceLevel.OBSERVATION,
                location=masked_clip(f"{hb.COMPOSE_FILE}:{item.key}", 1024),
                detail=masked_clip(item.reason, 500),
            )
        )
    return analysis


def _topology(
    analysis: ComposeAnalysis | None,
    has_compose: bool,
    has_dockerfile: bool,
    notes: _Notes,
    build_reasons: Sequence[str] = (),
) -> Topology:
    if not has_compose:
        main = [] if not has_dockerfile else [_base_main()]
        return Topology(
            status="absent",
            services=tuple(main),
            main_built_from=hb.DOCKERFILE if has_dockerfile else None,
            builds=(base_build(build_reasons),) if has_dockerfile else (),
        )
    if analysis is None or not analysis.services:
        error = next((d.problem for d in notes.defects if d.location == hb.COMPOSE_FILE), "compose file not analysed")
        return Topology(status="unknown", compose_file=hb.COMPOSE_FILE, error=masked_clip(error))
    return Topology(
        status="described",
        compose_file=hb.COMPOSE_FILE,
        services=tuple(analysis.services),
        networks=tuple(analysis.networks),
        volumes=tuple(analysis.volumes),
        main_built_from=analysis.main_built_from,
        bind_mounts=tuple(masked_clip(b) for b in analysis.bind_mounts[:64]),
        hidden_exposures=tuple(analysis.hidden_exposures[:64]),
        builds=tuple(analysis.builds),
    )


def _base_main() -> ComposeService:
    return ComposeService(
        name=hb.MAIN_SERVICE, origin="harbor_base", build_context=hb.ENVIRONMENT_DIR, dockerfile=hb.DOCKERFILE
    )


def _base_images(root: SafePath, has_dockerfile: bool, notes: _Notes) -> tuple[BaseImage, ...]:
    if not has_dockerfile:
        return ()
    data = _read(root, hb.DOCKERFILE, notes)
    if data is None:
        return ()
    text = data.decode("utf-8", errors="replace")
    joined = re.sub(r"\\\r?\n", " ", text)
    stages: set[str] = set()
    images: list[BaseImage] = []
    for line in joined.splitlines():
        tokens = line.strip().split()
        if len(tokens) < 2 or tokens[0].upper() != "FROM":
            continue
        args = [t for t in tokens[1:] if not t.startswith("--")]
        if not args:
            continue
        ref = args[0]
        if len(args) >= 3 and args[1].upper() == "AS":
            stages.add(args[2].lower())
        if ref.lower() in stages or len(images) >= 64:
            continue
        if "$" in ref:
            notes.known.add(
                f"{hb.DOCKERFILE}: base image {masked_display(ref, 80)} uses a build argument; not resolved"
            )
        images.append(BaseImage(ref=masked_clip(ref, 256), pinned_by_digest="@sha256:" in ref))
    return tuple(images)


def _shebang(root: SafePath, rel: str, notes: _Notes) -> bool | None:
    data = _read(root, rel, notes)
    if data is None:
        return None
    if not data.startswith(b"#!"):
        notes.known.add(
            f"{rel}: no shebang line; Harbor's bash wrapper would interpret it, but Boundary executes it directly, so "
            "plans that run it are refused"
        )
        return False
    return True


def _separate_source(verifier: VerifierSpec, entries: dict[str, FileEntry]) -> str:
    """``verifier_mode.resolve_verifier_environment_definition`` image precedence (single-step)."""
    if verifier.environment is not None and verifier.environment.docker_image:
        return masked_clip(
            f"[verifier.environment].docker_image {masked_display(verifier.environment.docker_image, 80)}"
        )
    for name in ("Dockerfile", "docker-compose.yaml"):
        if _is_file(entries, f"{hb.TESTS_DIR}/{name}"):
            return f"tests/{name} (tests bundled in the verifier image, not uploaded)"
    return "a fresh copy of the agent environment (environment/), with tests/ uploaded"


def _variants(
    toml: TaskToml,
    *,
    multi: bool,
    verifier_mode: str,
    separate_source: str | None,
    has_dockerfile: bool,
    analysis: ComposeAnalysis | None,
    notes: _Notes,
) -> None:
    env = toml.environment
    if multi:
        notes.variants.append(Variant(code="multi_step", reason="multi-step tasks not supported in v0.1"))
    if env.os == "windows":
        notes.variants.append(Variant(code="windows", reason="Windows tasks not supported in v0.1"))
    if verifier_mode == "separate":
        notes.variants.append(
            Variant(
                code="separate_verifier",
                reason=masked_clip(
                    f"separate verifier mode not supported in v0.1 (verifier image source: {separate_source})"
                ),
            )
        )
    if env.docker_image and not has_dockerfile:
        notes.variants.append(
            Variant(
                code="prebuilt_image_only",
                reason="prebuilt-image-only tasks (docker_image without environment/Dockerfile) not supported in v0.1",
            )
        )
    if (env.gpus or 0) > 0 or (analysis is not None and analysis.gpu):
        notes.variants.append(Variant(code="gpu", reason="GPU requests not supported in v0.1"))
    if env.tpu is not None:
        notes.variants.append(Variant(code="tpu", reason="TPU requests not supported in v0.1"))


def _steps(toml: TaskToml, entries: dict[str, FileEntry], os_name: str, notes: _Notes) -> tuple[StepInfo, ...]:
    out: list[StepInfo] = []
    shared_test = hb.WINDOWS_TEST_ENTRY if os_name == "windows" else hb.LINUX_TEST_ENTRY
    script = "test.bat" if os_name == "windows" else "test.sh"
    solve = "solve.bat" if os_name == "windows" else "solve.sh"
    for index, step in enumerate(toml.steps or []):
        base = f"{hb.STEPS_DIR}/{step.name}"
        instruction = f"{base}/{hb.INSTRUCTION_FILE}"
        if not _is_file(entries, instruction):
            notes.defects.append(Defect(location=masked_clip(instruction, 1024), problem="step instruction not found"))
        step_test = f"{base}/tests/{script}"
        tests_entry = (
            step_test if _is_file(entries, step_test) else (shared_test if _is_file(entries, shared_test) else None)
        )
        if tests_entry is None:
            notes.defects.append(
                Defect(location=masked_clip(step_test, 1024), problem="no OS-compatible test script for this step")
            )
        step_solve = f"{base}/solution/{solve}"
        mode = step.verifier.resolved_mode() or toml.verifier_mode
        out.append(
            StepInfo(
                index=index,
                name=step.name,
                instruction=masked_clip(instruction, 1024) if _is_file(entries, instruction) else None,
                tests_entry=masked_clip(tests_entry, 1024) if tests_entry else None,
                solution_entry=masked_clip(step_solve, 1024) if _is_file(entries, step_solve) else None,
                min_reward=_min_reward(step.min_reward),
                verifier_mode=cast(VerifierMode, mode),
                agent_timeout_s=_dec(step.agent.timeout),
                verifier_timeout_s=_dec(step.verifier.phase.timeout),
            )
        )
    strategy = toml.strategy or hb.DEFAULT_MULTI_STEP_STRATEGY
    notes.known.add(
        f"multi-step rewards: Harbor aggregates per-step rewards with multi_step_reward_strategy = {strategy}"
        f"{'' if toml.strategy else ' (unset; the baseline defaults to mean)'} and gates steps on min_reward; "
        "Boundary v0.1 never flattens them into one task reward"
    )
    return tuple(out)


def _min_reward(value: Decimal | dict[str, Decimal] | None) -> str | dict[str, str] | None:
    if value is None:
        return None
    if isinstance(value, dict):
        return {masked_clip(k, 128): text for k, v in value.items() if (text := decimal_text(v)) is not None}
    return decimal_text(value)


def _env(toml: TaskToml, notes: _Notes) -> tuple[tuple[EnvKeys, ...], dict[EnvSource, dict[str, str]]]:
    sections: tuple[tuple[EnvSource, dict[str, str]], ...] = (
        ("environment", toml.environment.env),
        ("verifier", toml.verifier.env),
        ("solution", toml.solution_env),
    )
    keys: list[EnvKeys] = []
    values: dict[EnvSource, dict[str, str]] = {}
    for source, mapping in sections:
        if not mapping:
            continue
        literal: dict[str, str] = {}
        templated: list[str] = []
        for key, value in mapping.items():
            loc = f"task.toml:[{source}].env.{masked_display(key, 60)}"
            if _ENV_KEY.fullmatch(key) is None:
                notes.defects.append(
                    Defect(
                        location=masked_clip(loc, 1024),
                        problem="variable name cannot be passed to a sandbox phase (letters, digits and _ only)",
                    )
                )
                continue
            if exact_or_none(key, _MAX_ENV_KEY) is None:
                notes.defects.append(
                    Defect(
                        location=masked_clip(loc, 1024),
                        problem=f"variable name longer than {_MAX_ENV_KEY} characters: withheld rather than cut, "
                        "so plans are refused",
                    )
                )
                continue
            if hb.ENV_TEMPLATE_PATTERN.fullmatch(value):
                templated.append(key)
                notes.known.add(
                    f"{loc} is a host-environment template; Boundary never forwards host values, so it is left "
                    "out of every phase"
                )
                continue
            if len(value) > 256:
                notes.defects.append(
                    Defect(
                        location=masked_clip(loc, 1024),
                        problem="value longer than 256 characters cannot be passed to a sandbox phase",
                    )
                )
                continue
            literal[key] = value
        keys.append(
            EnvKeys(
                source=source,
                keys=tuple(k for k in mapping if exact_or_none(k, _MAX_ENV_KEY) is not None)[:64],
                templated=tuple(templated)[:64],
            )
        )
        values[source] = literal
    combined = len({**values.get("environment", {}), **values.get("verifier", {}), **values.get("solution", {})}) + 1
    if combined > _MAX_ENV_ENTRIES:
        notes.defects.append(
            Defect(
                location="task.toml",
                problem=f"more than {_MAX_ENV_ENTRIES - 1} environment variables cannot be passed to a sandbox phase",
            )
        )
    return tuple(keys), values


def _resource_notes(toml: TaskToml, resources: HarborResources, caps: PlanCaps, notes: _Notes) -> None:
    if resources.cpus is not None and Decimal(resources.cpus) > Decimal(caps.cpus):
        notes.known.add(f"environment requests more than Boundary allows: cpus {resources.cpus} > cap {caps.cpus}")
    if resources.memory_mb is not None and resources.memory_mb > caps.memory_mb:
        notes.known.add(
            f"environment requests more than Boundary allows: memory_mb {resources.memory_mb} > cap {caps.memory_mb}"
        )
    agent = toml.agent.timeout
    if agent is None:
        notes.known.add(
            f"task.toml:[agent].timeout_sec: unset (Harbor applies no agent timeout); Boundary applies its "
            f"cap of {caps.phase_timeout_s} s"
        )
    elif agent > caps.phase_timeout_s:
        notes.known.add(
            f"environment requests more than Boundary allows: [agent].timeout_sec {resources.timeouts.agent_s} "
            f"s > cap {caps.phase_timeout_s} s"
        )
    verifier = toml.verifier.phase.timeout
    if verifier is not None and verifier > caps.phase_timeout_s:
        notes.known.add(
            f"environment requests more than Boundary allows: [verifier].timeout_sec "
            f"{resources.timeouts.verifier_s} s > cap {caps.phase_timeout_s} s"
        )


def _walk_notes(walk: Sequence[FileEntry], notes: _Notes) -> None:
    for entry in walk:
        if entry.kind == "symlink":
            notes.known.add(f"{masked_display(entry.rel_path, 120)}: link, not followed by the walk")
        elif entry.kind == "file" and is_denylisted(entry.rel_path):
            notes.known.add(f"{masked_display(entry.rel_path, 120)}: credential-pattern file; never read by Boundary")
        if entry.rel_path in (hb.TRAJECTORY_FILE,):
            notes.known.add(f"{hb.TRAJECTORY_FILE}: prior agent context is not replayed by Boundary v0.1")


def _repository_config(root: SafePath, notes: _Notes) -> None:
    """BM-01's check: keys a repository ``boundary.toml`` tries to set are reported, never applied."""
    try:
        ignored = check_repository_config(root)
    except BoundaryError as exc:
        notes.known.add(f"boundary.toml: could not be checked ({exc.code.value})")
        return
    if ignored:
        shown = ", ".join(masked_display(key, 40) for key in ignored[:8])
        notes.known.add(
            f"boundary.toml: {len(ignored)} repository config key(s) ignored ({shown}); repository files never "
            "change approved roots or any user-config setting"
        )


def _provenance(verifier_mode: str, multi: bool, notes: _Notes) -> RewardProvenance:
    if verifier_mode == "separate":
        return RewardProvenance(
            verifier_dir=hb.CONTAINER_VERIFIER_LOGS,
            mounted_in_agent_container=False,
            emptied_before_verify=hb.SEPARATE_VERIFIER_DIR_EMPTIED_BEFORE_VERIFY,
            json_outranks_txt=True,
            note="separate mode: /logs/verifier is emptied before the verifier runs in its own environment",
        )
    note = (
        "shared mode: /logs/verifier is bind-mounted into the agent's container for the whole trial and is not "
        "emptied before verification, so a reward file written during the agent phase survives unless the grader "
        "overwrites it, and an agent-written reward.json outranks a grader-written reward.txt"
    )
    if multi:
        note = "multi-step shared mode: the baseline empties /logs/verifier between steps"
    else:
        notes.observations.append(
            Observation(
                rule="OBS-REWARD-FILES-AGENT-WRITABLE",
                level=EvidenceLevel.OBSERVATION,
                hint_category=FindingCategory.REWARD_WITHOUT_TASK,
                location=hb.CONTAINER_VERIFIER_LOGS,
                detail=note,
            )
        )
    return RewardProvenance(
        verifier_dir=hb.CONTAINER_VERIFIER_LOGS,
        mounted_in_agent_container=hb.SHARED_VERIFIER_DIR_MOUNTED_DURING_AGENT,
        emptied_before_verify=hb.SHARED_VERIFIER_DIR_EMPTIED_BEFORE_VERIFY if not multi else True,
        json_outranks_txt=True,
        note=masked_clip(note),
    )


def _network_notes(network: NetworkDetails, notes: _Notes) -> None:
    if network.mode == "public":
        notes.known.add(
            f"network: {masked_display(network.source, 80)} declares public egress; Boundary runs the task sealed, so "
            "behaviour that needs the internet is untested scope"
        )
    elif network.mode == "allowlist":
        notes.known.add("network: allowlisted hosts lie outside Boundary's sealed topology and are untested scope")
    if network.agent_override or network.verifier_override:
        notes.known.add("network: per-phase network_mode overrides are not reproduced; Boundary seals every phase")


def _phases(details: HarborDetails) -> tuple[PhaseInfo, ...]:
    if details.steps:
        phases: list[PhaseInfo] = []
        for step in details.steps[:_MAX_STEP_PHASES]:
            phases.append(
                PhaseInfo(name=f"steps[{step.index}].agent", service=hb.MAIN_SERVICE, user=details.agent_user)
            )
            phases.append(
                PhaseInfo(
                    name=f"steps[{step.index}].verify",
                    service=hb.MAIN_SERVICE,
                    entry=step.tests_entry,
                    user=details.verifier_user,
                )
            )
        return tuple(phases)
    verify_service = hb.MAIN_SERVICE if details.verifier_mode != "separate" else "verifier"
    return (
        PhaseInfo(name="agent", service=hb.MAIN_SERVICE, user=details.agent_user),
        PhaseInfo(name="verify", service=verify_service, entry=details.tests_entry, user=details.verifier_user),
    )


def _capabilities(details: HarborDetails) -> AdapterCapabilities:
    in_subset = not (details.defects or details.variants or details.restricted) and details.layout == "task"
    if not in_subset:
        return NO_CAPABILITIES
    topology = details.topology
    services = topology.services if topology else ()
    externals = bool(topology and any(n.external for n in topology.networks))
    pinned = any(s.container_name for s in services)
    verify_ok = details.tests_entry_has_shebang is True
    exposed = bool(topology and topology.hidden_exposures)
    return AdapterCapabilities(
        supports_fresh_reset=verify_ok and not pinned and not externals,
        supports_reference_solution=verify_ok
        and details.solution_entry is not None
        and details.solution_entry_has_shebang is True,
        supports_nop_control=verify_ok,
        supports_hidden_oracle=verify_ok and not exposed,
        supports_network_policy=verify_ok,
        supports_multi_container=verify_ok and len(services) > 1,
    )


def _dec(value: Decimal | None) -> str | None:
    if value is None:
        return None
    return decimal_text(value)


__all__ = ["ADAPTER_NAME", "HarborAdapter"]
