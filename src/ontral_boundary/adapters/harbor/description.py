"""Records the Harbor adapter returns: ``HarborDescription`` and ``HarborRunPlan``.

BM-00's ``AdapterDescription`` and ``RunPlan`` forbid extra fields and have no slot for the build
prompt's ``format``, ``resources`` and ``capabilities``. They also have none for the details a
plan needs (verifier mode, timeouts, users, compose layers). The Harbor adapter therefore
returns subclasses. They are still ``AdapterDescription`` and ``RunPlan`` instances for every
consumer, and add:

* ``HarborDescription.format``, ``.resources`` and ``.capabilities`` (the prompt's schema), plus
  ``.harbor``, a :class:`HarborDetails` with everything ``plan`` needs;
* ``HarborRunPlan.compose_layers`` (base definition, task overlay, Boundary override),
  ``.agent_phase_source``, ``.requested`` (values before capping), ``.known_unknowns`` and
  ``.phase_io`` (per-phase ``stdout_path`` and ``cwd``). ``phases`` stays BM-00's
  ``tuple[PlannedPhase, ...]``: no base field is redefined.

Consumers (BM-05, BM-06, BM-07, BM-08) use only the BM-00 base fields until BM-00 decides the
owner-change request; the additions are BM-04's own. The one exception is the build information of
brief amendment E-A1 (OCR-BM12-9): :class:`ServiceBuild` and :class:`BuildArg`, listed in
``Topology.builds`` and exported from ``ontral_boundary.adapters.harbor``, which BM-06 imports from
there.

This is recorded as an owner-change request to BM-00 in ``docs/modules/BM-04.md``.

Environment-variable *values* from task.toml are needed to build plans but are never
serialized: :attr:`HarborDetails.env_values` is excluded from every dump and repr. A
description that was dumped and loaded again has no values, and :meth:`HarborAdapter.plan`
then refuses with INVALID_ARGUMENT instead of planning without them. Build-argument strings
(:attr:`BuildArg.value`, ``.template`` and ``.default``) follow the same rule: build arguments can
carry secrets, so they exist in memory only and a reloaded description has them as ``None``.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field, StringConstraints

from ontral_boundary.contracts.enums import ComponentClass
from ontral_boundary.contracts.ports import AdapterDescription, RunPlan
from ontral_boundary.contracts.records import ComponentDigest, ComposeNetwork, ComposeVolume

from ..base import FrozenRecord

Name = Annotated[str, StringConstraints(max_length=128)]
Short = Annotated[str, StringConstraints(max_length=64)]
Text = Annotated[str, StringConstraints(max_length=280)]
Path_ = Annotated[str, StringConstraints(max_length=1024)]
Dec = Annotated[str, StringConstraints(pattern=r"^-?[0-9]+(\.[0-9]+)?$", max_length=64)]
NonNegDec = Annotated[str, StringConstraints(pattern=r"^[0-9]+(\.[0-9]+)?$", max_length=64)]
NetMode = Literal["no-network", "public", "allowlist"]
OsName = Literal["linux", "windows"]
VerifierMode = Literal["shared", "separate"]
Strategy = Literal["mean", "final"]
VariantCode = Literal["multi_step", "windows", "separate_verifier", "prebuilt_image_only", "gpu", "tpu"]
EnvSource = Literal["environment", "verifier", "solution"]
BuildOrigin = Literal["harbor_base", "task_overlay", "harbor_base+task_overlay"]
ArgKind = Literal["literal", "interpolated", "from_environment", "unsupported"]
ContextKind = Literal["default", "literal", "interpolated", "remote", "outside_task", "invalid"]
DockerfileKind = Literal["default", "literal", "interpolated", "inline", "outside_task", "invalid"]
TargetKind = Literal["none", "literal", "interpolated", "invalid"]
ArgText = Annotated[str, StringConstraints(max_length=512)]
MAX_BUILD_ARG_CHARS = 512
"""A build-argument value longer than this is ``kind="unsupported"`` (brief amendment E-A1)."""
MAX_BUILD_ARGS = 256


class Defect(FrozenRecord):
    """A defect that makes the task unrunnable as the baseline defines it; plans refuse it."""

    location: Path_
    problem: Text


class Variant(FrozenRecord):
    """A task variant outside the v0.1 runtime subset; plans raise UNSUPPORTED_ENVIRONMENT."""

    code: VariantCode
    reason: Text


class RestrictedFeature(FrozenRecord):
    """A compose feature that would grant host access or leave the sealed topology.

    ``key`` is the dotted path inside the compose file (``services.main.privileged``); plans for
    runtime checks raise SCOPE_VIOLATION naming it.
    """

    key: Text
    reason: Text


class StepInfo(FrozenRecord):
    """One ``[[steps]]`` entry of a multi-step task, in declaration order (static inspection only)."""

    index: Annotated[int, Field(ge=0)]
    name: Annotated[str, StringConstraints(max_length=255)]
    instruction: Path_ | None = None
    tests_entry: Path_ | None = None
    solution_entry: Path_ | None = None
    min_reward: Dec | dict[Name, Dec] | None = None
    verifier_mode: Literal["shared", "separate"]
    agent_timeout_s: NonNegDec | None = None
    verifier_timeout_s: NonNegDec | None = None


class ComposeService(FrozenRecord):
    """One service of the merged topology (``main`` first). Untrusted values, shown as data."""

    name: Name
    origin: Literal["harbor_base", "task_overlay", "harbor_base+task_overlay"]
    image: Annotated[str, StringConstraints(max_length=256)] | None = None
    build_context: Path_ | None = None
    dockerfile: Path_ | None = None
    ports: tuple[Text, ...] = Field(default=(), max_length=64)
    networks: tuple[Name, ...] = Field(default=(), max_length=64)
    volumes: tuple[Text, ...] = Field(default=(), max_length=64)
    depends_on: tuple[Name, ...] = Field(default=(), max_length=64)
    network_mode: Short | None = None
    container_name: Name | None = None


class BuildArg(FrozenRecord):
    """One build argument Compose passes to a service build (brief amendment E-A1).

    Classified from the compose YAML text alone; the host environment and ``.env`` contents are
    never read and nothing is resolved:

    * ``literal``: a string without interpolation (``$$`` is a literal ``$``), or an integer
      written in plain decimal; :attr:`value` is the exact string Compose passes.
    * ``interpolated``: ``$V``, ``${V}``, ``${V:-d}``, ``${V-d}``, ``${V:?e}`` or ``${V?e}``.
      :attr:`references` names the variables; :attr:`has_default` says every reference has a
      literal default, :attr:`default_when_empty` that every default is ``:-`` (it also applies
      to a set but empty variable), and :attr:`default` is the value with every variable unset.
    * ``from_environment``: ``- NAME`` or ``NAME:`` with no value; Compose reads ``NAME`` from
      the host at build time.
    * ``unsupported``: ``${V:+x}``, ``${V+x}``, nested or malformed forms, defaults that
      interpolate, booleans, lists, maps, floats, numbers not written in plain decimal, values
      longer than 512 characters, and names that cannot be recorded exactly. :attr:`note` says
      why.

    ``name`` is the exact, case-sensitive name, unless it is credential-shaped or longer than 128
    characters; it is then masked, ``kind`` is ``unsupported`` and the build's ``args_complete``
    is False. ``origin`` is the compose layer that set the effective value. ``value``,
    ``template`` (the raw text of an interpolated value) and ``default`` exist in memory only:
    they are never serialized, logged or put in an error, and a reloaded record has them as
    ``None``.
    """

    name: Name
    kind: ArgKind
    references: tuple[Name, ...] = Field(default=(), max_length=64)
    has_default: bool = False
    default_when_empty: bool = False
    origin: Literal["harbor_base", "task_overlay"]
    note: Text | None = None
    value: ArgText | None = Field(default=None, exclude=True, repr=False)
    template: ArgText | None = Field(default=None, exclude=True, repr=False)
    default: ArgText | None = Field(default=None, exclude=True, repr=False)


class ServiceBuild(FrozenRecord):
    """The build section of one topology service that builds (brief amendment E-A1).

    ``main`` always builds (Harbor's base definition, ``pull_policy: build``); an overlay service
    builds when it has ``build``. Image-only services have none. ``origin`` names the layers that
    gave the build section: ``harbor_base`` (base definition only), ``harbor_base+task_overlay``
    (the overlay merges over it) or ``task_overlay``.

    ``status="unknown"``: the build section could not be analysed (``not_fully_available`` says
    why); nothing in it may be relied on. Paths are task-relative POSIX paths: ``context`` as
    Compose resolves it from ``environment/``, ``dockerfile`` the file Compose would use (relative
    to the context, which is how Compose reads it). A path or target is ``None`` when its kind
    gives no usable value, and also when it would show a credential-shaped string (a reason is
    then listed). ``args`` follows Compose merge order (base, then overlay); for a name set more
    than once the last value counts and a note says so. ``args_complete`` is False when an
    argument could not be recorded exactly. ``not_fully_available`` lists masked reasons whenever
    configuration that can change build inputs is not statically available (a project ``.env``,
    ``env_file``, ``extends``, ``include``, ``profiles``, interpolated build keys and paths,
    build keys that are not analysed). A missing or empty field never means "no overrides" unless
    ``status`` is ``described``, ``args_complete`` is True and ``not_fully_available`` is empty.
    """

    service: Name
    origin: BuildOrigin
    status: Literal["described", "unknown"]
    context: Path_ | None = None
    context_kind: ContextKind
    dockerfile: Path_ | None = None
    dockerfile_kind: DockerfileKind
    target: Name | None = None
    target_kind: TargetKind
    args: tuple[BuildArg, ...] = Field(default=(), max_length=MAX_BUILD_ARGS)
    args_complete: bool
    not_fully_available: tuple[Text, ...] = Field(default=(), max_length=64)


class Topology(FrozenRecord):
    """The compose topology as Harbor assembles it: base ``main``, then the task overlay.

    ``status`` is ``absent`` (Dockerfile only: just ``main``), ``described`` or ``unknown``
    (the compose file could not be analysed; ``error`` says why and plans refuse the task).
    """

    status: Literal["absent", "described", "unknown"]
    compose_file: Path_ | None = None
    error: Text | None = None
    services: tuple[ComposeService, ...] = Field(default=(), max_length=64)
    networks: tuple[ComposeNetwork, ...] = Field(default=(), max_length=64)
    volumes: tuple[ComposeVolume, ...] = Field(default=(), max_length=64)
    main_built_from: Path_ | None = None
    bind_mounts: tuple[Text, ...] = Field(default=(), max_length=64)
    hidden_exposures: tuple[Text, ...] = Field(default=(), max_length=64)
    """Overlay keys (bind mounts, build contexts, env files, secrets) that reach ``tests/``,
    ``solution/`` or Boundary files outside verification; any one turns ``supports_hidden_oracle`` off."""
    builds: tuple[ServiceBuild, ...] = Field(default=(), max_length=64)
    """Exactly one :class:`ServiceBuild` per service in ``services`` that builds, in the same order;
    empty when ``status`` is ``unknown``."""


class NetworkDetails(FrozenRecord):
    mode: Literal["no-network", "public", "allowlist"]
    source: Text
    allowed_hosts: tuple[Annotated[str, StringConstraints(max_length=256)], ...] = Field(default=(), max_length=200)
    agent_override: Literal["no-network", "public", "allowlist"] | None = None
    verifier_override: Literal["no-network", "public", "allowlist"] | None = None


class Timeouts(FrozenRecord):
    """Declared timeouts in seconds as decimal strings (``agent_s`` absent: Harbor applies none)."""

    agent_s: NonNegDec | None = None
    verifier_s: NonNegDec
    build_s: NonNegDec


class HarborResources(FrozenRecord):
    """``resources{cpus, memory_mb, timeouts}`` of the prompt's description schema (as declared)."""

    cpus: NonNegDec | None = None
    memory_mb: Annotated[int, Field(ge=0)] | None = None
    storage_mb: Annotated[int, Field(ge=0)] | None = None
    gpus: Annotated[int, Field(ge=0)] | None = None
    timeouts: Timeouts


class EnvKeys(FrozenRecord):
    """Names (never values) of the variables a section declares; ``templated`` are host-resolved."""

    source: EnvSource
    keys: tuple[Short, ...] = Field(default=(), max_length=64)
    templated: tuple[Short, ...] = Field(default=(), max_length=64)


class RewardProvenance(FrozenRecord):
    """Facts about who can write the reward files, from the baseline's trial flow (for BM-07)."""

    verifier_dir: Path_
    mounted_in_agent_container: bool
    emptied_before_verify: bool
    json_outranks_txt: bool
    note: Text


class HarborDetails(FrozenRecord):
    """Everything ``plan`` needs, derived statically from the task directory."""

    layout: Literal["task", "dataset"]
    task_dir: Name
    task_name: Name | None = None
    task_name_rejected: Text | None = None
    """A ``[task].name`` the baseline rejects, kept only as escaped data (never used in a plan)."""
    schema_version: Short | None = None
    os: Literal["linux", "windows"] | None = None
    verifier_mode: Literal["shared", "separate"] | None = None
    separate_verifier_source: Text | None = None
    dockerfile: Path_ | None = None
    compose_file: Path_ | None = None
    docker_image: Annotated[str, StringConstraints(max_length=256)] | None = None
    workdir: Path_ | None = None
    agent_user: Short | None = None
    verifier_user: Short | None = None
    tests_entry: Path_ | None = None
    tests_entry_has_shebang: bool | None = None
    solution_entry: Path_ | None = None
    solution_entry_has_shebang: bool | None = None
    timeouts: Timeouts | None = None
    network: NetworkDetails | None = None
    env: tuple[EnvKeys, ...] = Field(default=(), max_length=3)
    steps: tuple[StepInfo, ...] = Field(default=(), max_length=256)
    multi_step_reward_strategy: Literal["mean", "final"] | None = None
    topology: Topology | None = None
    artifacts: tuple[Path_, ...] = Field(default=(), max_length=64)
    restricted: tuple[RestrictedFeature, ...] = Field(default=(), max_length=200)
    variants: tuple[Variant, ...] = Field(default=(), max_length=8)
    defects: tuple[Defect, ...] = Field(default=(), max_length=200)
    reward_provenance: RewardProvenance | None = None
    component_digests: dict[ComponentClass, ComponentDigest] = Field(default_factory=dict)
    dataset_tasks: tuple[Name, ...] = Field(default=(), max_length=10_000)
    env_values: dict[EnvSource, dict[str, str]] = Field(default_factory=dict, exclude=True, repr=False)
    """Literal (non-templated) task.toml values by section; never serialized, never logged."""


class HarborDescription(AdapterDescription):
    """``AdapterDescription`` plus the prompt's ``format``, ``resources`` and ``capabilities``."""

    format: Literal["harbor-task", "harbor-dataset"]
    resources: HarborResources | None = None
    capabilities: dict[Short, bool] = Field(default_factory=dict)
    harbor: HarborDetails


class PhaseIO(FrozenRecord):
    """Where one planned phase's combined stdout and stderr go and which directory it runs in.

    Kept beside ``RunPlan.phases`` (never on ``PlannedPhase`` itself) so every base field keeps
    its BM-00 type and meaning; ``phase`` is the ``PlannedPhase.name`` it belongs to.
    """

    phase: Short
    stdout_path: Path_ | None = None
    cwd: Path_ | None = None


class ComposeLayer(FrozenRecord):
    """One layer of the compose stack, applied in ``order`` (1 is first)."""

    order: Annotated[int, Field(ge=1, le=3)]
    kind: Literal["harbor_base", "task_overlay", "boundary_override"]
    path: Path_ | None = None
    detail: Text


class RequestedResources(FrozenRecord):
    """What the task asked for before capping (absent: the task left it unset)."""

    cpus: NonNegDec | None = None
    memory_mb: Annotated[int, Field(ge=0)] | None = None
    agent_timeout_s: NonNegDec | None = None
    verifier_timeout_s: NonNegDec | None = None
    build_timeout_s: NonNegDec | None = None


class HarborRunPlan(RunPlan):
    """``RunPlan`` with the compose layer order, capping record and plan-level known unknowns."""

    adapter_version: Short
    format_version: Short
    compose_layers: tuple[ComposeLayer, ...] = Field(default=(), max_length=3)
    agent_phase_source: Literal["none", "reference_solution", "probe", "alternate", "replay_recipe"]
    build_timeout_s: Annotated[int, Field(ge=1, le=86400)]
    requested: RequestedResources
    collect: tuple[Path_, ...] = Field(default=(), max_length=64)
    known_unknowns: tuple[Text, ...] = Field(default=(), max_length=200)
    phase_io: tuple[PhaseIO, ...] = Field(default=(), max_length=32)


__all__ = [
    "MAX_BUILD_ARGS",
    "MAX_BUILD_ARG_CHARS",
    "ArgKind",
    "BuildArg",
    "BuildOrigin",
    "ComposeLayer",
    "ComposeService",
    "ContextKind",
    "Defect",
    "DockerfileKind",
    "EnvKeys",
    "EnvSource",
    "HarborDescription",
    "HarborDetails",
    "HarborResources",
    "HarborRunPlan",
    "NetMode",
    "NetworkDetails",
    "OsName",
    "PhaseIO",
    "RequestedResources",
    "RestrictedFeature",
    "RewardProvenance",
    "ServiceBuild",
    "StepInfo",
    "Strategy",
    "TargetKind",
    "Timeouts",
    "Topology",
    "Variant",
    "VerifierMode",
]
