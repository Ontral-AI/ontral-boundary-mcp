"""Run-plan re-validation and the docker argument vectors every sandbox gets.

Plans come from adapters (BM-04), which already refuse restricted features. BM-05 re-checks them
here, independently, because a plan is data and the backend is the last line before a process.

**The ``local_process`` route (EXEC-NOHOSTCODE-001, E-A4 g).** BM-00's ``RunPlan`` forbids
unknown fields, so a plan claiming ``local_process: true`` would otherwise surface as a pydantic
``ValidationError``. :func:`accept_plan` therefore inspects the *raw* plan first, a mapping or a
model including anything ``model_construct`` smuggled in, before any validation:

1. any request for host execution (``local_process``, ``host_process``, ``run_on_host``, ...) is
   ``BoundaryError(UNSUPPORTED_CAPABILITY)``: no local-process backend exists in v0.1;
2. any key asking for a capability BM-05 never grants (``privileged``, host ports, bind or host
   mounts, ``docker.sock``, ``cap_add``, devices, host network/pid/ipc, ``security_opt``,
   ``env_file`` and similar), at any depth, is ``UNSUPPORTED_CAPABILITY`` naming the key;
3. only then is the plan validated as a ``RunPlan`` (``INVALID_ARGUMENT`` with field paths for
   anything else), and then semantically re-validated (:func:`validate_run`).

**Argument vectors.** Every value placed into an argv is validated against a strict pattern
first (names, labels, users, image IDs, container paths), never starts with ``-`` where docker
could read it as an option, and environment variables are always passed as ``-e KEY=value``
(never a bare ``-e KEY``, which would copy a value from the CLI's own environment, and never
``--env-file``). Every container gets ``--network none`` (single container),
``--security-opt no-new-privileges``, ``--cap-drop NET_RAW``, ``--pids-limit``, ``--memory`` (with
an equal ``--memory-swap``) and, when set, ``--cpus``; never a published port, a bind mount, a
device, ``--privileged`` or the Docker socket.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Any, Final, Literal

from pydantic import BaseModel, ValidationError

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode, invalid_argument_from
from ontral_boundary.contracts.ports import RunOptions, RunPlan
from ontral_boundary.contracts.records import ResourceLimits

LABEL_AUDIT: Final = "ontral.boundary.audit"
LABEL_RUN: Final = "ontral.boundary.run"
LABEL_OWNER: Final = "ontral.boundary.owner"
LABEL_INSTANCE: Final = "ontral.boundary.instance"
LABEL_EXECUTION: Final = "ontral.boundary.execution"
RESERVED_LABELS: Final = frozenset({LABEL_AUDIT, LABEL_RUN, LABEL_OWNER, LABEL_INSTANCE, LABEL_EXECUTION})
"""Labels only Boundary sets: never a caller's extra label, never an environment's (E-R2)."""
TOKEN_RE: Final = re.compile(r"^[0-9a-f]{32}$")
NAME_TOKEN_CHARS: Final = 24
"""Token characters (96 bits) embedded in every Boundary resource name."""

HARDENING_FLAGS: Final = ("--security-opt", "no-new-privileges", "--cap-drop", "NET_RAW")
KEEPALIVE_COMMAND: Final = ("sh", "-c", "sleep infinity")
"""What a phase target runs between ``docker exec`` phases: Harbor's base ``main`` command
(BM-04 ``BASE_MAIN_COMMAND``); ``RunPlan`` carries no container command (OCR-BM05-7)."""
MAX_MEMORY_MB: Final = 65_536
MAX_PIDS: Final = 32_768
MAX_CPUS: Final = Decimal(64)

RUN_ID_RE: Final = re.compile(r"^run_[A-Za-z0-9_.-]{1,96}$")
AUDIT_ID_RE: Final = re.compile(r"^aud_[0-9A-HJKMNP-TV-Z]{26}$")
NAME_RE: Final = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
SERVICE_RE: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")
LABEL_KEY_RE: Final = re.compile(r"^ontral\.boundary\.[a-z][a-z0-9._-]{0,48}$")
LABEL_VALUE_RE: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
USER_RE: Final = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.:-]{0,63}$")
CONTAINER_ID_RE: Final = re.compile(r"^[0-9a-f]{12,64}$")
IMAGE_ID_RE: Final = re.compile(r"^sha256:[0-9a-f]{64}$")
ENV_KEY_RE: Final = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")

HOST_EXECUTION_KEYS: Final = frozenset(
    {"local_process", "localprocess", "host_process", "run_on_host", "host_exec", "local", "no_sandbox", "unsandboxed"}
)
FORBIDDEN_KEYS: Final = frozenset(
    {
        "privileged",
        "ports",
        "publish",
        "published_ports",
        "expose_host",
        "volumes",
        "binds",
        "bind",
        "mounts",
        "host_path",
        "docker_sock",
        "docker_socket",
        "cap_add",
        "capabilities",
        "devices",
        "device",
        "network_mode",
        "host_network",
        "pid",
        "ipc",
        "uts",
        "userns",
        "userns_mode",
        "cgroup_parent",
        "security_opt",
        "runtime",
        "env_file",
        "env_from_host",
        "inherit_env",
        "secrets",
        "configs",
        "sysctls",
        "extra_hosts",
    }
)
_MAX_SCAN_DEPTH: Final = 12
_MAX_SCAN_ITEMS: Final = 20_000


def _unsupported(detail: str) -> BoundaryError:
    return BoundaryError(ErrorCode.UNSUPPORTED_CAPABILITY, detail)


def _raw_fields(plan: object) -> Any:
    """The plan's fields as plain data, including anything ``model_construct`` stored unchecked."""
    if isinstance(plan, BaseModel):
        data: dict[str, Any] = dict(plan.__dict__)
        data.update(plan.__pydantic_extra__ or {})
        return data
    return plan


def _scan(value: Any, depth: int, budget: list[int]) -> None:
    budget[0] -= 1
    if budget[0] < 0 or depth > _MAX_SCAN_DEPTH:
        raise BoundaryError(ErrorCode.INPUT_TOO_LARGE, "the run plan is too large or too deeply nested")
    if isinstance(value, BaseModel):
        value = _raw_fields(value)
    if isinstance(value, Mapping):
        for key, item in value.items():
            name = str(key).casefold().replace("-", "_")
            if name in HOST_EXECUTION_KEYS and item not in (False, None, 0, ""):
                raise _unsupported(
                    "local-process execution is not offered: Boundary runs environment code only inside "
                    "Docker containers (no local-process backend in v0.1)"
                )
            if name in FORBIDDEN_KEYS and name != "network_mode":
                raise _unsupported(f"the run plan requests '{name}', which the sandbox never grants")
            if name == "network_mode" and (depth > 0 or item not in ("none", "internal", "declared")):
                raise _unsupported(
                    "a host, container or per-service network mode is never granted; networks are Boundary's"
                )
            _scan(item, depth + 1, budget)
    elif isinstance(value, list | tuple):
        for item in value:
            _scan(item, depth + 1, budget)


def accept_plan(plan: RunPlan | Mapping[str, Any]) -> RunPlan:
    """The validated ``RunPlan`` for ``plan``; see the module docstring for the order of checks.

    An adapter's ``RunPlan`` subclass (for example BM-04's ``HarborRunPlan``) is scanned whole, then
    validated on the BM-00 base fields only: its own declared fields are adapter metadata the
    backend does not use. Anything set on an instance that its class does not declare is refused.
    """
    raw = _raw_fields(plan)
    if not isinstance(raw, Mapping):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "a run plan must be a RunPlan or a mapping")
    _scan(raw, 0, [_MAX_SCAN_ITEMS])
    if isinstance(plan, RunPlan):
        unknown = sorted(set(raw) - set(type(plan).model_fields))
        if unknown:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"unknown run plan fields: {', '.join(unknown)[:200]}")
        raw = {name: raw[name] for name in RunPlan.model_fields if name in raw}
    try:
        validated = RunPlan.model_validate(
            {k: (v.model_dump(mode="python") if isinstance(v, BaseModel) else v) for k, v in raw.items()}
        )
    except ValidationError as exc:
        raise invalid_argument_from(exc, what="run plan") from None
    _check_semantics(validated)
    return validated


# --------------------------------------------------------------------------------------------
# Semantic re-validation
# --------------------------------------------------------------------------------------------
def _relative(path: str, what: str) -> str:
    """A normalized relative POSIX path inside the snapshot; INVALID_ARGUMENT otherwise."""
    if not path or "\x00" in path or "\\" in path or path.startswith("/") or re.match(r"^[A-Za-z]:", path):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"{what} must be a relative POSIX path inside the snapshot")
    normalized = posixpath.normpath(path)
    if normalized == ".." or normalized.startswith("../") or normalized.startswith("/"):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"{what} escapes the snapshot")
    return normalized


def container_path(path: str, what: str = "a container path") -> str:
    """A normalized absolute POSIX path inside a container; INVALID_ARGUMENT otherwise."""
    if not path.startswith("/") or "\x00" in path or "\\" in path or ":" in path:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"{what} must be an absolute POSIX path in the container")
    normalized = posixpath.normpath(path)
    if normalized.startswith("//"):
        normalized = "/" + normalized.lstrip("/")
    return normalized


def _check_semantics(plan: RunPlan) -> None:
    services = set(plan.services)
    for service in plan.services:
        if not SERVICE_RE.fullmatch(service):
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "a service name is not a plain identifier")
    if len(services) != len(plan.services):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "service names must be unique")
    for phase in plan.phases:
        if phase.service not in services:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"phase {phase.name} names an unknown service")
        if phase.user is not None and not USER_RE.fullmatch(phase.user):
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"phase {phase.name} has an invalid user")
        for key, value in phase.env.items():
            if not ENV_KEY_RE.fullmatch(key) or "\x00" in value:
                raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"phase {phase.name} has an invalid environment entry")
        for spec in phase.copy_in:
            _relative(spec.src, "a copy-in source")
            container_path(spec.dest, "a copy-in destination")
        for path in phase.copy_out:
            container_path(path, "a copy-out path")
    if plan.build is not None:
        _relative(plan.build.context, "the build context")
        for ref, what in ((plan.build.dockerfile, "the Dockerfile"), (plan.build.compose_file, "the compose file")):
            if ref is not None:
                _relative(ref, what)
    verify_seen = False
    for phase in plan.phases:
        verify = phase.name == "verify" or phase.name.startswith("verify.")
        if verify_seen and not verify:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "agent phases must come before verification phases")
        verify_seen = verify_seen or verify
    if len(plan.services) > 1 and (plan.build is None or plan.build.compose_file is None):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "a multi-service plan needs a compose file")


@dataclass(frozen=True, slots=True)
class ValidatedRun:
    """A plan accepted for one run, with the limits and network the backend will enforce."""

    plan: RunPlan
    limits: ResourceLimits
    network: Literal["none", "internal"]
    compose: bool
    fidelity_topology: bool = False
    """True only for a single-container plan run under ``RunContext.harness_fidelity`` with
    ``RunOptions(network="internal")``: the harness-fidelity topology (:mod:`.fidelity`)."""


def check_limits(limits: ResourceLimits) -> ResourceLimits:
    """``limits`` if within the backend's hard bounds; INVALID_ARGUMENT otherwise."""
    if limits.memory_mb > MAX_MEMORY_MB or limits.pids > MAX_PIDS:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "the resource limits exceed the backend's bounds")
    if limits.cpus is not None:
        try:
            cpus = Decimal(limits.cpus)
        except InvalidOperation:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "the CPU limit is not a decimal") from None
        if not Decimal(0) < cpus <= MAX_CPUS:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "the CPU limit must be in (0, 64]")
    return limits


def validate_run(plan: RunPlan, options: RunOptions, *, fidelity: bool = False) -> ValidatedRun:
    """Re-validate ``plan`` for this run's ``options``: network policy, limits, compose shape.

    Single containers always run with network ``none``; compose projects with internal-only
    networks. A plan or option asking for anything else (``declared`` egress, internal networking
    for a single container) is UNSUPPORTED_CAPABILITY; it is never silently narrowed.

    ``fidelity`` (``RunContext.harness_fidelity``) changes exactly two things: a compose plan is
    UNSUPPORTED_ENVIRONMENT ("harness-fidelity runs build a single image"), and a single-container
    plan with network ``none`` may be run with ``RunOptions(network="internal")``, as the
    harness-fidelity topology (:mod:`.fidelity`). Without it ``internal`` on a single container is
    refused, as before.
    """
    accepted = accept_plan(plan)
    compose = accepted.build is not None and accepted.build.compose_file is not None
    if accepted.network_mode == "declared":
        raise _unsupported(
            "declared network egress is never granted to a run; reachability is observed only through a "
            "sealed Boundary-owned topology"
        )
    if fidelity and compose:
        raise BoundaryError(ErrorCode.UNSUPPORTED_ENVIRONMENT, "harness-fidelity runs build a single image")
    network: Literal["none", "internal"] = "internal" if compose else "none"
    topology = fidelity and not compose and accepted.network_mode == "none" and options.network == "internal"
    if topology:
        network = "internal"
    elif not compose and (accepted.network_mode != "none" or options.network != "none"):
        raise _unsupported("a single-container run always has network none")
    if compose and options.network != "internal":
        raise _unsupported("a compose run uses internal-only networks")
    limits = check_limits(options.limits)
    return ValidatedRun(accepted, limits, network, compose, fidelity_topology=topology)


# --------------------------------------------------------------------------------------------
# Names, labels and argument vectors
# --------------------------------------------------------------------------------------------
def check_run_id(run_id: object) -> str:
    """``run_id`` if it is a BM-00 ``RunId`` (``run_...``); a typed INVALID_ARGUMENT otherwise (M4)."""
    if not isinstance(run_id, str) or not RUN_ID_RE.fullmatch(run_id):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "a run ID must match ^run_[A-Za-z0-9_.-]{1,96}$")
    return run_id


def project_name(run_id: str, execution: str) -> str:
    """``bnd-<run stem>-<execution token>``: the compose project and the prefix of every name of one run.

    The caller's run ID only makes it readable; the Boundary-generated execution token (96 of its
    128 bits) is what keeps two executions with the same run ID apart (E-R2). At most 53 characters,
    so :func:`container_name`'s 63-character cut never reaches the token.
    """
    check_run_id(run_id)
    if not TOKEN_RE.fullmatch(execution):
        raise BoundaryError(ErrorCode.INTERNAL_ERROR, "an execution token is 32 lowercase hex characters")
    stem = re.sub(r"[^a-z0-9_-]", "-", run_id[4:].lower()).strip("-_")[:24] or "run"
    return f"bnd-{stem}-{execution[:NAME_TOKEN_CHARS]}"


def identity_labels(*, instance: str, execution: str | None) -> dict[str, str]:
    """The reserved identity labels of a Boundary resource (instance, and execution for per-run ones)."""
    labels = {LABEL_INSTANCE: instance}
    if execution is not None:
        labels[LABEL_EXECUTION] = execution
    return labels


def container_name(project: str, service: str) -> str:
    """The container name of ``service`` in ``project`` (validated)."""
    if not NAME_RE.fullmatch(project) or not SERVICE_RE.fullmatch(service):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "invalid project or service name")
    name = f"{project}-{re.sub(r'[^a-z0-9_-]', '-', service.lower())}"[:63]
    if not NAME_RE.fullmatch(name):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "invalid container name")
    return name


def boundary_labels(
    *, audit_id: str, run_id: str, owner: str, extra: Mapping[str, str] | None = None
) -> dict[str, str]:
    """The labels every Boundary resource carries; caller labels never override the reserved three."""
    if not AUDIT_ID_RE.fullmatch(audit_id):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "invalid audit ID for a label")
    check_run_id(run_id)
    if not LABEL_VALUE_RE.fullmatch(owner):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "invalid owner label")
    labels: dict[str, str] = {}
    for key, value in dict(extra or {}).items():
        if key in RESERVED_LABELS:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"the label {key} is reserved for Boundary")
        if not LABEL_KEY_RE.fullmatch(key) or not LABEL_VALUE_RE.fullmatch(value):
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "labels must be ontral.boundary.* keys with plain values")
        labels[key] = value
    labels.update({LABEL_AUDIT: audit_id, LABEL_RUN: run_id, LABEL_OWNER: owner})
    return labels


def label_args(labels: Mapping[str, str]) -> list[str]:
    """``--label KEY=VALUE`` pairs (validated keys and values, sorted)."""
    out: list[str] = []
    for key in sorted(labels):
        value = labels[key]
        if not (key in RESERVED_LABELS or LABEL_KEY_RE.fullmatch(key)) or not LABEL_VALUE_RE.fullmatch(value):
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "invalid label")
        out += ["--label", f"{key}={value}"]
    return out


def limit_args(limits: ResourceLimits) -> list[str]:
    """``--pids-limit``, ``--memory``, an equal ``--memory-swap`` and, when set, ``--cpus``."""
    check_limits(limits)
    args = [
        "--pids-limit",
        str(limits.pids),
        "--memory",
        f"{limits.memory_mb}m",
        "--memory-swap",
        f"{limits.memory_mb}m",
    ]
    if limits.cpus is not None:
        args += ["--cpus", str(Decimal(limits.cpus))]
    return args


def env_args(env: Mapping[str, str]) -> list[str]:
    """``-e KEY=value`` for every entry; never a bare ``-e KEY`` and never ``--env-file`` (E-A4 b)."""
    out: list[str] = []
    for key in sorted(env):
        value: object = env[key]
        if not ENV_KEY_RE.fullmatch(key) or not isinstance(value, str) or "\x00" in value:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "invalid environment entry")
        out += ["-e", f"{key}={value}"]
    return out


def run_container_argv(
    *,
    name: str,
    image_id: str,
    labels: Mapping[str, str],
    limits: ResourceLimits,
    runtime: str | None = None,
) -> list[str]:
    """``docker run --detach`` for one fresh single container with every hardening flag.

    The container runs :data:`KEEPALIVE_COMMAND` (through the image's entrypoint, as compose would)
    so that phases can ``docker exec`` into it.
    """
    if not NAME_RE.fullmatch(name):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "invalid container name")
    if not IMAGE_ID_RE.fullmatch(image_id):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "containers run only from image IDs (sha256:<64 hex>)")
    argv = ["run", "--detach", "--name", name, "--network", "none", *HARDENING_FLAGS, *limit_args(limits)]
    if runtime is not None:
        if not re.fullmatch(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", runtime):
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "invalid runtime name")
        argv += ["--runtime", runtime]
    options = [*argv, *label_args(labels)]
    weakened = forbidden_flags(options)
    if weakened:
        raise BoundaryError(ErrorCode.INTERNAL_ERROR, "refusing a container argv that would weaken the sandbox")
    return [*options, image_id, *KEEPALIVE_COMMAND]


def check_container(container: str) -> str:
    """``container`` if it is a Boundary container name or a docker container ID; INVALID_ARGUMENT otherwise."""
    if not (NAME_RE.fullmatch(container) or CONTAINER_ID_RE.fullmatch(container)):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "invalid container name")
    return container


def exec_argv(
    container: str, argv: Sequence[str], *, env: Mapping[str, str] | None = None, user: str | None = None
) -> list[str]:
    """``docker exec`` of ``argv`` (a vector, never a shell string) in ``container``."""
    check_container(container)
    command: list[object] = list(argv)
    if not command or any(not isinstance(a, str) or "\x00" in a for a in command):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "an exec command is a non-empty vector of strings")
    out = ["exec", *env_args(env or {})]
    if user is not None:
        if not USER_RE.fullmatch(user):
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "invalid user")
        out += ["--user", user]
    return [*out, container, *(str(a) for a in command)]


WEAKENING_FLAGS: Final = frozenset(
    {
        "--privileged",
        "-p",
        "--publish",
        "--publish-all",
        "-P",
        "-v",
        "--volume",
        "--mount",
        "--device",
        "--cap-add",
        "--env-file",
        "--pid",
        "--ipc",
        "--uts",
        "--userns",
        "--volumes-from",
        "--security-opt=seccomp=unconfined",
    }
)


def forbidden_flags(options: Iterable[str]) -> list[str]:
    """Docker options in ``options`` that would weaken the sandbox (a final self-check).

    Pass the option part only (before the image or container name), never a user command.
    """
    bad = []
    for arg in options:
        head = arg.split("=", 1)[0]
        weakening = head in WEAKENING_FLAGS or arg in WEAKENING_FLAGS or "docker.sock" in arg
        if weakening or (head == "--network" and arg not in ("--network", "--network=none")):
            bad.append(arg)
    return bad
