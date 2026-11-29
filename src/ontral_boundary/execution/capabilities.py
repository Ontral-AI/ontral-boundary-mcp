"""Backend capability detection: what the docker backend can do here, never raising, never guessing.

:func:`detect` turns an executable :class:`~.docker_cli.Resolution` and three bounded probe calls
(``docker version``, ``docker info``, ``docker compose version``, all ``--format`` JSON) into a
:class:`CapabilityReport` carrying BM-00's ``BackendCapabilities``. Rules:

* It never raises: every failure becomes ``available = False`` with a distinct ``code`` and reason.
* A present executable is not proof of a usable daemon: ``available`` needs a parsed ``Server``
  section from ``docker version`` (the daemon answered).
* Nothing is guessed. ``version``, ``compose_version``, ``rootless`` and ``runtime`` come only from
  parsed probe output and stay ``None`` (unknown) otherwise; ``observed`` lists what was parsed.
* Linux containers only: a daemon in Windows-container mode is unsupported.
* A configured OCI runtime must appear in the daemon's runtimes, otherwise nothing runs.
* ``sealed_topology`` is true only with an owner-configured, digest-pinned canary image (E-A3).
* ``probe_in_netns`` (BM-05's report only; BM-00's ``BackendCapabilities`` has no such field,
  see OCR-BM05-12) is true only when the backend is available and the owner configured a probe
  image pinned by digest with its provenance, and only when both the services' runtime and the
  daemon's default runtime (the probe's) are kernel-netstack runtimes
  (:data:`KERNEL_NETSTACK_RUNTIMES`); otherwise :data:`PROBE_LIMIT` or the runtime reason says what
  is needed (R1: under gVisor's ``runsc`` the sandbox's network is not in the kernel namespace a
  probe would join, so a probe there would report UNREACHABLE for what it cannot see).
* ``can_commit_state`` is false: BM-05 does not implement state commits.
"""

from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass
from typing import Any, Final, Literal

from ontral_boundary.contracts.ports import BackendCapabilities

from .config import RUNTIME_RE, BackendConfig
from .docker_cli import CliStartError, DockerCliPort, Resolution, docker_config_problem

VERSION_RE: Final = re.compile(r"^v?[0-9][0-9A-Za-z.+_~-]{0,63}$")
_UNREACHABLE_MARKERS: Final = (
    "cannot connect to the docker daemon",
    "error during connect",
    "is the docker daemon running",
    "the system cannot find the file specified",
    "no such file or directory",
    "connection refused",
)
_PERMISSION_MARKERS: Final = ("permission denied", "access is denied")

CapabilityCode = Literal[
    "AVAILABLE",
    "CLI_MISSING",
    "CLI_REFUSED",
    "CLI_START_FAILED",
    "CONFIG_UNUSABLE",
    "DAEMON_UNREACHABLE",
    "DAEMON_PERMISSION_DENIED",
    "DAEMON_UNSUPPORTED",
    "RUNTIME_UNVERIFIED",
    "PROBE_FAILED",
    "BACKEND_CLOSED",
]
CLOSED_REASON: Final = "the backend is closed"
KERNEL_NETSTACK_RUNTIMES: Final = frozenset({"runc", "crun"})
"""OCI runtimes whose containers use the kernel's network namespace, which a ``container:`` probe can join."""
PROBE_LIMIT: Final = (
    "probe-in-netns is UNSUPPORTED: it needs an owner-configured probe_image pinned by digest "
    "(name@sha256:<64 hex>) with probe_provenance, present locally (it is never pulled) and providing "
    "python3 on its PATH; it observes compose runs only (a single-container run has network none)"
)


@dataclass(frozen=True, slots=True)
class CapabilityReport:
    """``capabilities`` (BM-00) plus why, what was observed, and the platform limits."""

    capabilities: BackendCapabilities
    code: CapabilityCode
    reasons: tuple[str, ...]
    lookup: str
    executable_origin: str | None
    compose_version: str | None = None
    server_os: str | None = None
    observed: tuple[str, ...] = ()
    limits: tuple[str, ...] = ()
    probe_in_netns: bool = False
    """Whether ``DockerBackend.probe_in_netns`` is offered (OCR-BM05-5): an available backend with a probe pin
    and kernel-netstack runtimes."""
    default_runtime: str | None = None
    """The daemon's default runtime as parsed from ``docker info`` (the runtime the probe and canary run under)."""

    @property
    def available(self) -> bool:
        return self.capabilities.available


def _unavailable(
    code: CapabilityCode, reason: str, resolution: Resolution, *, limits: tuple[str, ...] = ()
) -> CapabilityReport:
    caps = BackendCapabilities(
        available=False,
        reason=reason,
        name="docker",
        version=None,
        compose=False,
        rootless=None,
        runtime=None,
        can_commit_state=False,
        sealed_topology=False,
    )
    origin = resolution.executable.origin if resolution.executable else None
    return CapabilityReport(caps, code, (reason,), resolution.lookup, origin, limits=limits)


def closed_report(resolution: Resolution) -> CapabilityReport:
    """A closed backend's report (E-R3): unavailable, ``BACKEND_CLOSED``, and nothing probed."""
    return _unavailable("BACKEND_CLOSED", CLOSED_REASON, resolution)


def _json(text: str) -> Any:
    try:
        return json.loads(text)
    except ValueError:
        return None


def _version(value: Any) -> str | None:
    return value if isinstance(value, str) and VERSION_RE.fullmatch(value) else None


def _platform_limits() -> tuple[str, ...]:
    limits = ["state commits are not implemented (can_commit_state is false)"]
    if sys.platform != "linux":
        limits.append(
            "Docker on this host runs Linux containers inside a VM; isolation results here are best-effort "
            "and UNVERIFIED unless a DOCKER-profile job runs on this platform"
        )
    return tuple(limits)


def _daemon_failure(stderr: str) -> tuple[CapabilityCode, str]:
    lowered = stderr.casefold()
    if any(marker in lowered for marker in _PERMISSION_MARKERS):
        return "DAEMON_PERMISSION_DENIED", "the docker CLI is present but access to the daemon was denied"
    if any(marker in lowered for marker in _UNREACHABLE_MARKERS):
        return "DAEMON_UNREACHABLE", "the docker CLI is present but the daemon is not reachable"
    return "DAEMON_UNREACHABLE", "the docker CLI is present but the daemon did not answer (no server section)"


def detect(resolution: Resolution, cli: DockerCliPort | None, config: BackendConfig) -> CapabilityReport:
    """The capability report for ``resolution``; never raises (see the module docstring)."""
    try:
        return _detect(resolution, cli, config)
    except Exception:  # noqa: BLE001 - capabilities() never raises; the failure is reported instead
        return _unavailable("PROBE_FAILED", "capability detection failed unexpectedly", resolution)


def _detect(resolution: Resolution, cli: DockerCliPort | None, config: BackendConfig) -> CapabilityReport:
    if resolution.executable is None or cli is None:
        code: CapabilityCode = "CLI_REFUSED" if resolution.refused else "CLI_MISSING"
        return _unavailable(code, f"docker CLI missing: {resolution.reason or 'not configured'}", resolution)
    problem = docker_config_problem(config.docker_config_dir, executable=resolution.executable)
    if problem is not None:
        return _unavailable("CONFIG_UNUSABLE", problem, resolution)
    timeout = config.probe_timeout_s
    try:
        version = cli.run(["version", "--format", "{{json .}}"], timeout_s=timeout)
    except CliStartError as exc:
        return _unavailable("CLI_START_FAILED", exc.reason, resolution)
    if version.timed_out:
        return _unavailable("DAEMON_UNREACHABLE", f"docker version did not answer within {timeout:g} s", resolution)
    data = _json(version.stdout_text())
    server = data.get("Server") if isinstance(data, dict) else None
    if not version.ok or not isinstance(server, dict):
        code, reason = _daemon_failure(version.stderr_text())
        return _unavailable(code, reason, resolution)
    observed = ["daemon answered"]
    server_os = server.get("Os") if isinstance(server.get("Os"), str) else None
    if server_os != "linux":
        return _unavailable(
            "DAEMON_UNSUPPORTED",
            f"the daemon runs {server_os or 'unknown'} containers; Boundary needs Linux containers",
            resolution,
        )
    engine_version = _version(server.get("Version"))
    if engine_version:
        observed.append("version")
    rootless, runtimes, default_runtime = _info(cli, timeout)
    if rootless is not None:
        observed.append("rootless")
    runtime = default_runtime if default_runtime and RUNTIME_RE.fullmatch(default_runtime) else None
    if config.runtime is not None:
        if runtimes is None or config.runtime not in runtimes:
            return _unavailable(
                "RUNTIME_UNVERIFIED",
                f"the configured runtime {config.runtime} is not among the daemon's runtimes (or they are unknown)",
                resolution,
            )
        runtime = config.runtime
    if runtime is not None:
        observed.append("runtime")
    compose_version = _compose(cli, timeout)
    limits = list(_platform_limits())
    if compose_version is None:
        limits.append("the docker compose plugin is missing or unusable: compose runs are UNSUPPORTED")
    else:
        observed.append("compose_version")
    if config.canary_image is None:
        limits.append("no owner-configured canary image: a sealed outside network is UNSUPPORTED (E-A3)")
    default = default_runtime if default_runtime and RUNTIME_RE.fullmatch(default_runtime) else None
    probe_in_netns = config.probe_image is not None and config.probe_provenance is not None
    if not probe_in_netns:
        limits.append(PROBE_LIMIT)
    else:
        problem = probe_runtime_problem(service_runtime=runtime, probe_runtime=default)
        if problem is not None:
            probe_in_netns = False
            limits.append(f"probe-in-netns is UNSUPPORTED: {problem}")
    caps = BackendCapabilities(
        available=True,
        reason=None,
        name="docker",
        version=engine_version,
        compose=compose_version is not None,
        rootless=rootless,
        runtime=runtime,
        can_commit_state=False,
        sealed_topology=config.canary_image is not None,
    )
    origin = resolution.executable.origin
    return CapabilityReport(
        caps,
        "AVAILABLE",
        (),
        resolution.lookup,
        origin,
        compose_version=compose_version,
        server_os=server_os,
        observed=tuple(observed),
        limits=tuple(limits),
        probe_in_netns=probe_in_netns,
        default_runtime=default,
    )


def probe_runtime_problem(*, service_runtime: str | None, probe_runtime: str | None) -> str | None:
    """Why a ``container:`` probe cannot observe under these runtimes, or ``None`` (both kernel-netstack).

    ``service_runtime`` is the runtime of the container whose namespace is joined (observed from its
    inspect when known, else configured, else the daemon default); ``probe_runtime`` is the daemon
    default, which the probe runs under (it passes no ``--runtime``). Unknown is never assumed safe.
    """
    allowed = ", ".join(sorted(KERNEL_NETSTACK_RUNTIMES))
    roles = (("the target container's runtime", service_runtime), ("the daemon's default runtime", probe_runtime))
    for role, name in roles:
        if name is None:
            return f"{role} is unknown; probe-in-netns runs only under a kernel-netstack runtime ({allowed})"
        if name not in KERNEL_NETSTACK_RUNTIMES:
            return (
                f"{role} is {name[:64]}, not a kernel-netstack runtime ({allowed}): a probe joining its network "
                "namespace would not see that sandbox's network"
            )
    return None


def _info(cli: DockerCliPort, timeout: float) -> tuple[bool | None, frozenset[str] | None, str | None]:
    """``(rootless, runtimes, default runtime)`` from ``docker info``; ``None`` for what was not parsed."""
    try:
        info = cli.run(["info", "--format", "{{json .}}"], timeout_s=timeout)
    except CliStartError:
        return None, None, None
    data = _json(info.stdout_text()) if info.ok else None
    if not isinstance(data, dict):
        return None, None, None
    options = data.get("SecurityOptions")
    rootless: bool | None = None
    if isinstance(options, list) and all(isinstance(o, str) for o in options):
        rootless = any("name=rootless" in o for o in options)
    raw_runtimes = data.get("Runtimes")
    runtimes = frozenset(k for k in raw_runtimes if isinstance(k, str)) if isinstance(raw_runtimes, dict) else None
    default = data.get("DefaultRuntime")
    return rootless, runtimes, default if isinstance(default, str) else None


def _compose(cli: DockerCliPort, timeout: float) -> str | None:
    """The compose plugin version from ``docker compose version --format json``, or ``None``."""
    try:
        result = cli.run(["compose", "version", "--format", "json"], timeout_s=timeout)
    except CliStartError:
        return None
    data = _json(result.stdout_text()) if result.ok else None
    return _version(data.get("version")) if isinstance(data, dict) else None


def compose_supports_reset(compose_version: str | None) -> bool:
    """True only when a parsed compose version is at least 2.24 (``!reset``/``!override`` tags)."""
    if compose_version is None:
        return False
    match = re.match(r"^v?(\d+)\.(\d+)", compose_version)
    if match is None:
        return False
    major, minor = int(match.group(1)), int(match.group(2))
    return (major, minor) >= (2, 24)
