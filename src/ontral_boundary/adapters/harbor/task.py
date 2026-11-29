"""``task.toml`` parsing and field mapping against Harbor v0.24.0's ``TaskConfig``.

:func:`parse_task_toml` takes text the caller has already read through BM-01's bounded reader.
It parses it with stdlib ``tomllib`` (``parse_float=Decimal``, so no binary float ever enters a
record) and maps every field the baseline defines. It never raises on bad content. Instead:

* a value the baseline would reject (a TOML syntax error, a value outside an enum, a malformed
  ``[task].name``, ``allowed_hosts`` without ``allowlist`` ...) becomes a :class:`Defect` with its
  location, so plans refuse the task;
* a value whose meaning Boundary does not reproduce (pydantic's lax coercion of a string to a
  number, an infinite timeout ...) also becomes a defect, never a guess;
* a key outside the baseline's models (which ignore unknown keys) becomes a known unknown named
  ``task.toml:[table].key``;
* deprecated fields are migrated exactly as the baseline does and reported as observations.

Sources (``src/harbor/`` at the tag): ``models/task/config.py`` and
``models/task/step_name.py``; line references are in ``upstream_verification.md``.
"""

from __future__ import annotations

import ipaddress
import re
import tomllib
import unicodedata
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Any, Final

from ..base import log_event, masked_clip, masked_display
from . import baseline as hb
from .description import Defect

LOC: Final = hb.CONFIG_FILE
_STEP_INVALID: Final = re.compile(r'[<>:"/\\|?*\x00-\x1f\x7f]')
_STEP_DEVICE: Final = re.compile(r"(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9\u00b9\u00b2\u00b3])", re.I)
_TOML_POSITION: Final = re.compile(r"\(at line (\d+), column (\d+)\)")

ROOT_KEYS: Final = frozenset(
    {
        "schema_version",
        "version",
        "task",
        "metadata",
        "verifier",
        "agent",
        "environment",
        "solution",
        "source",
        "multi_step_reward_strategy",
        "steps",
        "artifacts",
    }
)
TASK_KEYS: Final = frozenset({"name", "version", "description", "authors", "keywords"})
AUTHOR_KEYS: Final = frozenset({"name", "email"})
PHASE_NET_KEYS: Final = frozenset({"network_mode", "allowed_hosts"})
AGENT_KEYS: Final = frozenset({"timeout_sec", "user"}) | PHASE_NET_KEYS
VERIFIER_KEYS: Final = frozenset({"timeout_sec", "env", "user", "environment_mode", "environment", "collect"}) | (
    PHASE_NET_KEYS
)
COLLECT_KEYS: Final = frozenset({"command", "service", "timeout_sec", "user"})
ENVIRONMENT_KEYS: Final = frozenset(
    {
        "build_timeout_sec",
        "docker_image",
        "os",
        "cpus",
        "memory_mb",
        "storage_mb",
        "gpus",
        "gpu_types",
        "tpu",
        "mcp_servers",
        "env",
        "skills_dir",
        "healthcheck",
        "workdir",
        "network_mode",
        "allowed_hosts",
        "allow_internet",
        "memory",
        "storage",
    }
)
TPU_KEYS: Final = frozenset({"type", "topology"})
MCP_KEYS: Final = frozenset({"name", "transport", "url", "command", "args"})
HEALTHCHECK_KEYS: Final = frozenset(
    {"command", "interval_sec", "timeout_sec", "start_period_sec", "start_interval_sec", "retries"}
)
SOLUTION_KEYS: Final = frozenset({"env"})
STEP_KEYS: Final = frozenset({"name", "agent", "verifier", "min_reward", "healthcheck", "artifacts"})
ARTIFACT_KEYS: Final = frozenset({"source", "destination", "exclude", "service"})
_NOT_REPRODUCED: Final = "Boundary does not reproduce pydantic's lax coercion for it"


@dataclass(frozen=True, slots=True)
class PhaseSpec:
    """``[agent]`` or ``[verifier]`` common fields (``timeout`` in seconds; ``None`` means unset)."""

    timeout: Decimal | None = None
    user: str | None = None
    network_mode: str | None = None
    allowed_hosts: tuple[str, ...] | None = None


@dataclass(frozen=True, slots=True)
class EnvironmentSpec:
    """``[environment]`` (or ``[verifier.environment]``) after the baseline's legacy migration."""

    build_timeout: Decimal = Decimal(hb.DEFAULT_BUILD_TIMEOUT_SEC)
    docker_image: str | None = None
    os: str = hb.DEFAULT_OS
    os_explicit: bool = False
    cpus: int | None = None
    memory_mb: int | None = None
    storage_mb: int | None = None
    gpus: int | None = None
    gpu_types: tuple[str, ...] | None = None
    tpu: str | None = None
    mcp_servers: int = 0
    env: dict[str, str] = field(default_factory=dict)
    skills_dir: str | None = None
    healthcheck: bool = False
    workdir: str | None = None
    network_mode: str = hb.DEFAULT_NETWORK_MODE
    network_source: str = "Harbor default (public)"
    allowed_hosts: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class VerifierSpec:
    phase: PhaseSpec = PhaseSpec(timeout=Decimal(hb.DEFAULT_VERIFIER_TIMEOUT_SEC))
    env: dict[str, str] = field(default_factory=dict)
    mode: str | None = None
    environment: EnvironmentSpec | None = None
    collect: int = 0

    def resolved_mode(self) -> str | None:
        """``verifier_mode._resolve_mode``: explicit mode, else separate if an environment is set."""
        if self.mode is not None:
            return self.mode
        return "separate" if self.environment is not None else None


@dataclass(frozen=True, slots=True)
class StepSpec:
    name: str
    agent: PhaseSpec
    verifier: VerifierSpec
    min_reward: Decimal | dict[str, Decimal] | None
    healthcheck: bool
    artifacts: int


@dataclass(frozen=True, slots=True)
class Artifact:
    source: str
    service: str | None


@dataclass(slots=True)
class TaskToml:
    """The mapped ``task.toml``: values (baseline defaults where absent) plus what went wrong."""

    syntax_ok: bool = True
    defects: list[Defect] = field(default_factory=list)
    unknown_keys: list[str] = field(default_factory=list)
    deprecations: list[tuple[str, str]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    schema_version: str = hb.TASK_SCHEMA_VERSION
    task_name: str | None = None
    rejected_task_name: str | None = None
    agent: PhaseSpec = PhaseSpec()
    verifier: VerifierSpec = VerifierSpec()
    environment: EnvironmentSpec = EnvironmentSpec()
    solution_env: dict[str, str] = field(default_factory=dict)
    source: str | None = None
    strategy: str | None = None
    steps: list[StepSpec] | None = None
    artifacts: list[Artifact] = field(default_factory=list)

    @property
    def verifier_mode(self) -> str:
        """``resolve_task_verifier_mode``: explicit or implied mode, default shared."""
        return self.verifier.resolved_mode() or hb.DEFAULT_VERIFIER_MODE


class _Reader:
    """Typed access to TOML tables that records defects and unknown keys by location."""

    def __init__(self, out: TaskToml) -> None:
        self.out = out

    def defect(self, loc: str, problem: str) -> None:
        self.out.defects.append(Defect(location=masked_clip(loc, 1024), problem=masked_clip(problem, 280)))

    def check_keys(self, table: dict[str, Any], loc: str, known: frozenset[str], *, tables: bool) -> None:
        for key, value in table.items():
            if key in known:
                continue
            name = masked_display(key, 80)
            where = f"{LOC}:[{name}]" if tables and isinstance(value, dict) else _join(loc, name)
            self.out.unknown_keys.append(where)
            log_event("adapter.unknown_field", location=where)

    def table(self, parent: dict[str, Any], key: str, loc: str) -> dict[str, Any] | None:
        value = parent.get(key)
        if value is None:
            return None
        if not isinstance(value, dict):
            self.defect(loc, "expected a table")
            return None
        return value

    def string(self, table: dict[str, Any], key: str, loc: str, *, required: bool = False) -> str | None:
        if key not in table:
            if required:
                self.defect(loc, "required field is missing")
            return None
        value = table[key]
        if not isinstance(value, str):
            self.defect(loc, f"expected a string, found {_kind(value)}")
            return None
        return value

    def number(self, table: dict[str, Any], key: str, loc: str) -> Decimal | None:
        """A float field: TOML integer or float; a string or boolean is not coerced."""
        if key not in table:
            return None
        value = table[key]
        if isinstance(value, bool) or not isinstance(value, (int, Decimal)):
            self.defect(loc, f"expected a number, found {_kind(value)} ({_NOT_REPRODUCED})")
            return None
        number = Decimal(value) if isinstance(value, int) else value
        if not number.is_finite():
            self.defect(loc, "non-finite number: the baseline accepts it; Boundary does not reproduce it")
            return None
        return number

    def integer(self, table: dict[str, Any], key: str, loc: str) -> int | None:
        """An int field: TOML integer, or a float with no fractional part (as pydantic accepts)."""
        number = self.number(table, key, loc)
        if number is None:
            return None
        if number != number.to_integral_value():
            self.defect(loc, "expected an integer, found a number with a fractional part")
            return None
        return int(number)

    def boolean(self, table: dict[str, Any], key: str, loc: str) -> bool | None:
        if key not in table:
            return None
        value = table[key]
        if not isinstance(value, bool):
            self.defect(loc, f"expected a boolean, found {_kind(value)} ({_NOT_REPRODUCED})")
            return None
        return value

    def choice(
        self, table: dict[str, Any], key: str, loc: str, values: tuple[str, ...], *, lower: bool = False
    ) -> str | None:
        value = self.string(table, key, loc)
        if value is None:
            return None
        candidate = value.lower() if lower else value
        if candidate not in values:
            self.defect(loc, f"{masked_display(value, 40)!r} is outside the baseline enum ({', '.join(values)})")
            return None
        return candidate

    def str_map(self, table: dict[str, Any], key: str, loc: str) -> dict[str, str] | None:
        value = table.get(key)
        if value is None:
            return None
        if not isinstance(value, dict) or not all(isinstance(v, str) for v in value.values()):
            self.defect(loc, "expected a table of strings")
            return None
        return dict(value)

    def str_list(self, table: dict[str, Any], key: str, loc: str) -> list[str] | None:
        value = table.get(key)
        if value is None:
            return None
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            self.defect(loc, "expected an array of strings")
            return None
        return list(value)

    def user(self, table: dict[str, Any], key: str, loc: str) -> str | None:
        if key not in table:
            return None
        value = table[key]
        if isinstance(value, bool) or not isinstance(value, (str, int)):
            self.defect(loc, f"expected a user name or UID, found {_kind(value)}")
            return None
        text = str(value)
        if not text or len(text) > 64 or any(unicodedata.category(c).startswith("C") for c in text):
            self.defect(loc, "user is empty, longer than 64 characters or contains control characters")
            return None
        return text


def parse_task_toml(text: str) -> TaskToml:
    """Map ``text`` (the content of ``task.toml``) onto the baseline's ``TaskConfig``.

    Never raises for bad content: syntax errors, rejected values and values Boundary does not
    reproduce are returned as ``defects``; unknown keys as ``unknown_keys``. The caller reads
    the file through BM-01's bounded reader (size limit, no-follow open) first.
    """
    out = TaskToml()
    try:
        data = tomllib.loads(text, parse_float=Decimal)
    except tomllib.TOMLDecodeError as exc:
        out.syntax_ok = False
        match = _TOML_POSITION.search(str(exc))
        where = f"{LOC}:line {match.group(1)}, column {match.group(2)}" if match else LOC
        out.defects.append(Defect(location=where, problem="TOML syntax error; the baseline cannot load this task"))
        return out
    except (RecursionError, InvalidOperation):
        out.syntax_ok = False
        out.defects.append(Defect(location=LOC, problem="TOML is nested too deeply or has an unreadable number"))
        return out
    _map(_Reader(out), data)
    return out


def _map(r: _Reader, data: dict[str, Any]) -> None:
    out = r.out
    if "version" in data:  # TaskConfig.handle_version_rename: setdefault, then pop
        legacy = data.pop("version")
        data.setdefault("schema_version", legacy)
    r.check_keys(data, LOC, ROOT_KEYS, tables=True)
    schema = r.string(data, "schema_version", f"{LOC}:schema_version")
    if schema is not None:
        out.schema_version = schema
        if schema != hb.TASK_SCHEMA_VERSION:
            out.notes.append(
                f"{LOC}:schema_version: {masked_display(schema, 20)!r} differs from the baseline's "
                f"{hb.TASK_SCHEMA_VERSION}; "
                "fields are interpreted with the 1.4 model"
            )
    _map_task(r, data)
    if "metadata" in data and not isinstance(data["metadata"], dict):
        r.defect(f"{LOC}:[metadata]", "expected a table")
    out.environment = _map_environment(r, data, "environment")
    out.agent = _map_phase(r, data, "agent", AGENT_KEYS, default_timeout=None)
    out.verifier = _map_verifier(r, data, "verifier")
    solution = r.table(data, "solution", f"{LOC}:[solution]")
    if solution is not None:
        r.check_keys(solution, f"{LOC}:[solution]", SOLUTION_KEYS, tables=False)
        out.solution_env = r.str_map(solution, "env", f"{LOC}:[solution].env") or {}
    out.source = r.string(data, "source", f"{LOC}:source")
    out.strategy = r.choice(
        data, "multi_step_reward_strategy", f"{LOC}:multi_step_reward_strategy", hb.MULTI_STEP_STRATEGIES
    )
    out.steps = _map_steps(r, data)
    out.artifacts = _map_artifacts(r, data.get("artifacts"), f"{LOC}:artifacts")


def _map_task(r: _Reader, data: dict[str, Any]) -> None:
    table = r.table(data, "task", f"{LOC}:[task]")
    if table is None:
        return
    loc = f"{LOC}:[task]"
    r.check_keys(table, loc, TASK_KEYS, tables=False)
    name = r.string(table, "name", f"{loc}.name", required=True)
    if name is not None:
        if hb.ORG_NAME_PATTERN.fullmatch(name) is None or ".." in name:
            r.defect(
                f"{loc}.name",
                "not in the baseline's org/name format (letters, digits, '.', '_', '-'), so the "
                "baseline rejects this task.toml",
            )
            r.out.rejected_task_name = masked_display(name, 128)
        else:
            r.out.task_name = name
    version = r.string(table, "version", f"{loc}.version")
    if version is not None and not version:
        r.defect(f"{loc}.version", "must not be empty")
    r.string(table, "description", f"{loc}.description")
    r.str_list(table, "keywords", f"{loc}.keywords")
    authors = table.get("authors")
    if authors is not None:
        if not isinstance(authors, list):
            r.defect(f"{loc}.authors", "expected an array of tables")
        else:
            for i, author in enumerate(authors):
                aloc = f"{loc}.authors[{i}]"
                if not isinstance(author, dict):
                    r.defect(aloc, "expected a table")
                    continue
                r.check_keys(author, aloc, AUTHOR_KEYS, tables=False)
                r.string(author, "name", f"{aloc}.name", required=True)
                r.string(author, "email", f"{aloc}.email")


def _map_phase(
    r: _Reader,
    parent: dict[str, Any],
    key: str,
    known: frozenset[str],
    *,
    default_timeout: Decimal | None,
    loc: str | None = None,
) -> PhaseSpec:
    where = loc or f"{LOC}:[{key}]"
    table = r.table(parent, key, where)
    if table is None:
        return PhaseSpec(timeout=default_timeout)
    r.check_keys(table, where, known, tables=False)
    timeout = r.number(table, "timeout_sec", f"{where}.timeout_sec")
    if timeout is not None and timeout <= 0:
        r.defect(f"{where}.timeout_sec", "must be positive for Boundary to plan it")
        timeout = None
    mode = r.choice(table, "network_mode", f"{where}.network_mode", hb.NETWORK_MODES)
    hosts = _hosts(r, table, f"{where}.allowed_hosts")
    if (mode is None and hosts is not None and "network_mode" not in table) or (
        mode is not None and mode != "allowlist" and hosts
    ):
        r.defect(f"{where}.allowed_hosts", "allowed_hosts is only valid when network_mode='allowlist'")
    return PhaseSpec(
        timeout=timeout if "timeout_sec" in table else default_timeout,
        user=r.user(table, "user", f"{where}.user"),
        network_mode=mode,
        allowed_hosts=tuple(hosts) if hosts is not None else None,
    )


def _map_verifier(r: _Reader, parent: dict[str, Any], key: str, loc: str | None = None) -> VerifierSpec:
    where = loc or f"{LOC}:[{key}]"
    # _map_phase reports a non-table value once; here it simply yields the defaults.
    phase = _map_phase(
        r, parent, key, VERIFIER_KEYS, default_timeout=Decimal(hb.DEFAULT_VERIFIER_TIMEOUT_SEC), loc=where
    )
    raw = parent.get(key)
    table = raw if isinstance(raw, dict) else None
    if table is None:
        return VerifierSpec(phase=phase)
    mode = r.choice(table, "environment_mode", f"{where}.environment_mode", hb.VERIFIER_MODES)
    environment = None
    if "environment" in table:
        env_loc = f"{where[:-1]}.environment]" if where.endswith("]") and loc is None else f"{where}.environment"
        environment = _map_environment(r, table, "environment", loc=env_loc)
    if mode == "shared" and environment is not None:
        r.defect(f"{where}.environment_mode", "environment_mode='shared' is incompatible with [verifier.environment]")
    collect = table.get("collect")
    count = 0
    if collect is not None:
        if not isinstance(collect, list):
            r.defect(f"{where}.collect", "expected an array of tables")
        else:
            for i, hook in enumerate(collect):
                hloc = f"{where}.collect[{i}]"
                if not isinstance(hook, dict):
                    r.defect(hloc, "expected a table")
                    continue
                r.check_keys(hook, hloc, COLLECT_KEYS, tables=False)
                r.string(hook, "command", f"{hloc}.command", required=True)
                service = r.string(hook, "service", f"{hloc}.service")
                if service is not None and hb.COMPOSE_SERVICE_PATTERN.fullmatch(service.strip()) is None:
                    r.defect(f"{hloc}.service", "not a valid Docker Compose service name")
                r.number(hook, "timeout_sec", f"{hloc}.timeout_sec")
                r.user(hook, "user", f"{hloc}.user")
                count += 1
    return VerifierSpec(
        phase=phase,
        env=r.str_map(table, "env", f"{where}.env") or {},
        mode=mode,
        environment=environment,
        collect=count,
    )


def _map_environment(r: _Reader, parent: dict[str, Any], key: str, loc: str | None = None) -> EnvironmentSpec:
    where = loc or f"{LOC}:[{key}]"
    table = r.table(parent, key, where)
    if table is None:
        return EnvironmentSpec()
    r.check_keys(table, where, ENVIRONMENT_KEYS, tables=False)
    memory_mb = r.integer(table, "memory_mb", f"{where}.memory_mb")
    storage_mb = r.integer(table, "storage_mb", f"{where}.storage_mb")
    memory_mb = _legacy_size(r, table, "memory", "memory_mb", current=memory_mb, where=where)
    storage_mb = _legacy_size(r, table, "storage", "storage_mb", current=storage_mb, where=where)
    build_timeout = r.number(table, "build_timeout_sec", f"{where}.build_timeout_sec")
    if build_timeout is not None and build_timeout <= 0:
        r.defect(f"{where}.build_timeout_sec", "must be positive for Boundary to plan it")
        build_timeout = None
    os_value = r.choice(table, "os", f"{where}.os", hb.OS_VALUES, lower=True)
    cpus = r.integer(table, "cpus", f"{where}.cpus")
    if cpus is not None and cpus <= 0:
        r.defect(f"{where}.cpus", "must be positive for Boundary to plan it")
    for name, value in (("memory_mb", memory_mb), ("storage_mb", storage_mb)):
        if value is not None and value <= 0:
            r.defect(f"{where}.{name}", "must be positive for Boundary to plan it")
    gpus = r.integer(table, "gpus", f"{where}.gpus")
    gpu_types = r.str_list(table, "gpu_types", f"{where}.gpu_types")
    tpu = _map_tpu(r, table, f"{where}.tpu")
    mcp = _map_mcp(r, table, f"{where}.mcp_servers")
    healthcheck = _map_healthcheck(r, table, f"{where}.healthcheck")
    mode, source, hosts = _baseline_network(r, table, where)
    return EnvironmentSpec(
        build_timeout=build_timeout or Decimal(hb.DEFAULT_BUILD_TIMEOUT_SEC),
        docker_image=r.string(table, "docker_image", f"{where}.docker_image") or None,
        os=os_value or hb.DEFAULT_OS,
        os_explicit="os" in table,
        cpus=cpus,
        memory_mb=memory_mb,
        storage_mb=storage_mb,
        gpus=gpus,
        gpu_types=tuple(gpu_types) if gpu_types is not None else None,
        tpu=tpu,
        mcp_servers=mcp,
        env=r.str_map(table, "env", f"{where}.env") or {},
        skills_dir=r.string(table, "skills_dir", f"{where}.skills_dir"),
        healthcheck=healthcheck,
        workdir=r.string(table, "workdir", f"{where}.workdir"),
        network_mode=mode,
        network_source=source,
        allowed_hosts=hosts,
    )


def _baseline_network(r: _Reader, table: dict[str, Any], where: str) -> tuple[str, str, tuple[str, ...]]:
    """``BaselineNetworkPolicyConfig`` plus ``TaskConfig._apply_legacy_allow_internet``."""
    explicit = r.choice(table, "network_mode", f"{where}.network_mode", hb.NETWORK_MODES)
    hosts = _hosts(r, table, f"{where}.allowed_hosts")
    allow_internet = r.boolean(table, "allow_internet", f"{where}.allow_internet")
    mode = explicit if explicit is not None else hb.DEFAULT_NETWORK_MODE
    source = f"{where}.network_mode" if "network_mode" in table else "Harbor default (public)"
    if allow_internet is not None:
        if "network_mode" in table or hosts is not None:
            r.out.deprecations.append(
                (f"{where}.allow_internet", "deprecated field; ignored because network_mode or allowed_hosts is set")
            )
        else:
            mode = "public" if allow_internet else "no-network"
            source = f"{where}.allow_internet (deprecated)"
            r.out.deprecations.append(
                (f"{where}.allow_internet", f"deprecated field; mapped to network_mode = {mode!r} as the baseline does")
            )
    if mode != "allowlist" and hosts:
        r.defect(f"{where}.allowed_hosts", "allowed_hosts is only valid when network_mode='allowlist'")
    return mode, source, tuple(hosts or ())


def _legacy_size(
    r: _Reader, table: dict[str, Any], legacy: str, modern: str, *, current: int | None, where: str
) -> int | None:
    """``EnvironmentConfig._migrate_legacy_resource_fields`` for ``memory`` / ``storage``."""
    if legacy not in table:
        return current
    value = table[legacy]
    loc = f"{where}.{legacy}"
    if not isinstance(value, str):
        r.out.deprecations.append((loc, "deprecated field; not a size string, so the baseline drops it"))
        return current
    try:
        size = _parse_size_to_mb(value)
    except (ValueError, OverflowError):
        r.defect(loc, "invalid size string (the baseline expects a form like '1G' or '512M')")
        return current
    if current is not None and current != size:
        r.defect(loc, f"conflicts with {modern} = {current} ({size} MB)")
        return current
    r.out.deprecations.append((loc, f"deprecated field; mapped to {modern} = {size} as the baseline does"))
    return size


def _parse_size_to_mb(text: str) -> int:
    """``EnvironmentConfig._parse_size_to_mb``: ``int(float(n) * 1024)`` for G, ``int(float(n))`` for M,
    ``int(float(n) / 1024)`` for K. Raises ``ValueError`` (or ``OverflowError`` for ``inf``)."""
    size = text.strip().upper()
    if not size or size[-1] not in "GMK":
        raise ValueError(text)
    number = float(size[:-1])
    if size[-1] == "G":
        return int(number * 1024)
    if size[-1] == "M":
        return int(number)
    return int(number / 1024)


def _map_tpu(r: _Reader, table: dict[str, Any], loc: str) -> str | None:
    tpu = r.table(table, "tpu", loc)
    if tpu is None:
        return None
    r.check_keys(tpu, loc, TPU_KEYS, tables=False)
    kind = r.string(tpu, "type", f"{loc}.type", required=True)
    topology = r.string(tpu, "topology", f"{loc}.topology", required=True)
    if kind is not None and not kind:
        r.defect(f"{loc}.type", "must not be empty")
    if topology is not None and hb.TPU_TOPOLOGY_PATTERN.fullmatch(topology.strip()) is None:
        r.defect(f"{loc}.topology", "invalid TPU topology (expected NxM or NxMxK)")
    return f"{masked_display(kind or '?', 40)} {masked_display((topology or '?').strip(), 40)}"


def _map_mcp(r: _Reader, table: dict[str, Any], loc: str) -> int:
    servers = table.get("mcp_servers")
    if servers is None:
        return 0
    if not isinstance(servers, list):
        r.defect(loc, "expected an array of tables")
        return 0
    for i, server in enumerate(servers):
        sloc = f"{loc}[{i}]"
        if not isinstance(server, dict):
            r.defect(sloc, "expected a table")
            continue
        r.check_keys(server, sloc, MCP_KEYS, tables=False)
        r.string(server, "name", f"{sloc}.name", required=True)
        transport = server.get("transport", "sse")
        if transport == "http":
            transport = "streamable-http"
        if transport not in hb.MCP_TRANSPORTS:
            r.defect(f"{sloc}.transport", "outside the baseline enum (stdio, sse, streamable-http)")
            continue
        url = r.string(server, "url", f"{sloc}.url")
        command = r.string(server, "command", f"{sloc}.command")
        r.str_list(server, "args", f"{sloc}.args")
        if transport in ("sse", "streamable-http") and not url:
            r.defect(f"{sloc}.url", f"required for transport {transport!r}")
        if transport == "stdio" and not command:
            r.defect(f"{sloc}.command", "required for transport 'stdio'")
    return len(servers)


def _map_healthcheck(r: _Reader, table: dict[str, Any], loc: str) -> bool:
    check = r.table(table, "healthcheck", loc)
    if check is None:
        return False
    r.check_keys(check, loc, HEALTHCHECK_KEYS, tables=False)
    r.string(check, "command", f"{loc}.command", required=True)
    for name in ("interval_sec", "timeout_sec", "start_period_sec", "start_interval_sec"):
        r.number(check, name, f"{loc}.{name}")
    r.integer(check, "retries", f"{loc}.retries")
    return True


def _map_steps(r: _Reader, data: dict[str, Any]) -> list[StepSpec] | None:
    steps = data.get("steps")
    if steps is None:
        return None
    loc = f"{LOC}:[[steps]]"
    if not isinstance(steps, list):
        r.defect(loc, "expected an array of tables")
        return None
    out: list[StepSpec] = []
    seen: set[str] = set()
    for i, step in enumerate(steps):
        sloc = f"{loc}[{i}]"
        if not isinstance(step, dict):
            r.defect(sloc, "expected a table")
            continue
        r.check_keys(step, sloc, STEP_KEYS, tables=False)
        name = r.string(step, "name", f"{sloc}.name", required=True)
        if name is None:
            continue
        problem = _step_name_problem(name)
        if problem is not None:
            r.defect(f"{sloc}.name", problem)
            continue
        key = unicodedata.normalize("NFC", name).casefold()
        if key in seen:
            r.defect(f"{sloc}.name", "step names must be unique, including case and Unicode normalization variants")
            continue
        seen.add(key)
        agent = _map_phase(r, step, "agent", AGENT_KEYS, default_timeout=None, loc=f"{sloc}.agent")
        verifier = _map_verifier(r, step, "verifier", loc=f"{sloc}.verifier")
        out.append(
            StepSpec(
                name=name,
                agent=agent,
                verifier=verifier,
                min_reward=_min_reward(r, step, f"{sloc}.min_reward"),
                healthcheck=_map_healthcheck(r, step, f"{sloc}.healthcheck"),
                artifacts=len(_map_artifacts(r, step.get("artifacts"), f"{sloc}.artifacts")),
            )
        )
    return out


def _min_reward(r: _Reader, step: dict[str, Any], loc: str) -> Decimal | dict[str, Decimal] | None:
    value = step.get("min_reward")
    if value is None:
        return None
    if isinstance(value, dict):
        out: dict[str, Decimal] = {}
        for key in value:
            number = r.number(value, key, f"{loc}.{masked_display(key, 40)}")
            if number is not None:
                out[key] = number
        return out
    return r.number(step, "min_reward", loc)


def _step_name_problem(name: str) -> str | None:
    """``models/task/step_name.validate_step_name``."""
    if (
        not name.strip()
        or name in {".", ".."}
        or name.endswith((".", " "))
        or _STEP_INVALID.search(name)
        or _STEP_DEVICE.fullmatch(name.partition(".")[0].rstrip(" "))
    ):
        return "invalid step name (must be a portable directory name)"
    if len(name.encode("utf-8")) > 255:
        return "step names must be at most 255 UTF-8 bytes"
    return None


def _map_artifacts(r: _Reader, value: Any, loc: str) -> list[Artifact]:
    if value is None:
        return []
    if not isinstance(value, list):
        r.defect(loc, "expected an array")
        return []
    out: list[Artifact] = []
    for i, entry in enumerate(value):
        aloc = f"{loc}[{i}]"
        source: str | None
        service: str | None
        if isinstance(entry, str):
            source, service = entry, None
        elif isinstance(entry, dict):
            r.check_keys(entry, aloc, ARTIFACT_KEYS, tables=False)
            source = r.string(entry, "source", f"{aloc}.source", required=True)
            service = r.string(entry, "service", f"{aloc}.service")
            destination = r.string(entry, "destination", f"{aloc}.destination")
            r.str_list(entry, "exclude", f"{aloc}.exclude")
            if destination:
                _check_destination(r, destination, f"{aloc}.destination")
            if service is not None:
                service = service.strip()
                if hb.COMPOSE_SERVICE_PATTERN.fullmatch(service) is None:
                    r.defect(f"{aloc}.service", "not a valid Docker Compose service name")
                elif (
                    service != hb.MAIN_SERVICE
                    and source
                    and not (source.startswith("/") or re.match(r"^[A-Za-z]:[/\\]", source))
                ):
                    r.defect(f"{aloc}.source", "a source collected from a sidecar must be an absolute path")
            if source is None:
                continue
        else:
            r.defect(aloc, "expected a path string or a table")
            continue
        if ".." in source.replace("\\", "/").split("/"):
            r.defect(aloc, "artifact source must not contain '..' components")
            continue
        out.append(Artifact(source=source, service=service))
    return out


def _check_destination(r: _Reader, value: str, loc: str) -> None:
    parts = value.split("/")
    if "\\" in value:
        r.defect(loc, "must use forward slashes")
    elif value.startswith("/"):
        r.defect(loc, "must be a relative path")
    elif ".." in parts:
        r.defect(loc, "must not contain '..' components")
    elif value.rstrip("/") == "manifest.json":
        r.defect(loc, "'manifest.json' is reserved")


def _hosts(r: _Reader, table: dict[str, Any], loc: str) -> list[str] | None:
    hosts = r.str_list(table, "allowed_hosts", loc)
    if hosts is None:
        return None
    try:
        return normalize_allowed_hosts(hosts)
    except ValueError as exc:
        r.defect(loc, str(exc))
        return None


def normalize_allowed_hosts(hosts: list[str]) -> list[str]:
    """``config._validate_allowed_host_names``: hostnames, wildcards, IP literals and CIDRs.

    Raises ``ValueError`` with the baseline's reason for an entry it would reject.
    """
    normalized: list[str] = []
    for raw in hosts:
        host = raw.strip().lower().rstrip(".")
        if not host:
            raise ValueError("allowed_hosts entries must be non-empty hostnames")
        if "/" in host:
            if "%" in host:
                raise ValueError("allowed_hosts entries must not be URLs, ports or paths")
            try:
                normalized.append(ipaddress.ip_network(host, strict=True).compressed)
            except ValueError:
                raise ValueError("allowed_hosts entries must not be URLs, ports or paths") from None
            continue
        if ":" in host:
            try:
                address = ipaddress.ip_address(host) if "%" not in host else None
            except ValueError:
                address = None
            if address is None or address.version != 6:
                raise ValueError("allowed_hosts entries must not be URLs, ports or paths")
            normalized.append(address.compressed)
            continue
        if "[" in host or "]" in host:
            raise ValueError("allowed_hosts entries must not be URLs, ports or paths")
        if host.startswith("*."):
            suffix = host[2:]
            if not suffix:
                raise ValueError("allowed_hosts wildcard entries must include a hostname suffix")
            if _is_ip(suffix):
                raise ValueError("allowed_hosts wildcard entries must target hostnames, not IP address literals")
        elif "*" in host:
            raise ValueError("allowed_hosts wildcard entries must use a leading '*.' prefix")
        else:
            suffix = host
        if not all(hb.HOST_LABEL_PATTERN.fullmatch(label) for label in suffix.split(".")):
            raise ValueError("allowed_hosts entries must be IP addresses, CIDR ranges or valid hostnames")
        normalized.append(host)
    return normalized


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _join(loc: str, key: str) -> str:
    return f"{loc}.{key}" if loc != LOC else f"{LOC}:{key}"


def _kind(value: object) -> str:
    if isinstance(value, bool):
        return "a boolean"
    if isinstance(value, (int, Decimal)):
        return "a number"
    if isinstance(value, str):
        return "a string"
    if isinstance(value, list):
        return "an array"
    if isinstance(value, dict):
        return "a table"
    return "a date or time"


__all__ = [
    "Artifact",
    "EnvironmentSpec",
    "PhaseSpec",
    "StepSpec",
    "TaskToml",
    "VerifierSpec",
    "normalize_allowed_hosts",
    "parse_task_toml",
]
