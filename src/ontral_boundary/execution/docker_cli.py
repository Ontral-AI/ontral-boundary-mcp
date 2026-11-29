"""The only place BM-05 starts a host process: the ``docker`` CLI, with argument vectors.

* **Executable selection.** The backend never runs a bare ``docker`` looked up at call time. The
  program is chosen once, from an explicitly configured absolute path or from one recorded lookup
  over a PATH string the caller passes in (:func:`resolve_docker`), and it is validated by
  :func:`check_executable`: an existing regular file; on Windows a ``.exe`` only, never ``.bat``,
  ``.cmd``, ``.ps1`` or another type that ``CreateProcess`` hands to an interpreter that re-parses
  the arguments (the "BatBadBut" class); on POSIX an executable binary, never a ``#!`` script.
* **Invocation.** ``subprocess.Popen`` with an argv list and ``shell=False``; nothing is ever
  joined into a command string. Every argument is a ``str`` without NUL, and the vector is bounded.
* **Environment.** A fixed allowlist (:func:`sanitized_environment`): system variables the CLI needs,
  a local ``DOCKER_HOST`` (``unix://`` or ``npipe://`` only), ``DOCKER_CONFIG`` pointing at a
  Boundary-owned configuration directory without credentials, and a fixed ``PATH``. No host
  credentials, Docker configuration, proxies or other variables are inherited, ``ProgramFiles``
  included: on Windows the Docker Desktop CLI plugin directory is named in Boundary's own
  configuration instead (``cliPluginsExtraDirs``), derived only from the selected executable
  (:func:`desktop_plugin_dirs`, BM-05 item 22).
* **Output.** stdout and stderr are read in a streaming way by two threads; at most ``stdout_cap``
  (1 MiB by default) and 1 MiB are kept, the rest is drained and counted, and the SHA-256 of the
  retained prefix plus a ``truncated`` flag are recorded. Memory stays bounded however much the
  child writes.
* **Timeouts and cancellation.** Every call has a timeout; a :class:`CancelToken` is polled. Either
  kills the whole process tree and reaps it. On Windows the child starts suspended inside a
  kill-on-close job object (stdlib ``ctypes``, never ``taskkill``) and a call that cannot be
  contained is refused; on POSIX it leads a new session and ``killpg`` kills the group.
  Stragglers are killed when the call ends.
* **Redaction.** Argument vectors leave this module only through :func:`redact_argv`: BM-00
  ``mask_credentials`` on every element, and the values of ``-e``/``--env``/``--build-arg``
  assignments with secret-looking keys withheld.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import signal
import stat
import subprocess
import sys
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from types import MappingProxyType
from typing import IO, Any, Final, Protocol

from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.redaction import REDACTED, is_secret_key, mask_credentials

from . import _winproc

IS_WINDOWS: Final = os.name == "nt"
MAX_STREAM_BYTES: Final = 1024 * 1024
"""Bytes kept per stream (1 MiB); the rest is drained, counted and marked truncated."""
MAX_STREAM_CAP: Final = 256 * 1024 * 1024
"""Upper bound for a caller-chosen stdout cap (``docker cp ... -`` tar streams)."""
READ_CHUNK: Final = 64 * 1024
POLL_S: Final = 0.02
REAP_TIMEOUT_S: Final = 10.0
STRAGGLER_WAIT_S: Final = 2.0
MAX_TIMEOUT_S: Final = 86_400.0 + 600.0
MAX_ARGS: Final = 4096
MAX_ARG_CHARS: Final = 32_000
MAX_REDACTED_ARG_CHARS: Final = 4096
MAX_STDIN_BYTES: Final = 256 * 1024 * 1024
MAX_PATH_ENTRIES: Final = 256

WINDOWS_INTERPRETED_SUFFIXES: Final = frozenset(
    {
        ".bat",
        ".cmd",
        ".com",
        ".cpl",
        ".hta",
        ".js",
        ".jse",
        ".lnk",
        ".msc",
        ".pif",
        ".py",
        ".pyc",
        ".pyw",
        ".pyz",
        ".ps1",
        ".psm1",
        ".scr",
        ".vbe",
        ".vbs",
        ".wsf",
        ".wsh",
    }
)
"""Windows file types that are not started directly as a program (or are interpreted)."""
WINDOWS_SCRIPT_NAMES: Final = ("docker.cmd", "docker.bat", "docker.ps1")
ENV_PASSTHROUGH: Final = (
    "SYSTEMROOT",
    "WINDIR",
    "SYSTEMDRIVE",
    "TEMP",
    "TMP",
    "XDG_RUNTIME_DIR",
    "PYTHONPYCACHEPREFIX",
)
"""Host variables passed through unchanged when present; nothing else is inherited."""
LOCAL_DOCKER_HOST_SCHEMES: Final = ("unix://", "npipe://")
_CREDENTIAL_CONFIG_KEYS: Final = frozenset({"auths", "credsStore", "credHelpers", "proxies"})
PLUGIN_DIRS_KEY: Final = "cliPluginsExtraDirs"
"""The one key Boundary writes into its own Docker configuration: approved CLI plugin directories."""
DESKTOP_CLI_LAYOUT: Final = ("bin", "resources", "docker", "docker")
"""Docker Desktop for Windows installs the CLI as ``<vendor>\\Docker\\resources\\bin\\docker.exe``, where
``<vendor>`` is ``%ProgramFiles%\\Docker``: the names of the CLI's four parents, innermost first, casefolded."""
DESKTOP_CLI_PARTS: Final = ("Docker", "resources", "bin", "docker.exe")
"""The same CLI below ``<vendor>``, outermost first."""
DESKTOP_PLUGIN_DIR: Final = "cli-plugins"
"""Docker Desktop's CLI plugin directory below ``<vendor>`` (``docker-compose.exe``, ``docker-buildx.exe``)."""
COMPOSE_PLUGIN: Final = "docker-compose.exe"
_ENV_FLAGS: Final = frozenset({"-e", "--env", "--build-arg"})
_ENV_PREFIXES: Final = ("--env=", "--build-arg=")


class ExecutableRefusedError(BoundaryError):
    """The program cannot be used as the docker CLI (EXECUTION_BACKEND_UNAVAILABLE, with the reason)."""

    def __init__(self, reason: str) -> None:
        super().__init__(ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, f"docker executable refused: {reason}")
        self.reason = reason


class CliStartError(BoundaryError):
    """The docker CLI could not be started at all (EXECUTION_BACKEND_UNAVAILABLE)."""

    def __init__(self, reason: str) -> None:
        super().__init__(ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, f"the docker CLI could not be started: {reason}")
        self.reason = reason


def _shown(path: str | os.PathLike[str]) -> str:
    return mask_credentials(os.fspath(path)).text[:300]


# --------------------------------------------------------------------------------------------
# Executable selection
# --------------------------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class DockerExecutable:
    """A validated program and the argv prefix that starts it.

    ``prefix`` is ``(path,)`` for the real CLI. Tests may add fixed arguments after a validated
    program (a Python interpreter running a fake CLI script); the program itself is validated the
    same way either way.
    """

    path: str
    prefix: tuple[str, ...]
    origin: str


def check_executable(path: str | os.PathLike[str]) -> str:
    """The real path of a program file the backend may start; :class:`ExecutableRefusedError` otherwise."""
    text = os.fspath(path)
    if not text or "\x00" in text:
        raise ExecutableRefusedError("empty or NUL-containing path")
    candidate = Path(text)
    if not candidate.is_absolute():
        raise ExecutableRefusedError("the path must be absolute (no implicit lookup at call time)")
    if IS_WINDOWS and candidate.suffix.casefold() in WINDOWS_INTERPRETED_SUFFIXES:
        raise ExecutableRefusedError(
            f"{candidate.suffix.casefold()} files are run through an interpreter that re-parses arguments"
        )
    real = Path(os.path.realpath(candidate))
    try:
        info = os.stat(real)
    except OSError:
        raise ExecutableRefusedError(f"{_shown(candidate)} does not exist") from None
    if not stat.S_ISREG(info.st_mode):
        raise ExecutableRefusedError(f"{_shown(candidate)} is not a regular file")
    if IS_WINDOWS:
        suffix = real.suffix.casefold()
        if suffix in WINDOWS_INTERPRETED_SUFFIXES:
            raise ExecutableRefusedError(f"{suffix} files are run through an interpreter that re-parses arguments")
        if suffix != ".exe":
            raise ExecutableRefusedError("only .exe programs are started on Windows")
    else:
        if not os.access(real, os.X_OK):
            raise ExecutableRefusedError(f"{_shown(candidate)} is not executable")
        with real.open("rb") as handle:
            if handle.read(2) == b"#!":
                raise ExecutableRefusedError(f"{_shown(candidate)} is a script, not a program binary")
    return str(real)


def docker_executable(path: str | os.PathLike[str], *, origin: str, fixed_args: Sequence[str] = ()) -> DockerExecutable:
    """Validate ``path`` and build the argv prefix (``fixed_args`` follow the program, unchanged)."""
    real = check_executable(path)
    raw: tuple[object, ...] = tuple(fixed_args)
    if any(not isinstance(a, str) or "\x00" in a for a in raw):
        raise ExecutableRefusedError("fixed arguments must be strings without NUL")
    return DockerExecutable(path=real, prefix=(real, *(str(a) for a in raw)), origin=origin)


@dataclass(frozen=True, slots=True)
class Resolution:
    """The outcome of executable selection, recorded in the capabilities."""

    executable: DockerExecutable | None
    reason: str | None
    lookup: str
    refused: tuple[str, ...] = ()


def resolve_docker(configured: str | os.PathLike[str] | None = None, *, search_path: str | None) -> Resolution:
    """Select the docker CLI once: ``configured`` if given, else one lookup over ``search_path``.

    Never raises. On Windows only ``docker.exe`` is accepted; ``docker.cmd``/``.bat``/``.ps1`` found
    on the way are recorded as refused and never used. Relative PATH entries are ignored.
    """
    if configured is not None:
        try:
            chosen = docker_executable(configured, origin="configured path")
        except ExecutableRefusedError as exc:
            return Resolution(None, exc.reason, "configured path", (f"{_shown(configured)}: {exc.reason}",))
        return Resolution(chosen, None, "configured path")
    entries = [e for e in (search_path or "").split(os.pathsep) if e][:MAX_PATH_ENTRIES]
    lookup = f"PATH lookup over {len(entries)} entries"
    refused: list[str] = []
    program = "docker.exe" if IS_WINDOWS else "docker"
    for entry in entries:
        directory = Path(entry)
        if not directory.is_absolute():
            continue
        if IS_WINDOWS:
            refused.extend(
                f"{_shown(directory / script)}: interpreted file type, never used"
                for script in WINDOWS_SCRIPT_NAMES
                if (directory / script).exists()
            )
        candidate = directory / program
        if not candidate.exists():
            continue
        try:
            return Resolution(docker_executable(candidate, origin="PATH lookup"), None, lookup, tuple(refused))
        except ExecutableRefusedError as exc:
            refused.append(f"{_shown(candidate)}: {exc.reason}")
    reason = "no usable docker CLI was found on the PATH" + (" (candidates were refused)" if refused else "")
    return Resolution(None, reason, lookup, tuple(refused))


# --------------------------------------------------------------------------------------------
# Environment
# --------------------------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class CliEnvironment:
    """The complete environment of every docker CLI child, and notes on what was withheld."""

    variables: Mapping[str, str]
    notes: tuple[str, ...] = ()


def docker_config_problem(
    config_dir: Path, *, executable: DockerExecutable | None = None, windows: bool = IS_WINDOWS
) -> str | None:
    """Why ``config_dir`` cannot serve as Boundary's credential-free ``DOCKER_CONFIG`` (or ``None``)."""
    if not config_dir.is_absolute():
        return "the Docker configuration directory must be an absolute path"
    config = config_dir / "config.json"
    if not config.exists():
        return None
    try:
        data = json.loads(config.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return "the Boundary Docker configuration file is unreadable"
    if not isinstance(data, dict) or _CREDENTIAL_CONFIG_KEYS & set(data):
        return "the Boundary Docker configuration directory holds credentials, helpers or proxies"
    if PLUGIN_DIRS_KEY in data:
        if set(data) != {PLUGIN_DIRS_KEY} or not _approved_plugin_dirs(data[PLUGIN_DIRS_KEY]):
            return "the Boundary Docker configuration names a CLI plugin directory Boundary did not approve"
        if executable is not None and tuple(data[PLUGIN_DIRS_KEY]) != desktop_plugin_dirs(executable, windows=windows):
            return "the Boundary Docker configuration plugin directory does not match the selected executable"
    return None


def _approved_plugin_dirs(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) and approved_plugin_dir(Path(v)) for v in value)


def _real(path: Path) -> str | None:
    """``path`` resolved through every link and junction, ``normcase``-d; ``None`` when it does not exist."""
    try:
        return os.path.normcase(os.path.realpath(path, strict=True))
    except (OSError, ValueError):
        return None


def _within(path: Path, root: str) -> os.stat_result | None:
    """``stat`` of ``path`` when it exists and its real location stays inside the real directory ``root``."""
    real = _real(path)
    if real is None:
        return None
    try:
        return os.stat(real) if os.path.commonpath([real, root]) == root else None
    except (OSError, ValueError):
        return None


def approved_plugin_dir(path: Path) -> bool:
    """True only for a Docker Desktop CLI plugin directory Boundary may name in ``cliPluginsExtraDirs``.

    ``path`` must be absolute and literally ``<vendor>/cli-plugins``, where ``<vendor>`` is a real
    directory named ``Docker`` (no link or junction on its way, no ``..``). The plugin directory,
    ``docker-compose.exe`` in it (a regular file) and that installation's Docker Desktop CLI
    ``<vendor>/Docker/resources/bin/docker.exe`` (a regular file) must all resolve inside ``<vendor>``:
    a link leading out of the installation is refused, and so is anything missing or of another type.
    """
    vendor = path.parent
    if not path.is_absolute() or path.name.casefold() != DESKTOP_PLUGIN_DIR or vendor.name.casefold() != "docker":
        return False
    root = _real(vendor)
    if root is None or root != os.path.normcase(os.fspath(vendor)):
        return False
    directory = _within(path, root)
    plugin = _within(path / COMPOSE_PLUGIN, root)
    cli = _within(vendor.joinpath(*DESKTOP_CLI_PARTS), root)
    return (
        directory is not None
        and stat.S_ISDIR(directory.st_mode)
        and plugin is not None
        and stat.S_ISREG(plugin.st_mode)
        and cli is not None
        and stat.S_ISREG(cli.st_mode)
    )


def desktop_plugin_dirs(executable: DockerExecutable | None, *, windows: bool = IS_WINDOWS) -> tuple[str, ...]:
    """The CLI plugin directories Boundary names for ``executable``: at most one, else ``()`` (fail closed).

    Only on Windows and only for the real CLI (``prefix == (path,)``, never a test interpreter with fixed
    arguments) whose validated real path has the Docker Desktop layout (:data:`DESKTOP_CLI_LAYOUT`): then
    ``<vendor>\\cli-plugins`` of that same installation, when :func:`approved_plugin_dir` accepts it.
    Nothing comes from the host environment (``ProgramFiles`` included), so a host value can neither add
    nor redirect a plugin directory, and nothing is copied. ``windows`` lets every platform test the
    derivation; on POSIX the default keeps Boundary's configuration ``{}``.
    """
    if not windows or executable is None or executable.prefix != (executable.path,):
        return ()
    program = Path(executable.path)
    parents = program.parents
    depth = len(DESKTOP_CLI_LAYOUT)
    if program.name.casefold() != "docker.exe" or len(parents) <= depth:
        return ()
    if tuple(p.name.casefold() for p in parents[:depth]) != DESKTOP_CLI_LAYOUT:
        return ()
    candidate = parents[depth - 1] / DESKTOP_PLUGIN_DIR
    return (str(candidate),) if approved_plugin_dir(candidate) else ()


def prepare_docker_config(
    config_dir: Path, *, executable: DockerExecutable | None = None, windows: bool = IS_WINDOWS
) -> str | None:
    """Create or refresh Boundary's credential-free Docker configuration; returns a problem or ``None``.

    Boundary's file is ``{}`` or, for a Docker Desktop CLI on Windows, ``{"cliPluginsExtraDirs": [dir]}``
    with the plugin directory of ``executable`` (:func:`desktop_plugin_dirs`). An existing file that
    :func:`docker_config_problem` refuses is reported and left as it is (never repaired silently); one
    holding nothing but that key is Boundary's and is brought up to date; any other safe file is the
    owner's and is left unchanged. Nothing outside ``config_dir`` is written.
    """
    problem = docker_config_problem(config_dir)
    if problem is not None:
        return problem
    plugin_dirs = desktop_plugin_dirs(executable, windows=windows)
    wanted: dict[str, list[str]] = {PLUGIN_DIRS_KEY: list(plugin_dirs)} if plugin_dirs else {}
    config = config_dir / "config.json"
    try:
        config_dir.mkdir(parents=True, exist_ok=True)
        if config.exists():
            current = json.loads(config.read_text(encoding="utf-8"))
            if not isinstance(current, dict) or not set(current) <= {PLUGIN_DIRS_KEY} or current == wanted:
                return None
        staged = config.with_name(config.name + ".boundary-tmp")
        staged.write_text(json.dumps(wanted) + "\n", encoding="utf-8")
        os.replace(staged, config)
    except (OSError, ValueError):
        return "the Boundary Docker configuration directory cannot be created"
    return None


def sanitized_environment(
    host: Mapping[str, str], *, docker_config_dir: Path, executable: DockerExecutable
) -> CliEnvironment:
    """The fixed-allowlist environment for docker CLI children (see the module docstring)."""
    source = {k.upper(): v for k, v in host.items()} if IS_WINDOWS else dict(host)
    env: dict[str, str] = {name: source[name] for name in ENV_PASSTHROUGH if name in source}
    notes: list[str] = []
    docker_host = source.get("DOCKER_HOST")
    if docker_host:
        if docker_host.startswith(LOCAL_DOCKER_HOST_SCHEMES):
            env["DOCKER_HOST"] = docker_host
        else:
            notes.append("DOCKER_HOST with a non-local scheme was not passed (local daemons only)")
    env["DOCKER_CONFIG"] = str(docker_config_dir)
    paths = [str(Path(executable.path).parent)]
    if IS_WINDOWS:
        root = env.get("SYSTEMROOT")
        if root:
            paths.append(str(Path(root) / "System32"))
    else:
        paths += ["/usr/bin", "/bin"]
    env["PATH"] = os.pathsep.join(dict.fromkeys(paths))
    return CliEnvironment(MappingProxyType(env), tuple(notes))


# --------------------------------------------------------------------------------------------
# Redaction
# --------------------------------------------------------------------------------------------
def _clip(text: str) -> str:
    return text if len(text) <= MAX_REDACTED_ARG_CHARS else text[: MAX_REDACTED_ARG_CHARS - 3] + "..."


def _redact_assignment(assignment: str) -> str:
    key, sep, _ = assignment.partition("=")
    if sep and is_secret_key(key):
        return f"{key}={REDACTED}"
    return _clip(mask_credentials(assignment).text)


def redact_argv(args: Sequence[str]) -> tuple[str, ...]:
    """``args`` safe for receipts and logs: every element masked in full, then clipped to 4096."""
    out: list[str] = []
    expect_assignment = False
    for arg in args:
        if expect_assignment:
            out.append(_redact_assignment(arg))
            expect_assignment = False
        elif arg in _ENV_FLAGS:
            out.append(arg)
            expect_assignment = True
        elif arg.startswith(_ENV_PREFIXES):
            flag, _, rest = arg.partition("=")
            out.append(f"{flag}={_redact_assignment(rest)}")
        else:
            out.append(_clip(mask_credentials(arg).text))
    return tuple(out)


# --------------------------------------------------------------------------------------------
# Results
# --------------------------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class CapturedStream:
    """The retained prefix of one output stream, its digest, the total size and a truncation flag."""

    data: bytes
    digest: str
    total_bytes: int
    truncated: bool

    @classmethod
    def of(cls, data: bytes, total: int | None = None) -> CapturedStream:
        total_bytes = len(data) if total is None else total
        return cls(data, "sha256:" + hashlib.sha256(data).hexdigest(), total_bytes, total_bytes > len(data))


@dataclass(frozen=True, slots=True)
class CliResult:
    """What one docker CLI call did. ``exit_code`` is ``None`` when Boundary killed the call."""

    argv_redacted: tuple[str, ...]
    exit_code: int | None
    timed_out: bool
    cancelled: bool
    stdout: CapturedStream
    stderr: CapturedStream
    started_at: datetime
    ended_at: datetime
    duration_ms: int

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out and not self.cancelled

    def stdout_text(self) -> str:
        return self.stdout.data.decode("utf-8", "replace")

    def stderr_text(self) -> str:
        return self.stderr.data.decode("utf-8", "replace")


class DockerCliPort(Protocol):
    """What the backend needs from a docker CLI: one bounded call (real process or in-process fake)."""

    def run(
        self,
        args: Sequence[str],
        *,
        timeout_s: float,
        cancel: CancelToken | None = None,
        stdin: bytes | None = None,
        stdout_cap: int = MAX_STREAM_BYTES,
    ) -> CliResult: ...


def validate_args(args: Sequence[str]) -> tuple[str, ...]:
    """``args`` as a tuple of bounded strings without NUL; INVALID_ARGUMENT otherwise."""
    if isinstance(args, str | bytes):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "docker arguments must be a sequence, never one string")
    raw: tuple[object, ...] = tuple(args)
    if len(raw) > MAX_ARGS:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"more than {MAX_ARGS} docker arguments")
    for value in raw:
        if not isinstance(value, str) or "\x00" in value or len(value) > MAX_ARG_CHARS:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "a docker argument is not a bounded string without NUL")
    values = tuple(str(v) for v in raw)
    if IS_WINDOWS and sum(len(v) + 3 for v in values) > MAX_ARG_CHARS:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "the docker command line is too long for Windows")
    return values


def _check_bounds(timeout_s: float, stdin: bytes | None, stdout_cap: int) -> None:
    if not 0 < timeout_s <= MAX_TIMEOUT_S:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "a docker call timeout must be positive and bounded")
    if stdin is not None and len(stdin) > MAX_STDIN_BYTES:
        raise BoundaryError(ErrorCode.INPUT_TOO_LARGE, "the docker call input is too large")
    if not 0 < stdout_cap <= MAX_STREAM_CAP:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "the stdout cap must be positive and bounded")


# --------------------------------------------------------------------------------------------
# The process runner
# --------------------------------------------------------------------------------------------
class _Capture:
    """Drain one pipe to EOF, keeping at most ``cap`` bytes (bounded memory)."""

    def __init__(self, stream: IO[bytes], cap: int) -> None:
        self._stream = stream
        self._cap = cap
        self._buffer = bytearray()
        self._total = 0
        self.thread = threading.Thread(target=self._drain, daemon=True)
        self.thread.start()

    def _drain(self) -> None:
        read = getattr(self._stream, "read1", self._stream.read)
        with contextlib.suppress(OSError, ValueError):
            while True:
                chunk = read(READ_CHUNK)
                if not chunk:
                    break
                room = self._cap - len(self._buffer)
                if room > 0:
                    self._buffer += chunk[:room]
                self._total += len(chunk)

    def result(self) -> CapturedStream:
        return CapturedStream.of(bytes(self._buffer), self._total)


def _feed(stream: IO[bytes], data: bytes) -> None:
    with contextlib.suppress(OSError, ValueError):
        view = memoryview(data)
        for start in range(0, len(view), READ_CHUNK):
            stream.write(view[start : start + READ_CHUNK])
        stream.close()


class _ProcessTree:
    """Kill-and-reap control over a child and everything it starts.

    Windows: the child was started suspended; it is placed in a kill-on-close job object and only
    then resumed (:mod:`._winproc`, stdlib ``ctypes``), so the compose plugin and any other
    descendant are inside the job from their first instruction. If the job cannot be made the call
    is refused (fail closed). POSIX: the child leads a new session; ``killpg`` kills its group.
    """

    def __init__(self, proc: subprocess.Popen[bytes]) -> None:
        self.proc = proc
        self._job: int | None = None

    def contain(self) -> bool:
        """Windows: job, assign, resume. POSIX: nothing to do (new session at spawn)."""
        if not IS_WINDOWS:
            return True
        job = _winproc.create_kill_on_close_job()
        if job is None:
            return False
        self._job = job
        return _winproc.assign_to_job(job, self.proc.pid) and _winproc.resume_process(self.proc.pid)

    def _kill_group(self) -> None:
        if sys.platform == "win32":
            if self._job is not None:
                _winproc.terminate_job(self._job)
        else:
            with contextlib.suppress(OSError):
                os.killpg(self.proc.pid, signal.SIGKILL)

    def kill(self) -> None:
        """Kill the whole tree (job object or process group), then the child itself."""
        self._kill_group()
        with contextlib.suppress(OSError):
            self.proc.kill()

    def reap(self) -> None:
        with contextlib.suppress(subprocess.TimeoutExpired):
            self.proc.wait(REAP_TIMEOUT_S)

    def close(self) -> None:
        """Kill any straggler left in the tree and release the job handle."""
        self._kill_group()
        if self._job is not None:
            _winproc.close_handle(self._job)
            self._job = None


class DockerCli:
    """Bounded docker CLI calls through one validated executable and the fixed-allowlist environment."""

    def __init__(self, executable: DockerExecutable, environment: CliEnvironment, *, cwd: Path) -> None:
        """``cwd`` is the Boundary-owned directory every child runs in (R5-3), never the caller's own."""
        if not cwd.is_absolute():
            raise ValueError("the CLI working directory must be absolute")
        self.executable = executable
        self.environment = environment
        self.cwd = cwd

    def run(
        self,
        args: Sequence[str],
        *,
        timeout_s: float,
        cancel: CancelToken | None = None,
        stdin: bytes | None = None,
        stdout_cap: int = MAX_STREAM_BYTES,
    ) -> CliResult:
        """Run ``docker <args>``; never a shell. Kills the tree on timeout or cancellation.

        Raises :class:`CliStartError` when the program cannot be started and INVALID_ARGUMENT for
        an unbounded or malformed vector; every other outcome is a :class:`CliResult`.
        """
        values = validate_args(args)
        _check_bounds(timeout_s, stdin, stdout_cap)
        redacted = redact_argv(values)
        if not self.cwd.is_dir():
            raise CliStartError("the CLI working directory does not exist")
        started_at = datetime.now(UTC)
        started = time.monotonic()
        try:
            proc = subprocess.Popen(  # noqa: S603 - argv list, shell=False, validated executable
                [*self.executable.prefix, *values],
                cwd=self.cwd,
                stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                env=dict(self.environment.variables),
                close_fds=True,
                **_spawn_options(),
            )
        except OSError as exc:
            raise CliStartError(type(exc).__name__) from None
        tree = _ProcessTree(proc)
        if not tree.contain():
            tree.kill()
            tree.close()
            tree.reap()
            _close_streams(proc)
            raise CliStartError("the process tree could not be contained (job object); refusing to run it")
        if proc.stdout is None or proc.stderr is None:  # pragma: no cover - PIPE always gives streams
            tree.kill()
            _close_streams(proc)
            raise CliStartError("no output pipes")
        out = _Capture(proc.stdout, stdout_cap)
        err = _Capture(proc.stderr, MAX_STREAM_BYTES)
        if stdin is not None and proc.stdin is not None:
            threading.Thread(target=_feed, args=(proc.stdin, stdin), daemon=True).start()
        try:
            timed_out, cancelled = _supervise(tree, cancel, started + timeout_s)
            for capture in (out, err):
                capture.thread.join(STRAGGLER_WAIT_S)
            if any(c.thread.is_alive() for c in (out, err)):
                tree.kill()
                for capture in (out, err):
                    capture.thread.join(REAP_TIMEOUT_S)
        finally:
            tree.close()
            tree.reap()
            _close_streams(proc)
        ended = time.monotonic()
        killed = timed_out or cancelled
        return CliResult(
            argv_redacted=redacted,
            exit_code=None if killed else proc.returncode,
            timed_out=timed_out,
            cancelled=cancelled,
            stdout=out.result(),
            stderr=err.result(),
            started_at=started_at,
            ended_at=datetime.now(UTC),
            duration_ms=max(0, int((ended - started) * 1000)),
        )


def _close_streams(proc: subprocess.Popen[bytes]) -> None:
    for stream in (proc.stdout, proc.stderr, proc.stdin):
        if stream is not None:
            with contextlib.suppress(OSError):
                stream.close()


def _supervise(tree: _ProcessTree, cancel: CancelToken | None, deadline: float) -> tuple[bool, bool]:
    """Wait for the child; kill and reap the tree on cancellation or the deadline. ``(timed_out, cancelled)``."""
    while True:
        try:
            tree.proc.wait(POLL_S)
        except subprocess.TimeoutExpired:
            cancelled = cancel is not None and cancel.cancelled
            timed_out = not cancelled and time.monotonic() >= deadline
            if timed_out or cancelled:
                tree.kill()
                tree.reap()
                return timed_out, cancelled
        else:
            return False, False


def _spawn_options() -> dict[str, Any]:
    if IS_WINDOWS:
        flags = _winproc.CREATE_SUSPENDED | _winproc.CREATE_NO_WINDOW | _winproc.CREATE_NEW_PROCESS_GROUP
        return {"creationflags": flags}
    return {"start_new_session": True}
