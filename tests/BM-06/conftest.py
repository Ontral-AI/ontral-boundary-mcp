"""Shared fixtures for BM-06: committed Harbor fixtures, real stores, and an execution/network spy.

Containment:

- every test gets three *sibling* directories below its ``tmp_path`` (under ``_ops/tmp``):
  ``keyhome`` (the injected ``FileKeyProvider``'s key), ``root`` (the only approved root) and
  ``state`` (the store), so the MAC key is never inside an approved root or the state dir;
- the production key homes (platformdirs user config dir, roaming and local, and
  ``~/.config/ontral-boundary``) must be absent before and after the session (session guard);
- fixture trees are untrusted data: ``collect_ignore`` keeps pytest from collecting or
  importing anything below ``fixtures/``, and tests copy a fixture into ``root`` before use.

Helpers are exposed through fixtures, because ``--import-mode=importlib`` keeps sibling helper
modules out of reach.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import platformdirs
import pytest

from ontral_boundary.contracts.engine import AuthorityConfig, CallContext, CancelToken, Principal
from ontral_boundary.inspection.service import InspectionReport, InspectionService
from ontral_boundary.store.mac import APP_DIR_NAME, FileKeyProvider
from ontral_boundary.store.store import Store
from ontral_boundary.workspace.scope import RootScope

# Fixture trees are untrusted data: pytest must never collect (import or run) anything inside them.
collect_ignore = ["fixtures"]
collect_ignore_glob = ["fixtures/*", "fixtures/**/*"]

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"
GOLDEN = HERE / "golden"
SCHEMAS = HERE.parents[1] / "schemas"
EvidenceWriter = Callable[[str, Any], None]


# ------------------------------------------------------------------------------ key-home guard
def production_key_homes() -> list[Path]:
    """Directories no BM-06 test may create: the production key homes."""
    return [
        Path(platformdirs.user_config_dir(APP_DIR_NAME, appauthor=False, roaming=False)),
        Path(platformdirs.user_config_dir(APP_DIR_NAME, appauthor=False, roaming=True)),
        Path.home() / ".config" / APP_DIR_NAME,
    ]


@pytest.fixture(scope="session", autouse=True)
def key_home_guard() -> Iterator[list[Path]]:
    """The production key homes are absent before the session and still absent after it."""
    homes = production_key_homes()
    present = [str(p) for p in homes if os.path.lexists(p)]
    assert present == [], f"a production key home exists before the BM-06 tests: {present}"
    yield homes
    present = [str(p) for p in homes if os.path.lexists(p)]
    assert present == [], f"a production key home was created during the BM-06 tests: {present}"


# ------------------------------------------------------------------------------ evidence
@pytest.fixture
def evidence(evidence_dir: Path | None) -> EvidenceWriter:
    """Write a JSON (or text) artifact to ``<--evidence-dir>/BM-06/<name>``; a no-op without it."""

    def _write(name: str, data: Any) -> None:
        if evidence_dir is None:
            return
        target = evidence_dir / "BM-06" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        text = data if isinstance(data, str) else json.dumps(data, indent=2, sort_keys=True, ensure_ascii=True)
        target.write_text(text + ("" if text.endswith("\n") else "\n"), encoding="utf-8", newline="\n")

    return _write


# ------------------------------------------------------------------------------ kit
class Kit:
    """One test's directories, store, scope and service."""

    def __init__(self, base: Path) -> None:
        self.base = base
        self.keyhome = base / "keyhome"
        self.root = base / "root"
        self.state = base / "state"
        self.root.mkdir()
        self._stores: list[Store] = []
        self._store: Store | None = None

    # trees
    def copy(self, fixture: str, dest: str | None = None) -> Path:
        """Copy a committed fixture into the approved root (as ``dest``, default its own name)."""
        target = self.root / (dest or fixture)
        shutil.copytree(FIXTURES / fixture, target)
        return target

    def write_tree(self, name: str, files: dict[str, bytes | str]) -> Path:
        """Create a tree of ``files`` (relative POSIX paths) below the approved root."""
        target = self.root / name
        for rel, data in files.items():
            path = target.joinpath(*rel.split("/"))
            path.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(data, bytes):
                path.write_bytes(data)
            else:
                path.write_text(data, encoding="utf-8", newline="\n")
        return target

    # authority and store
    def scope(self) -> RootScope:
        return RootScope.from_settings([self.root])

    def ctx(self, cancel: CancelToken | None = None) -> CallContext:
        return CallContext(
            principal=Principal(kind="local", subject="bm06-test"),
            roots=self.scope(),
            authority=AuthorityConfig(),
            cancel=cancel or CancelToken(),
        )

    def open_store(self) -> Store:
        store = Store.open(self.state, FileKeyProvider(self.keyhome), approved_roots=[self.root])
        self._stores.append(store)
        return store

    @property
    def store(self) -> Store:
        if self._store is None:
            self._store = self.open_store()
        return self._store

    def service(self, **kwargs: Any) -> InspectionService:
        return InspectionService(self.store, **kwargs)

    def inspect(self, path: str, **kwargs: Any) -> InspectionReport:
        service_kwargs = {
            k: kwargs.pop(k) for k in ("adapters", "limits", "exclusions", "use_stat_cache") if k in kwargs
        }
        ctx = kwargs.pop("ctx", None) or self.ctx()
        return self.service(**service_kwargs).inspect_report(path, ctx=ctx, **kwargs)

    def close(self) -> None:
        for store in self._stores:
            store.close()
        self._stores.clear()
        self._store = None


@pytest.fixture
def kit(tmp_path: Path) -> Iterator[Kit]:
    helper = Kit(tmp_path)
    yield helper
    helper.close()


@pytest.fixture
def schema() -> Callable[[str], dict[str, Any]]:
    """Load a frozen JSON schema from ``schemas/`` by relative name."""

    def _load(name: str) -> dict[str, Any]:
        loaded: dict[str, Any] = json.loads((SCHEMAS / name).read_text(encoding="utf-8"))
        return loaded

    return _load


# ------------------------------------------------------------------------------ execution spy
class ExecutionAttemptedError(RuntimeError):
    """Raised by the spy instead of creating a process or opening a connection."""


@dataclass
class SpyLog:
    calls: list[str] = field(default_factory=list)
    audit: list[str] = field(default_factory=list)
    opens: list[dict[str, Any]] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return {"calls": self.calls, "audit_events": self.audit, "env_file_opens": self.opens}


_AUDITED: frozenset[str] = frozenset(
    {
        "subprocess.Popen",
        "os.system",
        "os.exec",
        "os.spawn",
        "os.posix_spawn",
        "os.fork",
        "os.forkpty",
        "os.startfile",
        "_winapi.CreateProcess",
        "socket.connect",
        "socket.bind",
        "socket.sendto",
        "socket.sendmsg",
        "socket.getaddrinfo",
        "socket.gethostbyname",
        "socket.gethostbyaddr",
    }
)
_READERS = os.path.join("ontral_boundary", "workspace", "readers.py")


class _AuditState:
    """The one audit hook of this session; inert unless a spy is active."""

    log: SpyLog | None = None
    root: str = ""
    real_root: str = ""
    installed = False


def _record_open(log: SpyLog, target: str, frame: Any) -> None:
    """Record ``target`` if it is below the root, with whether BM-01's readers are on the stack."""
    for root in dict.fromkeys((_AuditState.root, _AuditState.real_root)):
        if os.path.normcase(target).startswith(os.path.normcase(root)):
            break
    else:
        return
    via_readers = False
    while frame is not None:
        if frame.f_code.co_filename.endswith(_READERS):
            via_readers = True
            break
        frame = frame.f_back
    rel = os.path.relpath(target, root).replace(os.sep, "/")
    log.opens.append({"path": rel, "via_bm01_readers": via_readers})


def _descriptor_path(descriptor: int) -> str | None:
    """The directory an open ``dir_fd`` names, or None if unknown.

    Linux reads ``/proc/self/fd``; macOS has no ``/proc`` and asks the kernel with ``F_GETPATH``
    (the buffer is MAXPATHLEN, 1024, bytes). Elsewhere neither applies and the result is None.
    """
    if sys.platform == "darwin":
        import fcntl

        try:
            raw = fcntl.fcntl(descriptor, fcntl.F_GETPATH, bytes(1024))
        except OSError:
            return None
        name = raw.partition(b"\0")[0]
        return os.fsdecode(name) if name else None
    else:
        try:
            return os.readlink(f"/proc/self/fd/{descriptor}")
        except OSError:
            return None


def _audit_hook(event: str, args: tuple[Any, ...]) -> None:
    log = _AuditState.log
    if log is None:
        return
    if event in _AUDITED:
        log.audit.append(event)
    elif event == "open" and args and isinstance(args[0], (str, bytes, os.PathLike)):
        if len(args) > 2 and isinstance(args[2], int) and args[2] & getattr(os, "O_DIRECTORY", 0):
            return  # os.open's flags: a directory open is not a file read
        try:
            name = os.fsdecode(args[0])
        except (TypeError, ValueError):
            return
        # The "open" event has no dir_fd: a relative name opened by descriptor is recorded by
        # the os.open wrapper below, which knows the directory; the rest is cwd-relative.
        _record_open(log, os.path.abspath(name), sys._getframe(1))


class ExecutionSpy:
    """Record and refuse process creation and network use; record every open below ``root``.

    Python-level entry points are patched (they record the call and raise
    :class:`ExecutionAttemptedError`); a session audit hook additionally records the low-level
    audit events (``subprocess.Popen``, ``os.exec``, ``socket.connect`` ...) and every ``open``
    of a path below ``root`` with whether BM-01's readers module was on the stack.
    """

    def __init__(self, root: Path) -> None:
        self._mp = pytest.MonkeyPatch()
        self.root = root
        self.log = SpyLog()

    def _block(self, owner: Any, name: str) -> None:
        if not hasattr(owner, name):
            return
        label = f"{getattr(owner, '__name__', type(owner).__name__)}.{name}"
        log = self.log

        def refuse(*_args: Any, **_kwargs: Any) -> Any:
            log.calls.append(label)
            raise ExecutionAttemptedError(label)

        self._mp.setattr(owner, name, refuse)

    def __enter__(self) -> ExecutionSpy:
        for name in ("run", "call", "check_call", "check_output", "getoutput", "getstatusoutput"):
            self._block(subprocess, name)
        self._block(subprocess.Popen, "__init__")
        os_names = [n for n in dir(os) if n.startswith(("exec", "spawn", "posix_spawn"))]
        for name in [*os_names, "system", "popen", "startfile", "fork", "forkpty"]:
            self._block(os, name)
        if sys.platform == "win32":
            import _winapi

            self._block(_winapi, "CreateProcess")
        for name in ("connect", "connect_ex", "bind", "sendto", "sendmsg"):
            self._block(socket.socket, name)
        for name in ("create_connection", "getaddrinfo", "gethostbyname", "gethostbyname_ex", "gethostbyaddr"):
            self._block(socket, name)
        if not _AuditState.installed:
            sys.addaudithook(_audit_hook)
            _AuditState.installed = True
        # POSIX readers open component by component with dir_fd (the audit event then carries only
        # the name), so os.open is wrapped to record descriptor-relative file opens with their
        # directory. The wrapper calls the real os.open unchanged.
        real_open = os.open
        log = self.log

        def observed_open(path: Any, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
            if dir_fd is not None and not flags & getattr(os, "O_DIRECTORY", 0):
                base = _descriptor_path(dir_fd)
                if base is not None and _AuditState.log is log:
                    _record_open(log, os.path.join(base, os.fsdecode(path)), sys._getframe(1))
            return real_open(path, flags, mode, dir_fd=dir_fd)

        self._mp.setattr(os, "open", observed_open)
        _AuditState.root = os.path.abspath(self.root)
        _AuditState.real_root = os.path.realpath(self.root)
        _AuditState.log = self.log
        return self

    def __exit__(self, *exc: object) -> None:
        _AuditState.log = None
        self._mp.undo()


@pytest.fixture
def spy() -> Callable[[Path], ExecutionSpy]:
    """``with spy(root) as s: ...`` records (and refuses) execution and network use.

    The spy patches through its own ``MonkeyPatch``, so leaving it restores exactly what it
    patched and nothing the test (or the root conftest's network guard) set up.
    """
    return ExecutionSpy
