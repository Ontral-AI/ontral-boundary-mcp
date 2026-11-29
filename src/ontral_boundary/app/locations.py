"""Where each inspected environment lives: ``environment_id -> path`` and ``spec_id -> environment_id``.

BM-06's manifest carries no path, and BM-08's ``InspectionVerifier`` needs ``locate(environment_id)``
from the composition root. A CLI process that confirms a finding later (``boundary confirm``) must
find the environment an earlier process inspected, so the index is a small JSON file in the state
directory, ``<state>/bm15-locations.json``.

The state directory may live inside a repository, so the file is untrusted input:

* it is read with ``lstat`` first (a link is refused), capped at 1 MiB, and strictly parsed;
* an entry only *proposes* a path: :meth:`LocationIndex.path_of` re-resolves it inside the approved
  roots (BM-01 ``SafePath``) before any consumer sees it, so spec, snapshot and hidden-material reads
  never start outside the roots; audits also re-inspect it and check that its environment ID still
  matches (BM-08 ``InspectionVerifier``). A planted entry can at worst make a lookup fail;
* it holds at most 512 environments and 512 specs (oldest dropped first).

Writes are atomic (temporary file and ``os.replace``) under a process-local lock. Two processes
writing at once keep the last writer's view; a lost entry is re-created by the next inspection.

**Per-principal resolution (remote callers, BM15C7).** Content IDs are shared by byte-identical
copies, so one shared ``environment_id -> path`` table cannot say *whose* copy an ID means. A remote
caller's operation runs inside :meth:`LocationIndex.scoped`, which activates that principal's own
in-memory :class:`PrincipalView` (a :class:`contextvars.ContextVar`, so concurrent requests on other
threads keep their own). While a view is active:

* :meth:`LocationIndex.remember` writes the caller's view only: a remote inspection never rewrites
  what another principal or the local operator resolves (the shared file is untouched);
* :meth:`LocationIndex.path_of`, ``locate`` and ``environment_of_spec`` answer from the caller's
  view only: an ID the caller never inspected in this process is unknown ("inspect it first"),
  never another copy's path.

Work an owner module runs on a thread of its own (BM-08's audit driver, BM-11's confirmation run)
does not inherit a context variable (Python 3.11 threads start with an empty context). Every such
resolution therefore goes through a *run key*, and the run's principal is bound before its thread
starts (BM15C8):

* :meth:`LocationIndex.bind_run` records the active view for a run key on the caller's thread: BM-15's
  confirmation store adapter calls it when BM-11 creates the run's record (before BM-11 starts the
  run's thread), and the resolver calls it for each ``confirm<n>``/``replay<n>`` workspace key it mints;
* BM-08 binds its audit handle to the caller (BM-02 ``handles.bind``) before its driver thread starts,
  so an audit ID resolves through ``owner_check`` (BM-02 ``check_access``) to the view of the remote
  principal the handle is bound to;
* :meth:`LocationIndex.run_scope` activates that view for a block on any thread (BM-15's confirmer
  around BM-11's ``run``/``replay``), and :meth:`LocationIndex.locate_run` resolves one key.

A local caller's operation runs inside :meth:`LocationIndex.local_scope` (the engine's choke point),
so a run it starts is bound *local* and resolves through the shared table. **A missing or invalid
binding fails closed:** a run key bound to nobody, a key whose handle no remote view and no local
caller of this process owns, or a run started outside any scope, resolves in a fresh empty view, so
every lookup answers "unknown" (NOT_FOUND) and never the shared table or another view. Views live per
process, each bounded to :data:`MAX_ENTRIES` entries; a bound run keeps a reference to its view, so
evicting the view from the index never moves the run.
"""

from __future__ import annotations

import collections
import contextlib
import contextvars
import json
import os
import secrets
import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import is_valid_id

INDEX_NAME: Final = "bm15-locations.json"
MAX_INDEX_BYTES: Final = 1024 * 1024
MAX_ENTRIES: Final = 512
MAX_VIEWS: Final = 4096
MAX_RUNS: Final = 4096


@dataclass
class PrincipalView:
    """One remote principal's own locations in this process (never written to the shared file)."""

    key: str
    principal: Any
    environments: collections.OrderedDict[str, str] = field(default_factory=collections.OrderedDict)
    specs: collections.OrderedDict[str, str] = field(default_factory=collections.OrderedDict)


_VIEW: Final[contextvars.ContextVar[PrincipalView | None]] = contextvars.ContextVar("bm15_location_view", default=None)
_LOCAL: Final[contextvars.ContextVar[bool]] = contextvars.ContextVar("bm15_location_local", default=False)
LOCAL_RUN: Final = "local"
"""The binding of a run started by a local caller (it resolves through the shared table)."""


def _unknown_view() -> PrincipalView:
    """A fresh, empty view: every lookup in it is unknown, and nothing written to it is ever shared."""
    return PrincipalView(key="", principal=None)


def _bounded_put(table: collections.OrderedDict[str, str], key: str, value: str) -> None:
    table.pop(key, None)
    table[key] = value
    while len(table) > MAX_ENTRIES:
        table.popitem(last=False)


def _env_id(value: object) -> bool:
    return isinstance(value, str) and is_valid_id("env", value)


def _spec_id(value: object) -> bool:
    return isinstance(value, str) and is_valid_id("spec", value)


class LocationIndex:
    """Bounded, link-refusing JSON index of environment paths and spec owners in one state dir.

    Remote callers resolve through their own :class:`PrincipalView` (see the module docstring).
    """

    def __init__(self, state_dir: Path, scope: Any | None = None) -> None:
        self._path = state_dir / INDEX_NAME
        self._lock = threading.Lock()
        self._scope = scope
        self._views: collections.OrderedDict[str, PrincipalView] = collections.OrderedDict()
        self._runs: collections.OrderedDict[str, PrincipalView | str] = collections.OrderedDict()
        self._locals: collections.OrderedDict[str, Any] = collections.OrderedDict()
        self.owner_check: Callable[[Any, str], bool] | None = None
        """``owner_check(principal, run_key)``: True when the run's handle is bound to ``principal``."""

    # -- per-principal views ------------------------------------------------------------------
    @contextlib.contextmanager
    def scoped(self, key: str, principal: Any) -> Iterator[PrincipalView]:
        """Resolve inside ``principal``'s own view for the duration of the block (remote callers)."""
        with self._lock:
            view = self._views.get(key)
            if view is None:
                view = PrincipalView(key=key, principal=principal)
                self._views[key] = view
                while len(self._views) > MAX_VIEWS:
                    self._views.popitem(last=False)
            else:
                self._views.move_to_end(key)
        token = _VIEW.set(view)
        try:
            yield view
        finally:
            _VIEW.reset(token)

    @contextlib.contextmanager
    def local_scope(self, key: str, principal: Any) -> Iterator[None]:
        """Run a local caller's operation: the runs it starts are bound local (the shared table)."""
        with self._lock:
            self._locals.pop(key, None)
            self._locals[key] = principal
            while len(self._locals) > MAX_VIEWS:
                self._locals.popitem(last=False)
        view_token = _VIEW.set(None)
        token = _LOCAL.set(True)
        try:
            yield
        finally:
            _LOCAL.reset(token)
            _VIEW.reset(view_token)

    @staticmethod
    def active_view() -> PrincipalView | None:
        """The view of the remote caller this thread is serving, or ``None`` (local: the shared table)."""
        return _VIEW.get()

    def forget(self, key: str, environment_id: str) -> None:
        """Drop one environment from a principal's view (what a process restart does to every view)."""
        with self._lock:
            view = self._views.get(key)
            if view is not None:
                view.environments.pop(environment_id, None)

    def _put_run(self, run_key: str, binding: PrincipalView | str) -> None:
        self._runs.pop(run_key, None)
        self._runs[run_key] = binding
        while len(self._runs) > MAX_RUNS:
            self._runs.popitem(last=False)

    def bind_run(self, run_key: str) -> None:
        """Bind ``run_key`` to the principal context of this thread, before the run's own thread starts.

        A remote caller's view binds that view; a local caller's operation (:meth:`local_scope`) binds
        :data:`LOCAL_RUN`; no context at all binds a fresh empty view (fail closed).
        """
        view = _VIEW.get()
        binding: PrincipalView | str = view if view is not None else LOCAL_RUN if _LOCAL.get() else _unknown_view()
        with self._lock:
            self._put_run(run_key, binding)

    def _run_binding(self, environment_id: str | None, run_key: str) -> PrincipalView | str:
        """The binding of ``run_key``: a remote principal's view, :data:`LOCAL_RUN`, or an empty view.

        A bound key answers at once. Otherwise the run's handle (BM-02 ``check_access``) decides: the
        view of the remote principal it is bound to (views holding ``environment_id`` first), or
        :data:`LOCAL_RUN` when a local caller of this process owns it, and the answer is kept. A key
        nobody owns resolves in a fresh empty view (fail closed), and is asked again next time.
        """
        with self._lock:
            if run_key in self._runs:
                self._runs.move_to_end(run_key)
                return self._runs[run_key]
            views = list(self._views.values())
            principals = list(self._locals.values())
        check = self.owner_check
        if check is None:
            return _unknown_view()
        holding = {id(view) for view in views if environment_id is not None and environment_id in view.environments}
        candidates = sorted(views, key=lambda view: id(view) not in holding)  # stable: holders first
        found: PrincipalView | str | None = next((view for view in candidates if check(view.principal, run_key)), None)
        if found is None and any(check(principal, run_key) for principal in principals):
            found = LOCAL_RUN
        if found is None:
            return _unknown_view()
        with self._lock:
            self._put_run(run_key, found)
        return found

    def _run_view(self, environment_id: str | None, run_key: str) -> PrincipalView | None:
        """The remote view ``run_key`` resolves in (an empty one when unbound), or ``None`` for a local run."""
        binding = self._run_binding(environment_id, run_key)
        return None if isinstance(binding, str) else binding

    @contextlib.contextmanager
    def run_scope(self, run_key: str | None, environment_id: str | None = None) -> Iterator[PrincipalView | None]:
        """Resolve inside the principal context of the run ``run_key``, on whichever thread runs it.

        A context already active on this thread (the caller's own thread) is kept. Otherwise the
        run's binding decides: its remote principal's view, the shared table for a local run, or a
        fresh empty view when the binding is missing (fail closed: every lookup is unknown).
        """
        active = _VIEW.get()
        if active is not None or _LOCAL.get():
            yield active
            return
        binding = _unknown_view() if run_key is None else self._run_binding(environment_id, run_key)
        if isinstance(binding, str):
            token = _LOCAL.set(True)
            try:
                yield None
            finally:
                _LOCAL.reset(token)
            return
        view_token = _VIEW.set(binding)
        try:
            yield binding
        finally:
            _VIEW.reset(view_token)

    def locate_run(self, environment_id: str, run_key: str) -> str:
        """:meth:`locate` for work keyed by a run (an audit ID or a workspace key), on any thread."""
        with self.run_scope(run_key, environment_id):
            return self.locate(environment_id)

    @property
    def path(self) -> Path:
        return self._path

    def _load(self) -> tuple[dict[str, str], dict[str, str]]:
        try:
            info = os.lstat(self._path)
        except FileNotFoundError:
            return {}, {}
        except OSError:
            return {}, {}
        if not os.path.isfile(self._path) or os.path.islink(self._path) or info.st_size > MAX_INDEX_BYTES:
            return {}, {}
        try:
            with self._path.open("rb") as handle:
                raw = json.loads(handle.read(MAX_INDEX_BYTES + 1).decode("utf-8"))
        except (OSError, UnicodeDecodeError, ValueError):
            return {}, {}
        if not isinstance(raw, dict):
            return {}, {}
        envs_raw = raw.get("environments")
        specs_raw = raw.get("specs")
        envs = {
            k: v
            for k, v in (envs_raw.items() if isinstance(envs_raw, dict) else ())
            if _env_id(k) and isinstance(v, str) and 0 < len(v) <= 4096
        }
        specs = {
            k: v for k, v in (specs_raw.items() if isinstance(specs_raw, dict) else ()) if _spec_id(k) and _env_id(v)
        }
        return envs, specs

    def _save(self, envs: dict[str, str], specs: dict[str, str]) -> None:
        envs = dict(list(envs.items())[-MAX_ENTRIES:])
        specs = dict(list(specs.items())[-MAX_ENTRIES:])
        data = json.dumps({"environments": envs, "specs": specs}, sort_keys=False).encode("utf-8")
        temp = self._path.with_name(f".{INDEX_NAME}.{secrets.token_hex(6)}.tmp")
        try:
            with temp.open("xb") as handle:
                handle.write(data)
            os.replace(temp, self._path)
        except OSError as exc:
            with contextlib.suppress(OSError):
                temp.unlink()
            raise BoundaryError(ErrorCode.INTERNAL_ERROR, "the environment location index cannot be written") from exc

    @contextlib.contextmanager
    def _editing(self) -> Iterator[tuple[dict[str, str], dict[str, str]]]:
        with self._lock:
            envs, specs = self._load()
            yield envs, specs
            self._save(envs, specs)

    def remember(self, environment_id: str, path: str, spec_id: str | None = None) -> None:
        """Record where ``environment_id`` was inspected (and which environment owns ``spec_id``)."""
        if not _env_id(environment_id):
            return
        view = _VIEW.get()
        if view is not None:  # a remote caller's own view: the shared table is never rewritten
            with self._lock:
                _bounded_put(view.environments, environment_id, os.path.abspath(path))
                if spec_id is not None and _spec_id(spec_id):
                    _bounded_put(view.specs, spec_id, environment_id)
            return
        with self._editing() as (envs, specs):
            envs.pop(environment_id, None)
            envs[environment_id] = os.path.abspath(path)
            if spec_id is not None and _spec_id(spec_id):
                specs.pop(spec_id, None)
                specs[spec_id] = environment_id

    def path_of(self, environment_id: str) -> str | None:
        """The recorded path of ``environment_id`` re-resolved inside the approved roots, or ``None``.

        With a scope (the composition always passes one), the entry is resolved again through
        BM-01's ``SafePath`` before it is returned: an entry outside every approved root, or one
        that now reaches outside through a link, is treated as unknown. Every spec read, snapshot
        and hidden-material read therefore starts from a path inside the roots.
        """
        view = _VIEW.get()
        with self._lock:
            found = view.environments.get(environment_id) if view is not None else self._load()[0].get(environment_id)
        if found is None or self._scope is None:
            return found
        from ontral_boundary.workspace.safepath import SafePath  # noqa: PLC0415

        try:
            return str(SafePath.resolve(self._scope, found).path)
        except BoundaryError:
            return None

    def environment_of_spec(self, spec_id: str) -> str | None:
        """The environment whose inspection last reported ``spec_id``, or ``None``."""
        view = _VIEW.get()
        with self._lock:
            if view is not None:
                return view.specs.get(spec_id)
            return self._load()[1].get(spec_id)

    def locate(self, environment_id: str) -> str:
        """``path_of`` for BM-08's ``InspectionVerifier``; NOT_FOUND when unknown."""
        found = self.path_of(environment_id)
        if found is None:
            raise BoundaryError(
                ErrorCode.NOT_FOUND,
                "this environment was not inspected from this state directory inside the approved roots; "
                "inspect it first",
            )
        return found


__all__ = ["INDEX_NAME", "LOCAL_RUN", "LocationIndex", "PrincipalView"]
