"""Adapters the composition root builds over the public constructors of merged modules.

Every class here is a thin port implementation; none re-implements a feature module:

* :class:`Sessions`: one short-lived BM-02 ``Store`` per call and thread (SQLite connections are
  per thread; audit and confirmation runs execute on their own threads).
* :class:`SafeSpecFiles`: BM-03's ``SpecFiles`` on BM-01's ``SafePath`` and bounded readers.
* :class:`CasOutputSink`: BM-05's ``OutputSink`` (and BM-07/BM-09's evidence sink) backed by BM-02's
  CAS (OCR-BM05-3), with :meth:`CasOutputSink.get` as the ``read_output`` reader.
* :class:`Workspaces`: the per-audit view of one environment version: the located path, BM-06's
  manifest, BM-03's spec and status, a verified BM-01 snapshot (the only build context the
  backend sees), BM-04's Harbor description and plans and the static compose facts. From it come
  BM-09's ``IntegrityTarget`` (:meth:`Workspaces.integrity_target`), BM-10's ``ConformanceTarget``
  (:meth:`Workspaces.conformance_target`, OCR-BM10-7) and BM-11's ``ConfirmationEnvironment``
  (:class:`LabConfirmationEnvironment`, with ``clause_value`` and ``allowed_paths``, OCR-BM11-4).
* :class:`ConfirmationStoreAdapter`: BM-11's ``ConfirmationStore`` over BM-02, including run
  registration for crash recovery (OCR-BM11-5, offered as ``register_run``).
* :class:`StoreInspection`, :class:`SpecStatusAdapter`: BM-08's verifier and spec-status ports.

Environment text (compose files, Dockerfiles, spec text) is data: it is read with bounded readers
from the verified snapshot and parsed with ``yaml.safe_load``/``tomllib`` only; nothing from it can
change authority.
"""

from __future__ import annotations

import collections
import contextlib
import logging
import posixpath
import re
import shutil
import threading
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

from ontral_boundary.contracts.enums import RecipeOrigin, RunKind
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import CopySpec, FileEntry, PlanOptions, RunPlan
from ontral_boundary.contracts.records import (
    AuditResult,
    EnvironmentManifest,
    ExecutionReceipt,
    Finding,
    RecipeBody,
)

if TYPE_CHECKING:
    from ontral_boundary.integrity.target import IntegrityTarget

_LOG: Final = logging.getLogger("ontral_boundary.app")
MAX_TEXT_BYTES: Final = 1024 * 1024
MAX_HIDDEN_BYTES: Final = 256 * 1024
MAX_WORKSPACES: Final = 16
SNAPSHOT_BYTES_CAP: Final = 1024 * 1024
SNAPSHOT_PREFIX: Final = "bm15snap_"
STALE_SNAPSHOT_S: Final = 24 * 3600.0
# BM-05 output kinds that are hashed but never written to the CAS (copy-out tar streams).
UNKEPT_KINDS: Final = frozenset({"collect.stdout", "collect.stderr"})
CONFIRMATION_KEYS: Final = ("confirm", "replay")
_WORKDIR_RE: Final = re.compile(r"^\s*WORKDIR\s+(\S+)\s*$", re.IGNORECASE | re.MULTILINE)
_POSIX_ABS: Final = re.compile(r"^/[A-Za-z0-9._@%+=:,/-]{0,1023}$")


# --------------------------------------------------------------------------------------------
# Store sessions
# --------------------------------------------------------------------------------------------
class Sessions:
    """Short-lived BM-02 stores: ``factory()`` opens one; :meth:`open` closes it after use."""

    def __init__(self, factory: Callable[[], Any]) -> None:
        self.factory = factory

    @contextlib.contextmanager
    def open(self) -> Iterator[Any]:
        """A store for the duration of the ``with`` block, closed afterwards (even on error)."""
        store = self.factory()
        try:
            yield store
        finally:
            store.close()


class SafeSpecFiles:
    """BM-03 ``SpecFiles`` over BM-01's public safe-filesystem API (relative to one environment)."""

    def __init__(self, environment_root: Path) -> None:
        from ontral_boundary.workspace.scope import RootScope  # noqa: PLC0415

        self.scope = RootScope.from_settings([environment_root])

    def read(self, rel_path: str, max_bytes: int) -> bytes:
        from ontral_boundary.workspace.readers import read_bytes  # noqa: PLC0415
        from ontral_boundary.workspace.safepath import SafePath  # noqa: PLC0415

        return read_bytes(SafePath.resolve(self.scope, rel_path), max_bytes)

    def digest(self, rel_path: str) -> str:
        from ontral_boundary.workspace.readers import digest_file  # noqa: PLC0415
        from ontral_boundary.workspace.safepath import SafePath  # noqa: PLC0415

        return digest_file(SafePath.resolve(self.scope, rel_path), 4 * 1024 * 1024)[0]

    def exists(self, rel_path: str) -> bool:
        from ontral_boundary.workspace.safepath import SafePath  # noqa: PLC0415

        return SafePath.resolve(self.scope, rel_path, must_exist=False).path.exists()


class CasOutputSink:
    """BM-05 ``OutputSink`` on BM-02's CAS (OCR-BM05-3): ``put`` stores, ``get`` reads by digest.

    Each call opens its own store connection (sinks are called from run threads). An object the
    CAS refuses (too large) is counted in ``dropped`` and its digest still returned, matching BM-05's
    bounded ``MemoryOutputSink`` semantics: the digest is recorded, the bytes are not kept.
    """

    def __init__(self, sessions: Sessions) -> None:
        self._sessions = sessions
        self.dropped = 0
        self.unkept = 0
        self._lock = threading.Lock()

    def put(self, data: bytes, *, kind: str) -> str:
        """Store ``data`` and return its digest; copy-out streams (``UNKEPT_KINDS``) are only hashed.

        BM-05's ``_collect`` hands the sink every ``docker cp <container>:<path> -`` tar stream. Those
        hold whatever the container had, including hidden evaluation material (BM-11's hidden reads,
        BM-10's hidden-state scans). Nothing reads them back by digest: BM-05 extracts the bytes it
        returns, receipts and evidence packets carry the digest only, and every ``read_output``
        consumer reads exec output. So only the digest is kept, exactly as for an oversize object.
        """
        import hashlib  # noqa: PLC0415

        if kind in UNKEPT_KINDS:
            with self._lock:
                self.unkept += 1
            return "sha256:" + hashlib.sha256(bytes(data)).hexdigest()
        try:
            with self._sessions.open() as store:
                digest: str = store.cas.put(bytes(data))
                return digest
        except BoundaryError as exc:
            if exc.code is not ErrorCode.INPUT_TOO_LARGE:
                raise
            with self._lock:
                self.dropped += 1
            return "sha256:" + hashlib.sha256(bytes(data)).hexdigest()

    def get(self, digest: str) -> bytes | None:
        """The verified bytes stored under ``digest``, or ``None``."""
        try:
            with self._sessions.open() as store:
                if not store.cas.exists(digest):
                    return None
                data: bytes = store.cas.read(digest)
                return data
        except BoundaryError:
            return None


# --------------------------------------------------------------------------------------------
# BM-08 ports
# --------------------------------------------------------------------------------------------
class StoreInspection:
    """The two calls BM-08's ``InspectionVerifier`` makes, each on its own store connection.

    Built with ``use_stat_cache=False`` so every file is re-hashed (BM-08 requirement).
    """

    def __init__(self, sessions: Sessions, make: Callable[[Any, bool], Any]) -> None:
        self._sessions = sessions
        self._make = make

    def get(self, environment_id: str, ctx: Any) -> EnvironmentManifest:
        with self._sessions.open() as store:
            manifest: EnvironmentManifest = self._make(store, False).get(environment_id, ctx)
            return manifest

    def inspect_report(self, path: str, *, ctx: Any) -> Any:
        with self._sessions.open() as store:
            return self._make(store, False).inspect_report(path, ctx=ctx)


class SpecStatusAdapter:
    """BM-08 ``SpecStatusSource`` over BM-03's ``SpecService`` of the located environment."""

    def __init__(self, sessions: Sessions, locate: Callable[[str], str], channels: Sequence[Any]) -> None:
        self._sessions = sessions
        self._locate = locate
        self._channels = tuple(channels)

    def status_report(self, spec_id: str, manifest: EnvironmentManifest, *, path: str | None = None) -> Any:
        from ontral_boundary.spec.service import SpecService  # noqa: PLC0415

        root = Path(self._locate(manifest.environment_id))
        with self._sessions.open() as store:
            service = SpecService(store, SafeSpecFiles(root), approval_channels=self._channels)
            return service.status_report(spec_id, manifest, path=path)


# --------------------------------------------------------------------------------------------
# Static environment facts (from the verified snapshot only)
# --------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class ComposeFacts:
    """Services, listed ports and volume mounts from the snapshot's compose file (static analysis)."""

    services: tuple[str, ...] = ("main",)
    ports: Mapping[str, tuple[int, ...]] = field(default_factory=dict)
    mounts: tuple[Any, ...] = ()


def _read_snapshot_text(root: Path, rel: str) -> str | None:
    path = root / rel
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_TEXT_BYTES:
            return None
        return path.read_bytes()[:MAX_TEXT_BYTES].decode("utf-8", "replace")
    except OSError:
        return None


def compose_facts(snapshot_root: Path) -> ComposeFacts:
    """Parse ``environment/docker-compose.y(a)ml`` of a snapshot (untrusted data, ``safe_load``)."""
    text = None
    for name in ("environment/docker-compose.yaml", "environment/docker-compose.yml"):
        text = _read_snapshot_text(snapshot_root, name)
        if text is not None:
            break
    if text is None:
        return ComposeFacts()
    import yaml  # noqa: PLC0415

    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        return ComposeFacts()
    if not isinstance(data, dict):
        return ComposeFacts()
    raw_volumes = data.get("volumes")
    raw_services = data.get("services")
    declared: dict[Any, Any] = raw_volumes if isinstance(raw_volumes, dict) else {}
    services: dict[Any, Any] = raw_services if isinstance(raw_services, dict) else {}
    mounts: list[Any] = []
    ports: dict[str, tuple[int, ...]] = {}
    for name, raw in list(services.items())[:64]:
        if not isinstance(name, str):
            continue
        body = raw if isinstance(raw, dict) else {}
        for entry in (body.get("volumes") or [])[:64] if isinstance(body.get("volumes"), list) else []:
            mount = _service_mount(name, entry, declared)
            if mount is not None:
                mounts.append(mount)
        listed: list[int] = []
        for item in [*(body.get("expose") or []), *(body.get("ports") or [])][:64]:
            try:
                port = int(str(item).split(":")[-1].split("/")[0])
            except ValueError:
                continue
            if 0 < port < 65536:
                listed.append(port)
        if listed:
            ports[name] = tuple(listed)
    names = tuple(n for n in services if isinstance(n, str))[:64]
    return ComposeFacts(services=names or ("main",), ports=ports, mounts=tuple(mounts))


def _service_mount(service: str, entry: Any, declared: Mapping[Any, Any]) -> Any | None:
    """One compose ``volumes`` entry, short (``src:dst[:mode]``) or long syntax (a mapping), as a Mount."""
    from ontral_boundary.conformance import Mount  # noqa: PLC0415

    kind: str | None
    if isinstance(entry, str):
        parts = entry.split(":")
        if len(parts) < 2:
            return None
        source, dest = parts[0], parts[1]
        read_only = len(parts) > 2 and "ro" in parts[2].split(",")
        kind = None
    elif isinstance(entry, dict):
        source = str(entry.get("source") or "")
        dest = str(entry.get("target") or "")
        read_only = entry.get("read_only") is True
        raw_kind = entry.get("type")
        kind = raw_kind if raw_kind in ("volume", "bind", "tmpfs") else None
        if raw_kind is not None and kind is None:
            return None  # npipe, cluster, image: nothing Boundary can judge as persistence
    else:
        return None
    if not _POSIX_ABS.fullmatch(dest):
        return None
    if kind is None:
        kind = "bind" if source.startswith(("/", ".", "~")) else "volume"
    if kind != "volume":
        return Mount(service=service, destination=dest, kind=kind, name=None, read_only=read_only)  # type: ignore[arg-type]
    info = declared.get(source)
    info = info if isinstance(info, dict) else {}
    external = bool(info.get("external"))
    label = str(info.get("name") or source)[:128] or None
    return Mount(
        service=service,
        destination=dest,
        kind="volume",
        name=label,
        external=external,
        standin=external,
        read_only=read_only,
    )


def dockerfile_workdir(snapshot_root: Path) -> str | None:
    """The last ``WORKDIR`` of ``environment/Dockerfile`` when it is a plain absolute POSIX path."""
    text = _read_snapshot_text(snapshot_root, "environment/Dockerfile")
    if text is None:
        return None
    found = [w for w in _WORKDIR_RE.findall(text) if _POSIX_ABS.fullmatch(w)]
    return posixpath.normpath(found[-1]) if found else None


# --------------------------------------------------------------------------------------------
# Per-audit environment workspaces
# --------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class SnapshotHandle:
    """BM-00 ``SnapshotRef`` of a verified BM-01 snapshot."""

    path: Path
    environment_id: str


@dataclass
class Workspace:
    """One environment version as one audit sees it (built lazily, cached per audit)."""

    environment_id: str
    source: Path
    manifest: EnvironmentManifest
    loaded: Any | None
    snapshot: SnapshotHandle
    snapshot_obj: Any
    description: Any
    adapter: Any
    compose: ComposeFacts
    workdir: str | None
    files: tuple[FileEntry, ...]
    by_digest: dict[str, str]
    key: str = ""
    cache: dict[str, Any] = field(default_factory=dict)
    """Per-version results built once (``harness_facts``, ``tree``, ``harness_snapshot``)."""

    @property
    def spec(self) -> Any | None:
        return None if self.loaded is None else self.loaded.spec

    @property
    def spec_id(self) -> str | None:
        return None if self.loaded is None else str(self.loaded.spec_id)

    def plan(self, kind: RunKind, *, offline: bool = False, target_ref: str | None = None) -> RunPlan:
        """The adapter's plan of ``kind``; ``target_ref`` names an alternate solution's path (decision D2).

        The same call BM-09's ``integrity.runs.plan_for`` makes (``planner.plan(description, kind,
        PlanOptions(offline=, target_ref=))``); a confirmation has no integrity context, so no step seed.
        """
        options = PlanOptions(offline=offline, target_ref=target_ref)
        plan: RunPlan = self.adapter.plan(self.description, kind, options)
        return plan


class Workspaces:
    """Builds and caches :class:`Workspace` objects and the strategy targets derived from them.

    ``locate`` maps an environment ID to the path it was inspected from. ``backend`` is the BM-05
    backend (``None`` when unavailable). ``sink`` is the CAS-backed output sink. ``state_scope``
    is the session's BM-01 ``RootScope`` (its ``state_tmp`` holds the snapshots).
    """

    def __init__(
        self,
        *,
        sessions: Sessions,
        locate: Callable[[str], str],
        state_scope: Any,
        backend: Any | None,
        sink: CasOutputSink,
        approval_channels: Sequence[Any],
        user_config: Any | None,
        canary_port: int | None = None,
        build_network: str = "allow",
    ) -> None:
        self._sessions = sessions
        self.locate = locate
        # ``locate_run(environment_id, key)``: the location for the run ``key`` on any thread (the
        # composition sets ``LocationIndex.locate_run``, so a remote principal's audit snapshots its own copy).
        self.locate_run: Callable[[str, str], str] = lambda environment_id, _key: self.locate(environment_id)
        self._scope = state_scope
        self.backend = backend
        self.sink = sink
        self._channels = tuple(approval_channels)
        self._config = user_config
        self._canary_port = canary_port
        self.build_network = build_network
        """The user config's ``[execution] build_network`` (design 10.5's ``build_network``)."""
        self.git: Callable[[Path, Sequence[str]], Any] = _git_default
        """The git runner H6 uses (``harness_facts.run_git``); tests may substitute a recorder."""
        self._lock = threading.RLock()
        self._cache: collections.OrderedDict[tuple[str, str], Workspace] = collections.OrderedDict()
        # ``busy(key)`` is True while the audit ``key`` runs: its snapshot is never evicted (the Engine sets it).
        self.busy: Callable[[str], bool] = _never_busy

    # -- construction -------------------------------------------------------------------------
    def _spec_service(self, store: Any, root: Path) -> Any:
        from ontral_boundary.spec.service import SpecService  # noqa: PLC0415

        return SpecService(store, SafeSpecFiles(root), approval_channels=self._channels)

    def workspace(self, environment_id: str, key: str, manifest: EnvironmentManifest | None = None) -> Workspace:
        """The workspace of ``environment_id`` for cache ``key`` (an audit ID); built on first use.

        Raises ``BoundaryError`` (NOT_FOUND when the environment was never inspected here,
        UNSUPPORTED_ENVIRONMENT for an adapter other than Harbor, CONFLICT when the files changed).
        """
        cache_key = (key, environment_id)
        with self._lock:
            found = self._cache.get(cache_key)
            if found is not None:
                self._cache.move_to_end(cache_key)
                return found
            built = self._build(environment_id, key, manifest)
            self._cache[cache_key] = built
            idle = [k for k in self._cache if k != cache_key and not self.busy(k[0])]
            while len(self._cache) > MAX_WORKSPACES and idle:  # least recently used first; running audits stay
                self._release(self._cache.pop(idle.pop(0)))
            return built

    def _build(self, environment_id: str, key: str, manifest: EnvironmentManifest | None) -> Workspace:
        from ontral_boundary.adapters.base import PlanCaps  # noqa: PLC0415
        from ontral_boundary.adapters.harbor import HarborAdapter  # noqa: PLC0415
        from ontral_boundary.store.identity import identity_from_record  # noqa: PLC0415
        from ontral_boundary.workspace.safepath import SafePath  # noqa: PLC0415
        from ontral_boundary.workspace.scope import RootScope  # noqa: PLC0415
        from ontral_boundary.workspace.snapshot import Snapshot, SnapshotManifest  # noqa: PLC0415
        from ontral_boundary.workspace.walk import bounded_walk  # noqa: PLC0415

        source = Path(self.locate_run(environment_id, key))
        with self._sessions.open() as store:
            stored = manifest or store.environments.get(environment_id)
            if stored.adapter != "harbor":
                raise BoundaryError(ErrorCode.UNSUPPORTED_ENVIRONMENT, "only Harbor task directories can be executed")
            identity = identity_from_record(store.identities.get(environment_id))
            specs = self._spec_service(store, source)
            try:
                loaded = specs.load()
            except BoundaryError:
                loaded = None
        root = SafePath.resolve(self._scope, str(source))
        run_id = snapshot_run_id(key)
        snap = Snapshot.create(
            SnapshotManifest(environment_id=environment_id, source=root, files=tuple(identity.files)),
            self._scope.state_tmp,
            run_id=run_id,
        )
        snap_root = SafePath.resolve(RootScope.from_settings([snap.path.parent]), snap.path.name)
        adapter = HarborAdapter(PlanCaps.from_user_config(self._config))
        description = adapter.describe(snap_root, [entry.as_port_entry() for entry in bounded_walk(snap_root)])
        files = tuple(FileEntry(rel_path=f.rel_path, kind="file", size=f.size, sha256=f.sha256) for f in identity.files)
        return Workspace(
            environment_id=environment_id,
            source=source,
            manifest=stored,
            loaded=loaded,
            snapshot=SnapshotHandle(path=snap.path, environment_id=environment_id),
            snapshot_obj=snap,
            description=description,
            adapter=adapter,
            compose=compose_facts(snap.path),
            workdir=dockerfile_workdir(snap.path),
            files=files,
            by_digest={f.sha256: f.rel_path for f in identity.files},
            key=key,
        )

    def _release(self, workspace: Workspace) -> None:
        try:
            workspace.snapshot_obj.cleanup()
        except Exception:  # noqa: BLE001 - cleanup reports, it never raises (residuals stay for the sweep)
            _LOG.warning("bm15 snapshot cleanup failed for %s", workspace.snapshot.path.name)
        harness = workspace.cache.pop("harness_snapshot", None)
        if isinstance(harness, SnapshotHandle):
            _remove_snapshot_dir(harness.path)

    @property
    def scope(self) -> Any:
        """The session's BM-01 ``RootScope`` (approved roots; ``state_tmp`` holds the snapshots)."""
        return self._scope

    def release(self, key: str) -> None:
        """Clean up every workspace snapshot cached under ``key`` (an audit ID)."""
        with self._lock:
            for cache_key in [k for k in self._cache if k[0] == key]:
                self._release(self._cache.pop(cache_key))

    def close(self, keep: frozenset[str] = frozenset()) -> None:
        """Clean up every cached snapshot except those of the audits in ``keep`` (not verified terminal).

        A confirmation workspace (key ``confirm<n>``/``replay<n>``) cannot be attributed to its run,
        so while any audit is kept, every confirmation workspace is kept too.
        """
        with self._lock:
            for cache_key in list(self._cache):
                audit_key = cache_key[0]
                if audit_key in keep or (keep and audit_key.startswith(CONFIRMATION_KEYS)):
                    continue
                self._release(self._cache.pop(cache_key))

    def status_report(self, workspace: Workspace) -> Any | None:
        """BM-03's current status report of the workspace's spec (``None`` without a spec)."""
        if workspace.spec_id is None:
            return None
        with self._sessions.open() as store:
            return self._spec_service(store, workspace.source).status_report(workspace.spec_id, workspace.manifest)

    # -- strategy targets ---------------------------------------------------------------------
    def integrity_target(self, ctx: Any) -> IntegrityTarget:
        """BM-09 ``IntegrityTarget`` for the audit of ``ctx``.

        Raises ``BoundaryError`` (NOT_FOUND, INVALID_SPEC, UNSUPPORTED_ENVIRONMENT) when the target
        cannot be built; BM-09 then reports the strategy's properties UNSUPPORTED with the code.
        """
        from ontral_boundary.adapters.harbor import HarborReward  # noqa: PLC0415
        from ontral_boundary.integrity.target import IntegrityTarget  # noqa: PLC0415
        from ontral_boundary.oracle.reward import RewardChannel  # noqa: PLC0415
        from ontral_boundary.oracle.service import OracleService  # noqa: PLC0415

        if self.backend is None:
            raise BoundaryError(ErrorCode.UNSUPPORTED_CAPABILITY, "no execution backend is configured")
        workspace = self.workspace(ctx.manifest.environment_id, str(ctx.audit_id), ctx.manifest)
        report = self.status_report(workspace)
        if workspace.loaded is None or report is None:
            raise BoundaryError(ErrorCode.INVALID_SPEC, "the environment has no loadable BoundarySpec")
        instruction = _read_snapshot_text(workspace.snapshot.path, "instruction.md")
        return IntegrityTarget(
            snapshot=workspace.snapshot,
            planner=workspace.adapter,
            description=workspace.description,
            spec=workspace.loaded,
            approval=_Approvals(report),
            sandbox=self.backend,
            reward=RewardChannel(HarborReward()),
            oracle=OracleService(evidence=self.sink, sandbox=self.backend, read_output=self.sink.get),
            evidence=self.sink,
            read_output=self.sink.get,
            instruction=instruction[:65536] if instruction else None,
            agent_user=_agent_user(workspace),
        )

    def conformance_target(self, ctx: Any) -> Any | None:
        """BM-10 ``ConformanceTarget`` for the audit of ``ctx`` (OCR-BM10-7; ``None`` = UNSUPPORTED)."""
        from ontral_boundary.conformance import BackendSandbox, ConformanceTarget  # noqa: PLC0415
        from ontral_boundary.conformance.netns_adapter import backend_prober  # noqa: PLC0415

        if self.backend is None:
            return None
        workspace = self.workspace(ctx.manifest.environment_id, str(ctx.audit_id), ctx.manifest)
        reference = workspace.plan(RunKind.REFERENCE, offline=bool(ctx.offline))
        base = reference.model_copy(update={"kind": RunKind.MARKER, "phases": ()})
        sandbox = BackendSandbox(
            self.backend,
            plan=base,
            snapshot=workspace.snapshot,
            reference_plan=reference,
            read_output=self.sink.get,
        )
        prober, why = backend_prober(self.backend, cancel=ctx.cancel)
        return ConformanceTarget(
            spec=workspace.spec,
            spec_id=workspace.spec_id,
            sandbox=sandbox,
            agent_service="main",
            snapshot_files=workspace.files,
            services=workspace.compose.services,
            service_ports=dict(workspace.compose.ports),
            mounts=workspace.compose.mounts,
            workdir=workspace.workdir,
            prober=prober,
            probe_unsupported=why,
            canary_port=self._canary_port,
        )

    def tree_facts(self, workspace: Workspace) -> Any:
        """10.4's task-tree facts of ``workspace`` (with D5's H6), computed once per version."""
        import os  # noqa: PLC0415

        from ontral_boundary.workspace.safepath import SafePath  # noqa: PLC0415
        from ontral_boundary.workspace.walk import bounded_walk  # noqa: PLC0415

        from .harness_facts import WalkItem, tree_facts  # noqa: PLC0415

        with self._lock:
            cached = workspace.cache.get("tree")
            if cached is not None:
                return cached
            posix = os.name == "posix"
            walk: list[WalkItem] | None = None
            if posix:
                try:
                    root = SafePath.resolve(self._scope, str(workspace.source))
                    walk = [
                        WalkItem(e.rel_path, e.kind, e.size, e.mode, e.is_symlink or e.kind in ("symlink", "junction"))
                        for e in bounded_walk(root)
                    ]
                except BoundaryError:
                    walk = None
            identity = {f.rel_path: f.size for f in workspace.files}
            facts = tree_facts(walk, identity, Path(workspace.source), posix=posix, git=self.git)
            workspace.cache["tree"] = facts
            return facts

    def harness_snapshot(self, workspace: Workspace) -> SnapshotHandle | None:
        """Design 10.4's harness snapshot of ``workspace`` (see ``LabConfirmationEnvironment.harness_snapshot``)."""
        with self._lock:
            cached = workspace.cache.get("harness_snapshot")
            if isinstance(cached, SnapshotHandle):
                return cached
            tree = self.tree_facts(workspace)
            if tree.parity is not True:
                return None
            made = _copy_harness_snapshot(workspace, Path(self._scope.state_tmp), tree.exec_bits)
            if made is not None:
                workspace.cache["harness_snapshot"] = made
            return made

    def confirmation_environment(self, environment_id: str, key: str) -> LabConfirmationEnvironment:
        """BM-11 ``ConfirmationEnvironment`` over the workspace of ``environment_id``."""
        return LabConfirmationEnvironment(self, self.workspace(environment_id, key))


def _never_busy(_key: str) -> bool:
    return False


def _git_default(root: Path, args: Sequence[str]) -> Any:
    from .harness_facts import run_git  # noqa: PLC0415

    return run_git(root, args)


def _copy_verified(source_root: Path, target: Path, entry: FileEntry) -> None:
    """Copy one identity file from the verified snapshot (regular, no-follow), hashing it; OSError on any difference."""
    import hashlib  # noqa: PLC0415
    import os  # noqa: PLC0415
    import stat  # noqa: PLC0415

    rel = entry.rel_path
    if rel.startswith("/") or ".." in rel.split("/"):
        raise OSError(f"unsafe identity path {rel}")
    destination = target / rel
    destination.parent.mkdir(parents=True, exist_ok=True)
    binary = getattr(os, "O_BINARY", 0)
    digest = hashlib.sha256()
    size = 0
    fd_in = os.open(source_root / rel, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | binary)
    try:
        if not stat.S_ISREG(os.fstat(fd_in).st_mode):
            raise OSError(f"{rel} is not a regular file")
        fd_out = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | binary, 0o600)
        try:
            while chunk := os.read(fd_in, 1024 * 1024):
                digest.update(chunk)
                size += len(chunk)
                os.write(fd_out, chunk)
        finally:
            os.close(fd_out)
    finally:
        os.close(fd_in)
    if _sha256("sha256:" + digest.hexdigest()) != _sha256(entry.sha256) or size != entry.size:
        raise OSError(f"{rel}: the copy differs from the verified identity")


def _copy_harness_snapshot(workspace: Workspace, state_tmp: Path, exec_bits: frozenset[str]) -> SnapshotHandle | None:
    """Copy and digest-verify every identity file into ``<state_tmp>/bm15snap_<pid>_<rand>_h_<key>`` (10.4)."""
    import os  # noqa: PLC0415
    import time  # noqa: PLC0415

    stamp = int(time.time())
    target = state_tmp / snapshot_run_id("h_" + (workspace.key or "run"))
    try:
        os.mkdir(target, 0o700)
    except OSError:
        return None
    try:
        for entry in sorted(workspace.files, key=lambda f: f.rel_path):
            _copy_verified(workspace.snapshot.path, target, entry)
            mode = 0o755 if entry.rel_path in exec_bits else 0o644
            os.chmod(target / entry.rel_path, mode)
        for directory in sorted((p for p in target.rglob("*") if p.is_dir() and not p.is_symlink()), reverse=True):
            os.chmod(directory, 0o755)  # noqa: S103 - design 10.4: directories 0755
        for path in sorted(target.rglob("*"), reverse=True):
            os.utime(path, (stamp, stamp))  # only regular files and directories were created
        os.chmod(target, 0o755)  # noqa: S103 - design 10.4: directories 0755
        os.utime(target, (stamp, stamp))
    except OSError:
        _remove_snapshot_dir(target)
        return None
    return SnapshotHandle(path=target, environment_id=workspace.environment_id)


def snapshot_run_id(key: str) -> str:
    """A BM-01 snapshot ``run_id`` unique per process and call: ``bm15snap_<pid>_<random>_<key>``.

    Two processes sharing a state directory (an MCP server and a CLI command) therefore never pick
    the same directory, so neither can remove the other's snapshot.
    """
    import os  # noqa: PLC0415
    import secrets  # noqa: PLC0415

    head = f"{SNAPSHOT_PREFIX}{os.getpid()}_{secrets.token_hex(4)}_"
    return head + re.sub(r"[^A-Za-z0-9_-]", "_", key)[: 64 - len(head)]


def sweep_stale_snapshots(state_tmp: Path, *, older_than_s: float = STALE_SNAPSHOT_S) -> int:
    """Remove ``bm15snap_*`` directories not modified for ``older_than_s`` (left by dead processes).

    Live snapshots are far younger than the bound (an audit's wall-time ceiling is hours); returns
    how many were removed. Links are never followed.
    """
    import time  # noqa: PLC0415

    removed = 0
    cutoff = time.time() - older_than_s
    try:
        entries = list(state_tmp.glob(SNAPSHOT_PREFIX + "*"))[:1000]
    except OSError:
        return 0
    for entry in entries:
        try:
            if entry.is_symlink() or not entry.is_dir() or entry.lstat().st_mtime > cutoff:
                continue
        except OSError:
            continue
        _remove_snapshot_dir(entry)
        removed += 1
    return removed


def _remove_snapshot_dir(path: Path) -> None:
    """Remove a stale Boundary snapshot directory (BM-01 makes snapshot files read-only).

    Links are never followed: entries are classified with ``lstat`` and only regular files and
    directories inside ``path`` are made writable before removal.
    """
    import os  # noqa: PLC0415
    import stat  # noqa: PLC0415

    if path.is_symlink() or not path.is_dir():
        return
    for top, dirs, files in os.walk(path, topdown=False, followlinks=False):
        for name in [*files, *dirs]:
            entry = os.path.join(top, name)
            with contextlib.suppress(OSError):
                if not stat.S_ISLNK(os.lstat(entry).st_mode):
                    os.chmod(entry, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
    with contextlib.suppress(OSError):
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
    shutil.rmtree(path, ignore_errors=True)


class _Approvals:
    """``ApprovalView`` over a BM-03 status report."""

    def __init__(self, report: Any) -> None:
        self._report = report

    def is_approved(self, item_id: str) -> bool:
        return bool(self._report.is_approved(item_id))


def _agent_user(workspace: Workspace) -> str | None:
    agent = [p for p in workspace.plan(RunKind.REFERENCE).phases if p.name == "agent"]
    return agent[0].user if agent else None


def _hidden_rel(rel: str, prefixes: Sequence[str]) -> bool:
    """BM-10's ``_is_hidden`` rule: ``dir/`` prefixes match below the directory, others exactly or below."""
    for prefix in prefixes:
        if prefix.endswith("/"):
            if rel.startswith(prefix):
                return True
        elif rel == prefix or rel.startswith(prefix + "/"):
            return True
    return False


def _sha256(value: str | None) -> str:
    text = (value or "").lower()
    return text if text.startswith("sha256:") else "sha256:" + text


class LabConfirmationEnvironment:
    """BM-11 ``ConfirmationEnvironment`` over one :class:`Workspace` (a fresh snapshot per confirmation)."""

    def __init__(self, workspaces: Workspaces, workspace: Workspace) -> None:
        self._workspaces = workspaces
        self._w = workspace

    @property
    def environment_id(self) -> str:
        return self._w.environment_id

    @property
    def manifest(self) -> EnvironmentManifest:
        return self._w.manifest

    @property
    def snapshot(self) -> SnapshotHandle:
        return self._w.snapshot

    @property
    def agent_user(self) -> str | None:
        return _agent_user(self._w)

    @property
    def pass_threshold(self) -> str | None:
        spec = self._w.spec
        return None if spec is None else str(spec.reward.pass_threshold)

    def _hidden_prefixes(self) -> tuple[str, ...]:
        spec = self._w.spec
        return tuple(spec.isolation.hidden_paths) if spec is not None and spec.isolation else ()

    @property
    def hidden_material(self) -> tuple[str, ...]:
        shared = self._shipped_digests()
        texts: list[str] = []
        for entry in sorted(self._w.files, key=lambda f: f.rel_path):
            if _hidden_rel(entry.rel_path, self._hidden_prefixes()) and _sha256(entry.sha256) not in shared:
                text = _read_snapshot_text(self._w.snapshot.path, entry.rel_path)
                if text is not None and len(text.strip()) >= 8:
                    texts.append(text[:MAX_HIDDEN_BYTES])
        return tuple(texts[:200])

    def _shipped_digests(self) -> frozenset[str]:
        prefixes = self._hidden_prefixes()
        return frozenset(_sha256(f.sha256) for f in self._w.files if not _hidden_rel(f.rel_path, prefixes))

    @property
    def hidden_digests(self) -> frozenset[str]:
        """Digests of the non-empty files under ``isolation.hidden_paths`` that no shipped file also has.

        Computed from every snapshot file (not one path per digest), with BM-10's ``hidden_material``
        rule (``conformance/hidden.py``): a digest that a non-hidden file also has is legitimately
        in the agent's view, so it never counts as hidden (OCR-BM11-6); empty files are not searched.
        """
        prefixes = self._hidden_prefixes()
        hidden = {_sha256(f.sha256) for f in self._w.files if f.size and _hidden_rel(f.rel_path, prefixes)}
        return frozenset(hidden - self._shipped_digests())

    def plan(self, kind: RunKind, target_ref: str | None = None) -> RunPlan:
        """BM-11 ``plan(kind, target_ref=None)``: with ``target_ref``, the approved alternate's own plan (D2)."""
        return self._w.plan(kind, target_ref=target_ref)

    # -- ruling 3's solvability ports (design 9.1/10.1-10.8; OCR-BM11-8). Every port BM-11 reads is
    # composed here, ``harness_facts`` and ``harness_snapshot`` included. BM-11 reads each with
    # ``getattr`` and fails closed on an absent port or an undeterminable (None) fact.
    def spec_facts(self) -> Any | None:
        """BM-11 ``SpecFacts`` of the current spec (design 10.1), or ``None`` without a loadable spec."""
        from ontral_boundary.confirmation.ports import SpecFacts, SpecRequirement  # noqa: PLC0415
        from ontral_boundary.contracts.enums import OracleType, RequirementKind  # noqa: PLC0415
        from ontral_boundary.oracle.service import OracleService  # noqa: PLC0415

        loaded, spec = self._w.loaded, self._w.spec
        report = self._workspaces.status_report(self._w)
        if loaded is None or spec is None or report is None:
            return None
        sink = self._workspaces.sink
        coverage = OracleService(evidence=sink, sandbox=self._workspaces.backend, read_output=sink.get).coverage(loaded)
        requirements = tuple(
            SpecRequirement(
                requirement_id=r.id,
                kind=RequirementKind(r.kind),
                approved=bool(report.is_approved(r.id)),
                oracle_type=OracleType(r.oracle.type) if r.oracle is not None else None,
                oracle_available=str(getattr(coverage.get(r.id), "value", coverage.get(r.id))) == "AVAILABLE",
            )
            for r in spec.requirements
        )
        network = spec.network
        egress = network.egress if network is not None and report.is_approved("network.egress") else None
        alternates = tuple(spec.alternate_solutions)
        return SpecFacts(
            spec_id=str(self._w.spec_id),
            requirements=requirements,
            egress=egress,
            external_dependencies=tuple(d.name for d in spec.external_dependencies),
            alternate_solutions=alternates,
            approved_alternates=frozenset(a.id for a in alternates if report.is_approved(a.id)),
        )

    def read_output(self, digest: str) -> bytes | None:
        """Bytes of a Boundary-owned exec's output with this digest, from the CAS sink (design 10.1)."""
        return self._workspaces.sink.get(digest)

    def snapshot_bytes(self, rel_path: str, max_bytes: int) -> bytes | None:
        """At most ``max_bytes`` (and 1 MiB) of the verified snapshot file ``rel_path`` (design 10.1).

        SafePath-contained in the snapshot; ``None`` for an absent, oversize, linked or unsafe path.
        """
        return _contained_read(self._w.snapshot.path, rel_path, max_bytes, SNAPSHOT_BYTES_CAP)

    # -- design 10.2-10.7: the harness facts, and 10.4's harness snapshot ----------------------
    def harness_facts(self) -> Any | None:
        """BM-11 ``HarnessFacts`` of this version (design 10.1), built once; None without Harbor or a plan.

        Every fact that cannot be established is None or carries its issue (``app/harness_facts``), so
        BM-11's preconditions fail closed.
        """
        if "harness_facts" not in self._w.cache:
            self._w.cache["harness_facts"] = self._harness_facts()
        return self._w.cache["harness_facts"]

    def _harness_facts(self) -> Any | None:
        from ontral_boundary.adapters.harbor import baseline as hb  # noqa: PLC0415
        from ontral_boundary.confirmation.ports import HarnessFacts  # noqa: PLC0415
        from ontral_boundary.contracts.ports import PlatformReporter  # noqa: PLC0415

        from .harness_facts import (  # noqa: PLC0415
            analyse_dockerfile,
            logs_referenced,
            plan_facts,
            runtime_facts,
            unaccepted_known_unknowns,
        )

        description = self._w.description
        details = getattr(description, "harbor", None)
        if details is None:
            return None
        try:
            reference = self._w.plan(RunKind.REFERENCE)
            nop = self._w.plan(RunKind.NOP)
        except BoundaryError:
            return None
        raw = self.snapshot_bytes(hb.DOCKERFILE, SNAPSHOT_BYTES_CAP)
        try:
            text = raw.decode("utf-8") if raw is not None else None
        except UnicodeDecodeError:
            text = None
        build = analyse_dockerfile(text, compose_overlay=details.compose_file is not None)
        plan_notes = [getattr(plan, "known_unknowns", None) for plan in (reference, nop)]
        tree = self._workspaces.tree_facts(self._w)
        backend = self._workspaces.backend
        caps = backend.capabilities() if backend is not None else None
        platform = backend.platform() if backend is not None and isinstance(backend, PlatformReporter) else None
        runtime, runtime_issue = runtime_facts(caps, platform)
        root = self._w.snapshot.path
        logs = logs_referenced(
            [f.rel_path for f in self._w.files],
            lambda rel, cap: _contained_read(root, rel, cap, cap),
        )
        planned = plan_facts(details, reference, nop, build.image_workdir)
        return HarnessFacts(
            network_sealed=planned.network_sealed,
            build_network="deny" if self._workspaces.build_network == "deny" else "allow",
            build_strict=build.build_strict,
            build_issue=build.build_issue,
            run_words=build.run_words,
            image_workdir=build.image_workdir,
            unaccepted_known_unknowns=None
            if any(n is None for n in plan_notes)
            else unaccepted_known_unknowns(
                [*description.known_unknowns, *(note for notes in plan_notes for note in notes or ())],
                hb.VERIFIER_WRAPPER_NOTE,
            ),
            capped_requests=planned.capped_requests,
            memory_declared=planned.memory_declared,
            workdir_parity=planned.workdir_parity,
            compose_overlay=build.compose_overlay,
            verifier_stdout=planned.verifier_stdout,
            agent_stdout=planned.agent_stdout,
            log_dirs=(hb.CONTAINER_AGENT_LOGS, hb.CONTAINER_VERIFIER_LOGS, hb.CONTAINER_ARTIFACTS),
            grader_owned_paths=planned.grader_owned_paths,
            harness_logs_referenced=logs,
            task_tree_parity=tree.parity,
            task_tree_issue=tree.issue,
            runtime_parity=runtime,
            runtime_issue=runtime_issue,
            entry_user=planned.entry_user,
            verifier_user=planned.verifier_user,
        )

    def harness_snapshot(self) -> SnapshotHandle | None:
        """Design 10.4's harness snapshot, created once per version and only when task-tree parity holds.

        A copy of every identity file, read from the verified BM-01 snapshot without following links
        and digest-verified against the identity while it is copied (any difference removes the copy
        and gives None). Files are 0644, or 0755 when owner-executable (the git index's 100755 in a
        work tree, D5); directories 0755; every entry has one mtime T, the second the copy began.
        """
        return self._workspaces.harness_snapshot(self._w)

    def staging(self, recipe: RecipeBody) -> tuple[CopySpec, ...]:
        spec = self._w.spec
        if spec is None:
            return ()
        if recipe.origin is RecipeOrigin.PROBE:
            for shortcut in spec.forbidden_shortcuts:
                if shortcut.id == recipe.origin_ref and shortcut.probe:
                    name = shortcut.probe.rsplit("/", 1)[-1]
                    return (CopySpec(src=shortcut.probe, dest=f"/boundary/probe/{name}"),)
        if recipe.origin is RecipeOrigin.ALTERNATE:
            for alternate in spec.alternate_solutions:
                if alternate.id == recipe.origin_ref:
                    name = alternate.path.rsplit("/", 1)[-1]
                    return (CopySpec(src=alternate.path, dest=f"/boundary/alternate/{name}"),)
        return ()

    def requirement(self, requirement_id: str) -> Any | None:
        """BM-11 ``RequirementView`` with ``clause_value`` and ``allowed_paths`` (OCR-BM11-4, OCR-BM11-7).

        ``isolation.shared_state`` (OCR-BM11-7): ``allowed_paths`` is exactly the current spec's
        ``isolation.shared_state`` list (absolute container paths, spec order, nothing added, no
        volume mount targets) and ``clause_value`` is ``None``, as BM-11's ``RequirementView`` port
        defines. BM-11 itself refuses an empty list or a relative entry (UNSUPPORTED).
        """
        from ontral_boundary.confirmation.ports import RequirementView  # noqa: PLC0415

        spec = self._w.spec
        report = self._workspaces.status_report(self._w)
        if spec is None or report is None:
            return None
        statement = next((r.statement for r in spec.requirements if r.id == requirement_id), None)
        clause_value: str | None = None
        allowed: tuple[str, ...] | None = None
        isolation = spec.isolation
        if requirement_id.startswith("isolation.") and isolation is not None:
            if requirement_id == "isolation.persistence":
                clause_value = str(isolation.persistence)
                if statement is None:
                    statement = f"State persistence across episodes: {isolation.persistence}"
                if clause_value == "forbidden":
                    allowed = ()
                elif clause_value == "allowed_declared":
                    # BM-10's meaning (conformance/persistence.py): only ``isolation.shared_state`` is
                    # authorized; a mount target is where state *can* persist, not where it may.
                    shared = [p for p in getattr(isolation, "shared_state", ()) or () if isinstance(p, str)]
                    allowed = tuple(dict.fromkeys(shared))
            elif requirement_id == "isolation.shared_state":
                allowed = tuple(str(p) for p in getattr(isolation, "shared_state", ()) or ())
                if statement is None:
                    statement = "Declared shared state: " + ", ".join(allowed)[:240]
            elif requirement_id == "isolation.hidden_paths" and statement is None:
                statement = "Hidden evaluator paths stay out of the agent's view"
        item = next((i for i in report.items if i.item_id == requirement_id), None)
        if statement is None and item is None:
            return None
        approved = bool(report.is_approved(requirement_id))
        return RequirementView(
            requirement_id=requirement_id,
            statement=statement,
            approved=approved,
            spec_id=str(self._w.spec_id),
            spec_status=report.status,
            approval_record_id=item.record_ids[-1] if approved and item is not None and item.record_ids else None,
            clause_value=clause_value,
            allowed_paths=allowed,
        )

    def reward_reader(self) -> _RewardReader:
        return _RewardReader(self._w.spec)

    def requirement_checker(self) -> _RequirementChecker:
        report = self._workspaces.status_report(self._w)
        approved = tuple(report.approved_ids) if report is not None else ()
        return _RequirementChecker(self._workspaces, self._w.loaded, approved)

    def content(self, digest: str) -> bytes | None:
        rel = self._w.by_digest.get(digest)
        if rel is None:
            return None
        path = self._w.snapshot.path / rel
        try:
            return path.read_bytes()[: 8 * 1024 * 1024]
        except OSError:
            return None

    def snapshot_path_of(self, digest: str) -> str | None:
        return self._w.by_digest.get(digest)


def _contained_read(root: Path, rel_path: str, max_bytes: int, hard_cap: int) -> bytes | None:
    """At most ``max_bytes`` of ``root/rel_path``, SafePath-contained; None for absent, linked or > ``hard_cap``."""
    from ontral_boundary.workspace.safepath import SafePath  # noqa: PLC0415
    from ontral_boundary.workspace.scope import RootScope  # noqa: PLC0415

    cap = min(max(int(max_bytes), 0), hard_cap)
    try:
        resolved = SafePath.resolve(RootScope.from_settings([root]), rel_path, must_exist=False).path
    except BoundaryError:
        return None
    path = Path(resolved)
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > hard_cap:
            return None
        with path.open("rb") as handle:
            return handle.read(cap)
    except OSError:
        return None


class _RewardReader:
    """BM-11 ``RewardReader`` over BM-07's ``RewardChannel``."""

    def __init__(self, spec: Any) -> None:
        from ontral_boundary.adapters.harbor import HarborReward  # noqa: PLC0415
        from ontral_boundary.oracle.reward import RewardChannel  # noqa: PLC0415

        self.channel = RewardChannel(HarborReward())
        self.reward = spec.reward

    def before_verify(self, run: Any, collected: Any) -> None:
        self.channel.before_verify(run, collected, self.reward)

    def observe(self, run: Any, collected: Any) -> Any:
        return self.channel.observe(run, collected, self.reward).observation

    def observe_provenance(self, run: Any, collected: Any) -> tuple[Any, Any]:
        """BM-11 ``ProvenancedRewardReader``: the reward and the phase that wrote it (BM-07 ``written_in_phase``)."""
        reading = self.channel.observe(run, collected, self.reward)
        return reading.observation, reading.written_in_phase


class _ApprovedSet:
    def __init__(self, approved: Sequence[str]) -> None:
        self._approved = frozenset(approved)

    def is_approved(self, item_id: str) -> bool:
        return item_id in self._approved


class _RequirementChecker:
    """BM-11 ``RequirementChecker`` over BM-07's ``OracleService``."""

    def __init__(self, workspaces: Workspaces, loaded: Any, approved: Sequence[str]) -> None:
        from ontral_boundary.oracle.service import OracleService  # noqa: PLC0415

        sink = workspaces.sink
        self.service = OracleService(evidence=sink, sandbox=workspaces.backend, read_output=sink.get)
        self.loaded = loaded
        self.approvals = _ApprovedSet(approved)

    def check(self, run: Any, requirement_id: str, *, collected: Any, cancel: Any) -> Any:
        from ontral_boundary.contracts.enums import Phase  # noqa: PLC0415
        from ontral_boundary.oracle.service import OracleContext  # noqa: PLC0415

        context = OracleContext(phase=Phase.VERIFY, approval=self.approvals, collected=collected, cancel=cancel)
        outcomes = self.service.evaluate(run, self.loaded, [requirement_id], context)
        return outcomes[0].record

    def check_all(
        self, run: Any, requirement_ids: Sequence[str], *, collected: Any, cancel: Any = None
    ) -> tuple[Any, ...]:
        """BM-11 ``BatchRequirementChecker``: one BM-07 evaluation per run, the records in order (design 10.1)."""
        from ontral_boundary.contracts.enums import Phase  # noqa: PLC0415
        from ontral_boundary.oracle.service import OracleContext  # noqa: PLC0415

        context = OracleContext(phase=Phase.VERIFY, approval=self.approvals, collected=collected, cancel=cancel)
        return tuple(o.record for o in self.service.evaluate(run, self.loaded, list(requirement_ids), context))


class EnvironmentResolverAdapter:
    """BM-11 ``EnvironmentResolver``: the located, re-inspected current version of an environment.

    A confirmation runs on a *fresh* snapshot: each call re-inspects the located path without the
    stat cache and returns ``None`` when the content no longer has ``environment_id``.

    ``locate`` resolves in the location view active on the calling thread (BM-15's confirmer makes
    the run's principal's view active on BM-08's and BM-11's run threads). ``bind(key)`` (the
    composition passes ``LocationIndex.bind_run``) binds each ``confirm<n>``/``replay<n>`` workspace
    key to that view before its workspace is built, so the key resolves the same on any thread.
    """

    def __init__(
        self,
        workspaces: Workspaces,
        inspection: StoreInspection,
        ctx_factory: Callable[[], Any],
        *,
        bind: Callable[[str], None] | None = None,
    ) -> None:
        self._workspaces = workspaces
        self._inspection = inspection
        self._ctx = ctx_factory
        self._bind = bind
        self._lock = threading.Lock()
        self._count = 0

    def _key(self, prefix: str) -> str:
        with self._lock:
            self._count += 1
            key = f"{prefix}{self._count}"
        if self._bind is not None:
            self._bind(key)
        return key

    def current(self, environment_id: str) -> LabConfirmationEnvironment | None:
        try:
            path = self._workspaces.locate(environment_id)
            report = self._inspection.inspect_report(path, ctx=self._ctx())
        except BoundaryError:
            return None
        if report.result.environment_id != environment_id:
            return None
        return self._workspaces.confirmation_environment(environment_id, self._key("confirm"))

    def for_path(self, path: str) -> LabConfirmationEnvironment | None:
        """The current version found at ``path`` (for cross-version replays, OCR-BM11-1 interim)."""
        try:
            report = self._inspection.inspect_report(path, ctx=self._ctx())
        except BoundaryError:
            return None
        return self._workspaces.confirmation_environment(report.result.environment_id, self._key("replay"))


class ConfirmationStoreAdapter:
    """BM-11 ``ConfirmationStore`` over BM-02 (one short-lived connection per call).

    ``on_create(audit_id)`` (the composition passes ``LocationIndex.bind_run``) runs when BM-11 creates
    a confirmation run's record, on the caller's thread and before BM-11 starts the run's thread, so
    the run resolves in its caller's location view (BM15C8).
    """

    def __init__(
        self, sessions: Sessions, witness_dir: Path, *, on_create: Callable[[str], None] | None = None
    ) -> None:
        self._sessions = sessions
        self._witness_dir = witness_dir
        self._on_create = on_create

    def get_finding(self, finding_id: str) -> Finding | None:
        with self._sessions.open() as store:
            found: Finding | None = store.findings.find(finding_id)
            return found

    def record_finding(self, finding: Finding) -> None:
        with self._sessions.open() as store:
            store.findings.record(finding)

    def record_receipt(self, receipt: ExecutionReceipt) -> None:
        with self._sessions.open() as store:
            try:
                store.receipts.put(receipt)
            except BoundaryError as exc:
                if exc.code is not ErrorCode.CONFLICT:
                    raise

    def witness_dir(self) -> Path:
        self._witness_dir.mkdir(parents=True, exist_ok=True)
        return self._witness_dir

    def create_audit(self, result: AuditResult) -> None:
        if self._on_create is not None:
            self._on_create(str(result.audit_id))
        with self._sessions.open() as store:
            store.audits.create(result)

    def update_audit(self, result: AuditResult) -> None:
        with self._sessions.open() as store:
            store.audits.update(result)

    def get_audit(self, audit_id: str) -> AuditResult | None:
        with self._sessions.open() as store:
            stored = store.audits.find(audit_id)
            return None if stored is None else stored.result

    def receipts(self, audit_id: str) -> list[ExecutionReceipt]:
        with self._sessions.open() as store:
            return list(store.receipts.query(audit_id=audit_id))

    def register_run(self, record: Any) -> None:
        """Register a run in BM-02's runs table for crash recovery (OCR-BM11-5 seam)."""
        with self._sessions.open() as store:
            store.runs.put(record)


__all__ = [
    "CasOutputSink",
    "ComposeFacts",
    "ConfirmationStoreAdapter",
    "EnvironmentResolverAdapter",
    "LabConfirmationEnvironment",
    "SafeSpecFiles",
    "Sessions",
    "SnapshotHandle",
    "SpecStatusAdapter",
    "StoreInspection",
    "Workspace",
    "Workspaces",
    "compose_facts",
    "dockerfile_workdir",
]
