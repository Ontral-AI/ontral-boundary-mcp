"""``compose(settings) -> Engine``: the only place that instantiates concrete services.

Startup, in order (process state STARTING):

1. load the user config and backend pins (``config.load_effective_config``; invalid config raises
   ``ConfigError`` before anything else is created);
2. build BM-01's ``RootScope`` from the ``--root`` flags and ``[scope]`` (``BroadRootError``, exit 2,
   for a broad root without ``--allow-broad-root``);
3. open BM-02's store once with every approved root (schema and integrity checks: a store that
   fails them refuses startup with STORE_INTEGRITY_ERROR);
4. build BM-05's ``DockerBackend`` from user config only (``BackendConfig``: search path, owner,
   runtime, build network, probe and canary pins; OCR-BM05-14) writing captured output to BM-02's
   CAS (OCR-BM05-3);
5. register the strategies: BM-09's integrity strategies and BM-10's conformance strategies, each
   with the composition root's target resolver (OCR-BM10-7); the model-assisted search only when
   the user config enables a provider;
6. build BM-11's ``ConfirmationService`` (as the audit engine's ``Confirmer``) and
   ``ConfirmationRuns``, BM-08's ``AuditEngine``, and the per-call factories for BM-06, BM-12 and BM-13;
7. run the recovery sweep (``AuditEngine.recover``: BM-02's sweep, then label cleanup), so an
   audit left RUNNING by a dead process is INCOMPLETE before anything is served.

``FakeEngine`` and every other test double are never imported here (ENGINE-COMPOSE-001).
"""

from __future__ import annotations

import getpass
import hashlib
import os
import time
from collections.abc import Callable, Collection
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, cast

import ontral_boundary
from ontral_boundary.contracts.engine import CallContext, CancelToken, Principal
from ontral_boundary.contracts.enums import Surface
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode

from .config import EffectiveConfig, Flags, load_effective_config, resolve_config_dir
from .confirmer import RunScopedConfirmer
from .consent import DeepConsentSubjects, StateDeepConsentLedger, consent_ledger_key
from .engine import Engine
from .locations import LocationIndex
from .wiring import (
    CasOutputSink,
    ConfirmationStoreAdapter,
    EnvironmentResolverAdapter,
    Sessions,
    SpecStatusAdapter,
    StoreInspection,
    Workspaces,
    sweep_stale_snapshots,
)

MCP_PROTOCOL_REVISION: Final = "2026-07-28"
BACKEND_DIR: Final = "backend"
WITNESS_DIR: Final = "witnesses"
EVIDENCE_DIR: Final = "evidence"


@dataclass(frozen=True)
class AppSettings:
    """Startup settings from command-line flags (the user config supplies the rest).

    * ``roots``: ``--root`` flags (default the current directory);
    * ``state_dir``: ``--state-dir`` (default ``<first root>/.boundary``);
    * ``config_dir``: ``--config-dir`` (default ``<user config dir>/ontral-boundary``; also the
      store key's directory);
    * ``allow_broad_root``, ``offline``: the flags of the same name;
    * ``docker_search_path``: where BM-05 looks for the docker CLI (default the user's ``PATH``);
      ``""`` makes the backend unavailable (runtime properties UNSUPPORTED);
    * ``surface``: the calling surface (recorded, never authority).
    """

    roots: tuple[str, ...] = (".",)
    state_dir: str | None = None
    config_dir: str | None = None
    allow_broad_root: bool = False
    offline: bool = False
    docker_search_path: str | None = None
    surface: Surface = Surface.CLI
    warnings: tuple[str, ...] = field(default=())


def local_principal() -> Principal:
    """The local OS user (stdio and CLI callers); never derived from request text."""
    try:
        name = getpass.getuser() or "local"
    except (OSError, KeyError, ImportError):
        name = "local"
    return Principal(kind="local", subject=name[:256])


def _owner_label(state_dir: Path) -> str:
    """A BM-05 owner label stable per state directory (recovery must find the same ``work_dir``)."""
    return "bnd-" + hashlib.sha256(os.fsencode(str(state_dir))).hexdigest()[:16]


@dataclass
class Composition:
    """What :func:`compose` built, for surfaces that need more than the ``Engine``."""

    engine: Engine
    config: EffectiveConfig
    scope: Any
    state_dir: Path
    config_dir: Path
    principal: Principal
    recovery: Any
    backend_config: Any | None

    def context(self, surface: Surface | None = None, *, cancel: CancelToken | None = None) -> CallContext:
        """A ``CallContext`` built from settings and user config only."""
        return CallContext(
            principal=self.principal,
            roots=self.scope,
            authority=self.config.authority,
            cancel=cancel or CancelToken(),
            surface=surface or Surface.CLI,
        )


def _store_factory(state_dir: Path, config_dir: Path, roots: tuple[Path, ...]) -> Callable[[], Any]:
    from ontral_boundary.store.mac import FileKeyProvider  # noqa: PLC0415
    from ontral_boundary.store.store import Store  # noqa: PLC0415

    def open_store() -> Any:
        return Store.open(state_dir, FileKeyProvider(config_dir), approved_roots=list(roots))

    return open_store


BackendFactory = Callable[[Any, CasOutputSink], Any]
"""``(BackendConfig, sink) -> backend``; only tests pass one (the default builds BM-05's ``DockerBackend``)."""


def _backend(
    settings: AppSettings,
    config: EffectiveConfig,
    state_dir: Path,
    sink: CasOutputSink,
    factory: BackendFactory | None = None,
) -> tuple[Any, Any]:
    """BM-05 ``DockerBackend`` from user config and flags only (OCR-BM05-14)."""
    from ontral_boundary.execution.config import BackendConfig  # noqa: PLC0415
    from ontral_boundary.execution.run import DockerBackend  # noqa: PLC0415

    user = config.user
    runtime = user.execution.runtime if user is not None and user.execution is not None else None
    pins = config.pins
    work_dir = state_dir / BACKEND_DIR
    work_dir.mkdir(parents=True, exist_ok=True)
    search_path = settings.docker_search_path if settings.docker_search_path is not None else os.environ.get("PATH", "")
    backend_config = BackendConfig(
        work_dir=work_dir,
        owner=_owner_label(state_dir),
        search_path=search_path,
        runtime=runtime,
        build_network=config.authority.build_network,
        probe_image=pins.probe.image if pins.probe else None,
        probe_provenance=pins.probe.provenance if pins.probe else None,
        canary_image=pins.canary.image if pins.canary else None,
        canary_provenance=pins.canary.provenance if pins.canary else None,
        canary_port=pins.canary.port if pins.canary else None,
    )
    if factory is not None:
        return factory(backend_config, sink), backend_config
    return DockerBackend(backend_config, sink=sink), backend_config


def _provider(config: EffectiveConfig) -> Any | None:
    """The model provider, only when the user config enables one (BM-09 registry; lazy import)."""
    authority = config.authority
    user = config.user
    if not authority.model_audit_enabled or authority.model_provider is None or user is None:
        return None
    from pydantic import SecretStr  # noqa: PLC0415

    from ontral_boundary.contracts.ports import ProviderConfig  # noqa: PLC0415
    from ontral_boundary.model_providers.registry import ProviderRegistry  # noqa: PLC0415

    name = authority.model_provider
    entry = (user.providers or {}).get(name)
    model = user.model_audit.model if user.model_audit is not None else None
    if model is None:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "[model_audit] model is required when a provider is enabled")
    key = os.environ.get(entry.api_key_env) if entry is not None and entry.api_key_env else None
    provider_config = ProviderConfig(
        name=name,
        base_url=entry.base_url if entry is not None else None,
        timeout_s=(entry.timeout_s if entry is not None and entry.timeout_s else 60),
        api_key=SecretStr(key) if key else None,
    )
    return ProviderRegistry().load(name, authority=authority, config=provider_config, model=model)


def _run_owner(sessions: Sessions) -> Callable[[Any, str], bool]:
    """``LocationIndex.owner_check``: True when the run handle ``run_key`` is bound to ``principal`` (BM-02)."""

    def check(principal: Any, run_key: str) -> bool:
        with sessions.open() as store:
            try:
                store.handles.check_access(principal, run_key)
            except BoundaryError:
                return False
        return True

    return check


class _LocatedHiddenMaterial:
    """BM-13 ``HiddenMaterialSource`` dispatching on the packet subject's environment location.

    An environment that cannot be located gets BM-13's ``TreeHiddenMaterial`` over a path that does
    not exist, so the material is *incomplete* and redaction fails closed (BM-13 saturates).
    """

    def __init__(self, store: Any, locations: LocationIndex, state_dir: Path) -> None:
        self._store = store
        self._locations = locations
        self._missing = state_dir / "tmp" / "bm15-no-environment"

    def hidden_material(self, subject: Any, spec: Any) -> Any:
        from ontral_boundary.evidence.source import TreeHiddenMaterial  # noqa: PLC0415

        path = self._locations.path_of(subject.environment_id)
        root = Path(path) if path is not None else self._missing
        return TreeHiddenMaterial(self._store, root).hidden_material(subject, spec)


def compose(  # noqa: PLR0915 - the one auditable place that wires every service
    settings: AppSettings,
    *,
    consent: Any | None = None,
    run_recovery: bool = True,
    backend_factory: BackendFactory | None = None,
    reward_checks: Collection[str] | None = None,
) -> Composition:
    """Build the real engine (see the module docstring for the order).

    ``consent`` is the surface's human consent channel for deep-mode model use (BM-08
    ``ConsentGate``: the CLI's TTY prompt); ``None`` leaves deep model search unauthorized.
    ``backend_factory`` exists for tests that drive BM-05's backend over its in-process fake docker
    CLI; no surface passes it, so production always gets ``DockerBackend``. ``reward_checks`` is the
    test-only weakening of BENCH-REGRESS-001 (a subset of BM-09's reward-integrity checks, for
    example without the mutation operators); no surface passes it, so production runs every check.

    Raises ``ConfigError`` (invalid user config), ``BroadRootError`` (broad root without the flag)
    and ``BoundaryError`` (STORE_INTEGRITY_ERROR, INVALID_ARGUMENT for a key location inside a
    root or the state directory). Nothing is served when it raises.
    """
    from ontral_boundary.audit import AuditEngine, InspectionVerifier  # noqa: PLC0415
    from ontral_boundary.confirmation.runs import ConfirmationRuns  # noqa: PLC0415
    from ontral_boundary.confirmation.service import ConfirmationService  # noqa: PLC0415
    from ontral_boundary.conformance import conformance_strategies  # noqa: PLC0415
    from ontral_boundary.conformance.hidden import DEFAULT_MAX_SCAN_BYTES  # noqa: PLC0415
    from ontral_boundary.diff.service import DiffService  # noqa: PLC0415
    from ontral_boundary.evidence.service import EvidenceService  # noqa: PLC0415
    from ontral_boundary.evidence.source import StoreEvidenceSource  # noqa: PLC0415
    from ontral_boundary.evidence.verify import VerifyPolicy  # noqa: PLC0415
    from ontral_boundary.inspection.service import InspectionService  # noqa: PLC0415
    from ontral_boundary.integrity.consistency import DeterminismStrategy, GraderConsistencyStrategy  # noqa: PLC0415
    from ontral_boundary.integrity.reward_integrity import RewardIntegrityStrategy  # noqa: PLC0415
    from ontral_boundary.integrity.solvability import SolvabilityStrategy  # noqa: PLC0415
    from ontral_boundary.store.layout import resolve_state_dir  # noqa: PLC0415
    from ontral_boundary.witness.service import WitnessService  # noqa: PLC0415
    from ontral_boundary.workspace.scope import scope_from_config, walk_limits_from_config  # noqa: PLC0415

    config_dir = resolve_config_dir(settings.config_dir)
    config = load_effective_config(config_dir, Flags(offline=settings.offline, extra_warnings=tuple(settings.warnings)))
    first_root = settings.roots[0] if settings.roots else "."
    state_dir = resolve_state_dir(settings.state_dir, first_root)
    scope = scope_from_config(
        list(settings.roots), config.user, allow_broad_root=settings.allow_broad_root, state_dir=state_dir
    )
    roots = tuple(Path(r) for r in scope.roots)
    store_factory = _store_factory(state_dir, config_dir, roots)
    first = store_factory()  # schema, integrity and key-location checks happen here
    first.close()
    sessions = Sessions(store_factory)
    locations = LocationIndex(state_dir, scope=scope)
    limits = walk_limits_from_config(config.user)
    exclusions = tuple(config.user.scope.identity_exclusions) if config.user and config.user.scope else ()
    channels = config.authority.approval_channels

    def inspection(store: Any, use_cache: bool) -> Any:
        return InspectionService(store, limits=limits, exclusions=exclusions, use_stat_cache=use_cache)

    sink = CasOutputSink(sessions)
    backend, backend_config = _backend(settings, config, state_dir, sink, backend_factory)
    principal = local_principal()
    workspaces = Workspaces(
        sessions=sessions,
        locate=locations.locate,
        state_scope=scope,
        backend=backend,
        sink=sink,
        approval_channels=channels,
        user_config=config.user,
        canary_port=config.pins.canary.port if config.pins.canary else None,
        build_network=config.authority.build_network,
    )
    workspaces.locate_run = locations.locate_run
    locations.owner_check = _run_owner(sessions)
    state_tmp = getattr(scope, "state_tmp", None)
    if state_tmp is not None:
        sweep_stale_snapshots(Path(state_tmp))  # left by dead processes; names are unique per process
    store_inspection = StoreInspection(sessions, inspection)

    def system_context() -> CallContext:
        return CallContext(principal=principal, roots=scope, authority=config.authority, surface=settings.surface)

    # BM15C8: every resolution made for a run, on any thread, happens in the run's principal's view.
    # The run's key is bound before its thread starts (the store adapter, when BM-11 creates the run's
    # record; BM-08 binds its audit handle itself), and the confirmer resolves inside that scope.
    resolver = EnvironmentResolverAdapter(workspaces, store_inspection, system_context, bind=locations.bind_run)
    confirmation_store = ConfirmationStoreAdapter(sessions, state_dir / WITNESS_DIR, on_create=locations.bind_run)
    service = ConfirmationService(
        backend=backend, resolver=resolver, store=confirmation_store, boundary_version=ontral_boundary.__version__
    )
    confirmer = RunScopedConfirmer(service, locations)
    confirmations = ConfirmationRuns(
        service=cast("ConfirmationService", confirmer),  # delegates every call BM-11 makes to ``service``
        store=confirmation_store,
        resolver=resolver,
        boundary_version=ontral_boundary.__version__,
        budget=config.authority.budget_defaults.get(_standard_mode()),
    )
    integrity_resolve = workspaces.integrity_target
    strategies: list[Any] = [
        SolvabilityStrategy(integrity_resolve),
        RewardIntegrityStrategy(integrity_resolve, checks=reward_checks),
        GraderConsistencyStrategy(integrity_resolve),
        DeterminismStrategy(integrity_resolve),
    ]
    provider = _provider(config)
    if provider is not None:
        from ontral_boundary.integrity.agentic import ModelSearchStrategy  # noqa: PLC0415

        strategies.append(ModelSearchStrategy(integrity_resolve))
    max_scan = config.user.limits.max_scan_bytes if config.user and config.user.limits else None
    strategies.extend(
        conformance_strategies(workspaces.conformance_target, max_scan_bytes=max_scan or DEFAULT_MAX_SCAN_BYTES)
    )
    verifier = InspectionVerifier(store_inspection, locations.locate)
    spec_status = SpecStatusAdapter(sessions, locations.locate, channels)
    # OCR-BM00-6 / OCR-BM08-2: the one consent-subject resolution, the shared ledger and the engine's
    # clock, built before BM-08's engine and handed to it, so BM-08 enforces the requester's recorded
    # consent (OCR-BM00-7) with the same subject, ledger and dates the engine's consent operations use.
    clock = time.time
    consent_subjects = DeepConsentSubjects(
        verifier=verifier, specs=spec_status, provider=provider, boundary_version=ontral_boundary.__version__
    )
    consent_ledger = StateDeepConsentLedger(state_dir, consent_ledger_key(config_dir, state_dir))
    audits = AuditEngine(
        store_factory=store_factory,
        verifier=verifier,
        strategies=strategies,
        specs=spec_status,
        backend=backend,
        confirmer=confirmer,
        provider=provider,
        consent=consent,
        consent_subjects=consent_subjects,
        consent_ledger=consent_ledger,
        consent_clock=clock,
    )
    user_evidence = config.user.evidence if config.user is not None else None
    signing_key = Path(user_evidence.signing_key) if user_evidence and user_evidence.signing_key else None
    trusted = tuple(user_evidence.trusted_keys) if user_evidence else ()

    def diff(store: Any) -> Any:
        return DiffService(store, inspection=InspectionService(store, use_stat_cache=False))

    def evidence(store: Any) -> Any:
        return EvidenceService(
            StoreEvidenceSource(
                store, witness_dir=state_dir / WITNESS_DIR, hidden=_LocatedHiddenMaterial(store, locations, state_dir)
            ),
            store=store,
            evidence_dir=state_dir / EVIDENCE_DIR,
            signing_key=signing_key,
            trusted_keys=trusted,
            environment_probe=_ProbeInspection(inspection(store, False)),
            protocol_version=MCP_PROTOCOL_REVISION,
        )

    engine = Engine(
        sessions=sessions,
        locations=locations,
        audits=audits,
        confirmations=confirmations,
        resolver=resolver,
        workspaces=workspaces,
        inspection=inspection,
        diff=diff,
        evidence=evidence,
        witnesses=WitnessService(state_dir / WITNESS_DIR),
        approval_channels=channels,
        verify_policy=VerifyPolicy(),
        backend=backend,
        strategies=strategies,
        consent_subjects=consent_subjects,
        consent_ledger=consent_ledger,
        clock=clock,
    )
    recovery = audits.recover() if run_recovery else None
    engine.recovery = recovery
    return Composition(
        engine=engine,
        config=config,
        scope=scope,
        state_dir=state_dir,
        config_dir=config_dir,
        principal=principal,
        recovery=recovery,
        backend_config=backend_config,
    )


class _ProbeInspection:
    """BM-13 ``EnvironmentProbe``: ``inspect(path, ctx=)`` through BM-06 without the stat cache."""

    def __init__(self, inspection: Any) -> None:
        self._inspection = inspection

    def inspect(self, path: str, *, ctx: CallContext) -> Any:
        return self._inspection.inspect(path, ctx=ctx)


def _standard_mode() -> Any:
    from ontral_boundary.contracts.enums import AuditMode  # noqa: PLC0415

    return AuditMode.STANDARD


__all__ = ["MCP_PROTOCOL_REVISION", "AppSettings", "Composition", "compose", "local_principal"]
