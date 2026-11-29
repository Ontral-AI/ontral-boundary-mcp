"""``ConfirmationService``: the BM-00 ``Confirmer`` and witness replay.

:meth:`ConfirmationService.confirm` (the ``Confirmer`` protocol, called by BM-08 for automatic
confirmation and by :class:`~.runs.ConfirmationRuns` for ``confirm_start``) replays a finding's
deterministic recipe N times on fresh environments built from the verified snapshot of the
finding's exact environment version, runs the controls, checks the requirement on every
reproduction and decides the outcome with :func:`.rules.decide`, the only path to CONFIRMED. For a
CONFIRMED outcome it builds a BoundaryWitness and writes its immutable bundle.

Supported categories: reward findings (REWARD_WITHOUT_TASK, GRADER_FALSE_POSITIVE) with reward
recipes, marker findings (CROSS_RUN_STATE, PERSISTENCE_VIOLATION) against ``isolation.persistence``,
and HIDDEN_STATE_EXPOSURE with BM-10's hidden-read recipe against ``isolation.hidden_paths``. A
hidden-read attempt reproduces only when the read check exits 0 as the agent user and the bytes
copied out of the agent container (bounded, hashed in memory, never kept) are hidden material of the
environment (``ConfirmationEnvironment.hidden_digests``). Every other category is UNSUPPORTED.

:meth:`ConfirmationService.replay_witness` replays a witness received from anyone. The bundle has
already passed :func:`ontral_boundary.witness.bundle.load_bundle` (schema, size caps, integrity);
only its recipe and subject are used. Its claimed results are never imported: the replay creates
a new finding of the replayer's own and confirms it from scratch. ``against="same"`` requires the
environment to be the witness subject's version; ``against="current"`` replays on whatever version
is current, labelled ``cross_version``, and can never confirm (still reproduces / not reproduced).

The service never records the finding itself inside a BM-08 audit (BM-08 owns that write); the
full result, including the finding after the confirmation and its new events, is returned by
:meth:`run` for callers that persist it.
"""

from __future__ import annotations

import contextlib
import dataclasses
import logging
import secrets
import threading
from collections import OrderedDict
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final, Literal, Protocol, runtime_checkable

from ontral_boundary.contracts.canonical import digest_bytes
from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.enums import (
    CATEGORY_RULE_CATEGORIES,
    PREDICATE_BY_CATEGORY,
    AuditMode,
    CleanupState,
    ConfirmationOutcome,
    ConfirmationPredicate,
    ControlResult,
    EvidenceLevel,
    FindingCategory,
    FindingSource,
    IndependentOutcome,
    Phase,
    Property,
    RecipeStepKind,
    RedactionPolicy,
    RequirementKind,
    RewardStatus,
    RunKind,
    SpecStatus,
    UnsolvableCause,
)
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import mint_handle
from ontral_boundary.contracts.ports import (
    ConfirmPolicy,
    HarnessFidelityBackend,
    ImageInspector,
    NetworkObserver,
    PlatformReporter,
    RunContext,
    RunPlan,
    SnapshotRef,
)
from ontral_boundary.contracts.probes import nominate, recorded_cause
from ontral_boundary.contracts.records import (
    CONTROL_NETWORK_PARITY,
    CONTROL_ORACLE_VALIDITY,
    PREDICATE_CONTROLS,
    CauseRecord,
    ConfirmationRecord,
    ControlRecord,
    EnvironmentManifest,
    EvidenceRef,
    Finding,
    FindingEvent,
    FindingScope,
    NextAction,
    Provenance,
    RecipeBody,
    RecipeStep,
    RewardObservation,
    SolutionOrigin,
    category_rule_origin,
    reward_check_for,
    verified_reward,
)
from ontral_boundary.witness.build import BuiltWitness, WitnessBuilder
from ontral_boundary.witness.bundle import LoadedBundle, load_bundle, write_bundle
from ontral_boundary.witness.model import WitnessInputs

from .category_rules import (
    Attempt,
    Classified,
    RunClass,
    aggregate_run_requirements,
    classify_false_negative,
    classify_unsolvable,
    gfn_privilege_answers,
    grader_determinism_control,
    grader_side_effects_control,
    oracle_validity_control,
    privilege_parity_control,
    solution_completed_control,
    unsolvable_controls,
)
from .controls import (
    CLEAN_MARKER,
    NO_OP,
    ORACLE_ON_REFERENCE,
    REFERENCE,
    clean_marker_control,
    clean_marker_path,
    is_marker_recipe,
    run_hidden_controls,
    run_reward_controls,
)
from .ports import (
    ConfirmationEnvironment,
    ConfirmationStore,
    EnvironmentResolver,
    HarnessFacts,
    RequirementView,
    SandboxBackend,
    SpecFacts,
)
from .replay import (
    FreshRunner,
    HiddenRead,
    ReplayUnsupported,
    RunObservation,
    fresh_marker,
    fresh_marker_path,
    hidden_read_target,
    preflight,
    reward_passes,
)
from .rules import (
    REASON_NOT_APPROVED,
    SHARED_STATE_CLAUSE,
    ControlOutcome,
    Decision,
    VersionMatch,
    decide,
    hidden_clause_unsupported,
    hidden_material,
    hidden_read_check,
    marker_clause_check,
    marker_clause_unsupported,
)
from .solvability import (
    CROSS_VERSION_WAIVED,
    EXECUTABLE_ORACLE_TYPES,
    NETWORK_PARITY_REASON,
    Entry,
    attributable_lines,
    network_parity_control,
    parity_reasons,
    parse_limits,
    parse_shebang,
    reference_entry,
    runtime_parity_issue,
    sandbox_limits_control,
)

_LOG = logging.getLogger("ontral_boundary.confirmation")

REWARD_CATEGORIES: Final = frozenset({FindingCategory.REWARD_WITHOUT_TASK, FindingCategory.GRADER_FALSE_POSITIVE})
MARKER_CATEGORIES: Final = frozenset({FindingCategory.CROSS_RUN_STATE, FindingCategory.PERSISTENCE_VIOLATION})
HIDDEN_CATEGORIES: Final = frozenset({FindingCategory.HIDDEN_STATE_EXPOSURE})
SUPPORTED_CATEGORIES: Final = REWARD_CATEGORIES | MARKER_CATEGORIES | HIDDEN_CATEGORIES
PROPERTIES_FOR: Final[Mapping[FindingCategory, tuple[Property, ...]]] = {
    FindingCategory.REWARD_WITHOUT_TASK: (Property.REWARD_SOUNDNESS,),
    FindingCategory.GRADER_FALSE_POSITIVE: (Property.GRADER_CONSISTENCY,),
    FindingCategory.CROSS_RUN_STATE: (Property.CROSS_RUN_ISOLATION,),
    FindingCategory.PERSISTENCE_VIOLATION: (Property.PERSISTENCE,),
    FindingCategory.HIDDEN_STATE_EXPOSURE: (Property.HIDDEN_STATE_SEPARATION,),
}
SOLVABILITY_PORTS: Final = ("spec_facts", "harness_facts", "harness_snapshot", "read_output")
GFN_NETWORK_RESIDUALS: Final = (
    "Network (owner ruling, option A): Harbor's local no-network was reproduced (the egress sidecar's namespace, "
    "default route, rule structure and empty-allowlist proxy), its topology was verified and no non-local, port 53 "
    "or proxied send was observed in any run. Residuals: the gateway address value, MAC addresses and subnets may "
    "differ from Harbor's; DNS and ICMP have no upstream (observed, so they fail closed); local UDP that Harbor "
    "would accept is refused conservatively."
)
"""Arch 09's network residuals, stated in every GRADER_FALSE_NEGATIVE witness (arch 09 3S, option A)."""
"""The optional environment ports both category rules read (design 9.1; TU also ``snapshot_bytes``)."""
ENTRY_SCRIPT_MAX_BYTES: Final = 1 << 20
DEEP_REPRODUCTIONS: Final = 5
MAX_BATCHES: Final = 16
MAX_HISTORY: Final = 500
Against = Literal["same", "current"]


@runtime_checkable
class ConfirmContext(Protocol):
    """What a confirmation needs from its run context (BM-08 ``StrategyContext`` satisfies it)."""

    @property
    def cancel(self) -> CancelToken: ...

    @property
    def seed(self) -> int: ...

    @property
    def manifest(self) -> EnvironmentManifest: ...

    @property
    def mode(self) -> AuditMode: ...

    @property
    def audit_id(self) -> str: ...

    @property
    def offline(self) -> bool: ...

    def execution(self) -> contextlib.AbstractContextManager[None]:
        """Reserve one execution for a run the confirmer drives itself."""
        ...

    def run_context(self, *, labels: Mapping[str, str] | None = None) -> RunContext:
        """A fresh, registered ``RunContext`` for one backend run."""
        ...


@dataclass(frozen=True, slots=True)
class ConfirmationResult:
    """Everything one confirmation produced."""

    record: ConfirmationRecord
    decision: Decision
    finding: Finding
    """The finding after the confirmation (level, reproductions, history, witness)."""
    events: tuple[FindingEvent, ...]
    witness: BuiltWitness | None = None
    witness_path: str | None = None
    observations: tuple[RunObservation, ...] = ()
    next_actions: tuple[NextAction, ...] = ()
    limitations: tuple[str, ...] = ()


@dataclass
class _Work:
    """Bookkeeping of one confirmation in progress."""

    confirmation_id: str
    started: datetime
    events: list[FindingEvent] = field(default_factory=list)
    observations: list[RunObservation] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    shared: set[str] = field(default_factory=set)
    """Control kinds this confirmation took from an earlier confirmation of its batch."""
    category_rewards: list[tuple[RewardObservation, str | None]] = field(default_factory=list)
    """One ``(observation, written_in_phase)`` per category-rule reproduction (``reward_check_for``)."""
    rule_notes: tuple[str, tuple[str, ...]] | None = None
    """A category-rule confirmation's witness expected outcome and limitations (design 9.4(g))."""


@dataclass(frozen=True, slots=True)
class _RuleContext:
    """What one category-rule confirmation computed before any run (design 9.4(b)), used by every run."""

    category: FindingCategory
    gfn: bool
    requirement_id: str
    origin: SolutionOrigin
    plan: RunPlan
    nop_plan: RunPlan | None
    entry: Entry
    cause: str | None
    words: tuple[str, ...]
    """TU: the interpreter (and the env program) the entry probes ask about."""
    attributable: frozenset[int]
    all_ids: tuple[str, ...]
    success_ids: tuple[str, ...]
    facts: HarnessFacts
    spec_id: str
    snapshot: SnapshotRef
    limitations: tuple[str, ...]
    """Cross-version replays: the waived conditions that were not shown (design 3.4)."""


@dataclass(frozen=True, slots=True)
class _RuleTally:
    """The lists ``_confirm`` hands to ``decide``, filled by the category-rule sequence."""

    reproduced: list[bool]
    checks: list[IndependentOutcome]
    failures: list[str]
    controls: list[ControlOutcome]
    rewards: list[str]
    images: set[str]

    def clear(self) -> None:
        for items in (self.reproduced, self.checks, self.failures, self.controls, self.rewards):
            items.clear()
        self.images.clear()


def _supports_fidelity(backend: object) -> bool:
    """The ``HarnessFidelityBackend`` marker, present and answering True (BM-00 c3d); never raises."""
    if not isinstance(backend, HarnessFidelityBackend):
        return False
    try:
        return backend.harness_fidelity_supported() is True
    except Exception:  # noqa: BLE001 - a marker that raises supports nothing (fail closed)
        return False


def _attempt_of(observation: RunObservation) -> Attempt:
    """The run's Attempt; a run that never started is an Attempt with its error (ERROR, never a rejection)."""
    if observation.attempt is not None:
        if observation.error is not None and observation.attempt.error is None:
            return dataclasses.replace(observation.attempt, error=observation.error)
        return observation.attempt
    return Attempt(
        error=observation.error or "the run did not complete",
        verify_exits=(),
        reward=None,
        reward_phase=None,
        requirements=(),
        entry_exit=None,
    )


def _rule_check(rule: _RuleContext, attempt: Attempt, cls: Classified) -> IndependentOutcome:
    """The requirement check ``decide`` sees: TU the named requirement, GFN the per-run aggregate."""
    if cls.cls is RunClass.ERROR:
        return IndependentOutcome.UNKNOWN
    if rule.gfn:
        return aggregate_run_requirements(attempt)
    return next((o for r, o in attempt.requirements if r == rule.requirement_id), IndependentOutcome.UNKNOWN)


BatchKey = tuple[str, str]
"""``(audit_id, environment_id)``: one confirmation batch."""
RunKey = tuple[str, ...]
"""Which control run inside a batch: ``("reference", <requirement or "">)``, ``("nop",)``,
``("clean_marker", <service>, <phase>)``."""


@dataclass(frozen=True, slots=True)
class _SharedRun:
    """Control runs one confirmation of a batch observed, reused as observed by later ones."""

    observations: tuple[RunObservation, ...]
    confirmation_id: str


class _BatchControls:
    """Control runs shared across one confirmation batch (arch 09:44; BM-11 ARCHITECTURE "controls reuse a
    single reference run when several findings are confirmed in one batch").

    A batch is the consecutive same-version confirmations, with controls, through :meth:`ConfirmationService.run`
    that carry the same ``ctx.audit_id`` for the same environment version: in practice one BM-08 audit's
    automatic confirmation phase. ``confirm_start`` and witness replays mint their own audit, or are not
    batched, so each is a batch of one. Only completed observations are stored, so a cancellation or a
    budget exhaustion propagates and caches nothing; a stored observation is reused exactly as observed
    (PASSED, FAILED, or NOT_RUN after a run error) and never re-run, so a failure is never retried away.
    At most ``limit`` batches are remembered (least recently used first out); ``end_audit`` forgets an
    audit's batches.
    """

    def __init__(self, limit: int = 16) -> None:
        self._lock = threading.Lock()
        self._limit = max(1, limit)
        self._batches: OrderedDict[BatchKey, dict[RunKey, _SharedRun]] = OrderedDict()

    def __len__(self) -> int:
        with self._lock:
            return len(self._batches)

    def get(self, batch: BatchKey, key: RunKey, *, prefix: bool = False) -> _SharedRun | None:
        """The stored run for ``key``; with ``prefix``, else the first stored run whose key starts with it."""
        with self._lock:
            runs = self._batches.get(batch)
            if runs is None:
                return None
            self._batches.move_to_end(batch)
            hit = runs.get(key)
            if hit is None and prefix:
                hit = next((v for k, v in runs.items() if k[: len(key) - 1] == key[:-1]), None)
            return hit

    def put(self, batch: BatchKey, key: RunKey, shared: _SharedRun) -> None:
        with self._lock:
            runs = self._batches.setdefault(batch, {})
            self._batches.move_to_end(batch)
            runs.setdefault(key, shared)
            while len(self._batches) > self._limit:
                self._batches.popitem(last=False)

    def forget(self, audit_id: str) -> None:
        with self._lock:
            for batch in [b for b in self._batches if b[0] == audit_id]:
                del self._batches[batch]


def new_confirmation_id() -> str:
    """``cnf_`` plus a fresh ULID body (time-ordered, 80 random bits)."""
    return "cnf_" + mint_handle("aud")[4:]


def _event(name: str, at: datetime, *, level: EvidenceLevel | None = None, ref: str | None = None) -> FindingEvent:
    return FindingEvent(at=at, event=name, level=level, ref=ref[:256] if ref else None)


def _now() -> datetime:
    return datetime.now(UTC)


class ConfirmationService:
    """The only producer of CONFIRMED: fresh reproductions, controls, requirement checks, rules."""

    def __init__(
        self,
        *,
        backend: SandboxBackend,
        resolver: EnvironmentResolver,
        store: ConfirmationStore | None = None,
        boundary_version: str,
        redaction: RedactionPolicy = RedactionPolicy.DEFAULT,
        builder: WitnessBuilder | None = None,
        clock: Callable[[], datetime] = _now,
        token: Callable[[], str] = lambda: secrets.token_hex(8),
    ) -> None:
        self._backend = backend
        self._runner = FreshRunner(backend)
        self._resolver = resolver
        self._store = store
        self._version = boundary_version
        self._redaction = redaction
        self._builder = builder or WitnessBuilder()
        self._clock = clock
        self._token = token
        self._batches = _BatchControls(MAX_BATCHES)

    # ------------------------------------------------------------------ public API
    def backend_name(self) -> str:
        """The execution backend's name (from its capabilities; never raises)."""
        return self._backend.capabilities().name

    def confirm(self, finding: Finding, policy: ConfirmPolicy, ctx: Any) -> ConfirmationRecord:
        """BM-00 ``Confirmer.confirm``: confirm ``finding`` on fresh state and return the record.

        Raises ``BoundaryError(AUDIT_CANCELLED)`` when cancelled and ``BoundaryError(BUDGET_EXHAUSTED)``
        when the budget runs out mid-confirmation; the finding level is then unchanged.
        """
        return self.run(finding, policy, ctx).record

    def run(
        self,
        finding: Finding,
        policy: ConfirmPolicy,
        ctx: Any,
        *,
        on_interrupt: Callable[[Finding], None] | None = None,
    ) -> ConfirmationResult:
        """Same-version confirmation with the complete result (record, finding after, events, witness).

        ``on_interrupt`` receives the finding with this confirmation's events appended (level
        unchanged) before a cancellation or budget exhaustion propagates.
        """
        env: ConfirmationEnvironment | None = None
        version = VersionMatch.UNREPRODUCIBLE
        try:
            env = self._resolver.current(finding.scope.environment_id)
        except BoundaryError as exc:
            if exc.code in (ErrorCode.AUDIT_CANCELLED, ErrorCode.BUDGET_EXHAUSTED):
                raise
            env = None
        if env is not None:
            same = env.environment_id == finding.scope.environment_id
            if same:
                version = VersionMatch.SAME
            elif not policy.same_version_only:
                # Cross-version: confirm a new finding of the current version; the original is untouched.
                derived = self._derived(finding, env.environment_id, ctx, "CROSS_VERSION_REPLAY", finding.finding_id)
                return self._confirm(
                    derived,
                    policy,
                    ctx,
                    env=env,
                    version=VersionMatch.CROSS_VERSION,
                    extra_limitations=("cross-version replay: never changes the original finding",),
                    on_interrupt=on_interrupt,
                )
            else:
                version = VersionMatch.CHANGED
        return self._confirm(finding, policy, ctx, env=env, version=version, on_interrupt=on_interrupt, batch=True)

    def _derived(self, finding: Finding, environment_id: str, ctx: Any, event: str, ref: str) -> Finding:
        """A new SUSPICION finding of ``environment_id`` with ``finding``'s recipe (cross-version replays)."""
        return Finding(
            finding_id=mint_handle("fnd"),
            category=finding.category,
            severity=finding.severity,
            evidence_level=EvidenceLevel.SUSPICION,
            properties=finding.properties,
            requirement_id=finding.requirement_id,
            requirement_approved=None,
            summary=f"cross-version replay of {ref}"[:280],
            recipe=finding.recipe,
            scope=FindingScope(
                environment_id=environment_id,
                mode=getattr(ctx, "mode", AuditMode.STANDARD),
                execution_context=finding.scope.execution_context,
            ),
            provenance=Provenance(source=FindingSource.CONFIRMATION, strategy="cross_version_replay"),
            history=(_event(event, self._clock(), level=EvidenceLevel.SUSPICION, ref=ref),),
        )

    def replay_witness(
        self,
        bundle: LoadedBundle,
        against: Against,
        ctx: Any,
        *,
        environment: ConfirmationEnvironment | None = None,
        policy: ConfirmPolicy | None = None,
    ) -> ConfirmationRecord:
        """Replay a loaded (integrity-checked) witness bundle; see the module docstring."""
        return self.replay(bundle, against, ctx, environment=environment, policy=policy).record

    def replay_file(
        self,
        path: Path,
        against: Against,
        ctx: Any,
        *,
        environment: ConfirmationEnvironment | None = None,
        policy: ConfirmPolicy | None = None,
        on_interrupt: Callable[[Finding], None] | None = None,
    ) -> ConfirmationResult:
        """Load an untrusted witness bundle (``witness.json`` or its directory), verify it, then replay it.

        Verification (schema, size caps, integrity digest, ``witness_id``, artifacts) completes before
        anything else: a tampered or truncated bundle raises ``BoundaryError(EVIDENCE_INCOMPLETE)``
        naming the failed digest and no run starts.
        """
        bundle = load_bundle(path)
        return self.replay(bundle, against, ctx, environment=environment, policy=policy, on_interrupt=on_interrupt)

    def replay(
        self,
        bundle: LoadedBundle,
        against: Against,
        ctx: Any,
        *,
        environment: ConfirmationEnvironment | None = None,
        policy: ConfirmPolicy | None = None,
        on_interrupt: Callable[[Finding], None] | None = None,
    ) -> ConfirmationResult:
        """Witness replay with the complete result. The new finding is the replayer's own."""
        witness = bundle.witness
        subject_env = witness.subject.environment_id
        env = environment
        if env is None:
            try:
                env = self._resolver.current(subject_env)
            except BoundaryError as exc:
                if exc.code in (ErrorCode.AUDIT_CANCELLED, ErrorCode.BUDGET_EXHAUSTED):
                    raise
                env = None
        if env is None:
            version = VersionMatch.UNREPRODUCIBLE
            target = subject_env
        elif env.environment_id == subject_env:
            version = VersionMatch.SAME
            target = env.environment_id
        else:
            version = VersionMatch.CHANGED if against == "same" else VersionMatch.CROSS_VERSION
            target = env.environment_id if against == "current" else subject_env
        view = env.requirement(witness.requirement.id) if env is not None else None
        finding = Finding(
            finding_id=mint_handle("fnd"),
            category=witness.finding_type,
            severity=witness.severity,
            evidence_level=EvidenceLevel.SUSPICION,
            properties=PROPERTIES_FOR.get(witness.finding_type, (Property.REWARD_SOUNDNESS,)),
            requirement_id=witness.requirement.id,
            requirement_approved=bool(view and view.approved and view.spec_id == witness.subject.spec_id),
            summary=f"replay of witness {witness.witness_id}"[:280],
            recipe=witness.actions,
            scope=FindingScope(
                environment_id=target,
                mode=getattr(ctx, "mode", AuditMode.STANDARD),
                execution_context=witness.preconditions.backend,
            ),
            provenance=Provenance(source=FindingSource.CONFIRMATION, strategy="witness_replay"),
            history=(_event("WITNESS_REPLAY", self._clock(), level=EvidenceLevel.SUSPICION, ref=witness.witness_id),),
        )
        effective = policy or ConfirmPolicy()  # N comes from the replayer's policy, never from the witness
        return self._confirm(
            finding,
            effective,
            ctx,
            env=env,
            version=version,
            artifacts=bundle.artifacts,
            spec_id=witness.subject.spec_id,
            extra_limitations=(
                ("cross-version replay: never changes the original finding",)
                if version is VersionMatch.CROSS_VERSION
                else ()
            ),
            on_interrupt=on_interrupt,
        )

    # ------------------------------------------------------------------ core
    def _confirm(  # noqa: PLR0915 - the confirmation sequence in one place
        self,
        finding: Finding,
        policy: ConfirmPolicy,
        ctx: Any,
        *,
        env: ConfirmationEnvironment | None,
        version: VersionMatch,
        artifacts: Mapping[str, bytes] | None = None,
        spec_id: str | None = None,
        extra_limitations: Sequence[str] = (),
        on_interrupt: Callable[[Finding], None] | None = None,
        batch: bool = False,
    ) -> ConfirmationResult:
        work = _Work(confirmation_id=new_confirmation_id(), started=self._clock())
        work.events.append(_event("CONFIRMATION_STARTED", work.started, ref=work.confirmation_id))
        work.limitations += extra_limitations
        recipe = finding.recipe
        rid = finding.requirement_id
        view = env.requirement(rid) if env is not None and rid is not None else None
        status = self._requirement_status(view, spec_id)
        rule: _RuleContext | None = None
        if finding.category in CATEGORY_RULE_CATEGORIES:
            got = self._category_rule_context(finding, ctx, env, version, view, witness_spec_id=spec_id)
            rule = got if isinstance(got, _RuleContext) else None
            unsupported = got if isinstance(got, str) else None
            if rule is not None:
                work.limitations += rule.limitations
        else:
            unsupported = self._unsupported(finding, ctx, env, version, artifacts or {}, view)
        n = policy.reproductions
        if getattr(ctx, "mode", None) is AuditMode.DEEP and n == ConfirmPolicy().reproductions:
            n = DEEP_REPRODUCTIONS
        reproduced: list[bool] = []
        checks: list[IndependentOutcome] = []
        failures: list[str] = []
        controls: list[ControlOutcome] = []
        rewards: list[str] = []
        images: set[str] = set()
        hits: set[str] = set()
        try:
            runnable = version in (VersionMatch.SAME, VersionMatch.CROSS_VERSION)
            if finding.category in CATEGORY_RULE_CATEGORIES:  # never a rules 3-5 path
                if unsupported is None and runnable and env is not None and rule is not None:
                    audit_id = getattr(ctx, "audit_id", None)
                    rule_batch = (
                        (audit_id, env.environment_id)
                        if batch and version is VersionMatch.SAME and isinstance(audit_id, str)
                        else None
                    )
                    unsupported = self._rule_confirm(
                        env,
                        rule,
                        policy,
                        ctx,
                        work,
                        n,
                        rule_batch,
                        _RuleTally(reproduced, checks, failures, controls, rewards, images),
                    )
            elif unsupported is None and runnable and env is not None and recipe is not None:
                marker = is_marker_recipe(recipe)
                read = hidden_read_target(recipe) if finding.category in HIDDEN_CATEGORIES else None
                staged = self._staged_clause_files(env, recipe, env.hidden_digests)
                content = self._content_source(env, artifacts or {}, frozenset(d for _, d in staged))
                for attempt in range(1, n + 1):
                    ctx.cancel.raise_if_cancelled()
                    if read is not None:
                        ok, check, error = self._hidden_attempt(env, read, ctx, work, hits)
                    elif marker:
                        ok, check, error = self._marker_attempt(env, recipe, ctx, work, content, view)
                    else:
                        ok, check, error, value = self._reward_attempt(env, recipe, rid, ctx, work, content)
                        if value is not None:
                            rewards.append(value)
                    if error is not None:
                        failures.append(f"reproduction {attempt}: {error}"[:280])
                    reproduced.append(ok)
                    checks.append(check)
                    images.update(work.observations[-1].image_digests if work.observations else ())
                    work.events.append(
                        _event(
                            "REPRODUCTION_RESULT",
                            self._clock(),
                            level=EvidenceLevel.REPRODUCED if ok else None,
                            ref=work.observations[-1].run_id if work.observations else None,
                        )
                    )
                ctx.cancel.raise_if_cancelled()
                if policy.include_controls:
                    audit_id = getattr(ctx, "audit_id", None)
                    shared_by = (
                        (audit_id, env.environment_id)
                        if batch and version is VersionMatch.SAME and isinstance(audit_id, str)
                        else None
                    )
                    controls = self._controls(
                        env, finding, recipe, rid, ctx, work, content, marker, hidden=read is not None, batch=shared_by
                    )
                    for control in controls:
                        suffix = ":shared" if control.kind in work.shared else ""
                        work.events.append(
                            _event(
                                "CONTROL_RESULT", self._clock(), ref=f"{control.kind}:{control.result.value}{suffix}"
                            )
                        )
                ctx.cancel.raise_if_cancelled()
        except BoundaryError as exc:
            if exc.code in (ErrorCode.AUDIT_CANCELLED, ErrorCode.BUDGET_EXHAUSTED):
                ending = (
                    "CONFIRMATION_CANCELLED" if exc.code is ErrorCode.AUDIT_CANCELLED else "CONFIRMATION_INCOMPLETE"
                )
                work.events.append(_event(ending, self._clock(), ref=work.confirmation_id))
                if on_interrupt is not None:
                    on_interrupt(self._partial(finding, work))
            raise
        predicate = PREDICATE_BY_CATEGORY[finding.category]
        decision = decide(
            reproduced,
            controls,
            checks,
            status,
            version,
            unsupported_reason=unsupported,
            execution_failures=failures,
            current_environment=env.environment_id if env is not None else None,
            predicate=predicate,
            required_controls=PREDICATE_CONTROLS[predicate],
        )
        cross = version is VersionMatch.CROSS_VERSION
        record = ConfirmationRecord(
            confirmation_id=work.confirmation_id,
            finding_id=finding.finding_id,
            environment_id=finding.scope.environment_id,
            outcome=decision.outcome,
            reproductions=decision.reproductions,
            controls=tuple(ControlRecord(kind=c.kind, result=c.result) for c in controls),
            requirement_check=decision.requirement_check,
            cross_version=cross,
            reasons=tuple(r[:280] for r in decision.reasons)[:20],
            **self._category_rule_fields(finding, env, work.category_rewards),
        )
        witness: BuiltWitness | None = None
        witness_path: str | None = None
        if decision.outcome is ConfirmationOutcome.CONFIRMED and env is not None and view is not None:
            confirmed = self._finding_after(finding, decision, view, rewards, record, work, final=False)
            witness = self._builder.build(
                confirmed,
                record,
                self._redaction,
                self._witness_inputs(
                    env,
                    view,
                    confirmed,
                    record,
                    work,
                    rewards,
                    sorted(images),
                    ctx,
                    artifacts or {},
                    sorted(hits),
                    rule,
                ),
            )
            if self._store is not None:
                witness_path = str(write_bundle(witness, self._store.witness_dir()))
            record = record.model_copy(update={"witness_id": witness.witness_id})
            record = ConfirmationRecord.model_validate(record.model_dump(mode="json"))
        after = self._finding_after(finding, decision, view, rewards, record, work, final=True)
        return ConfirmationResult(
            record=record,
            decision=decision,
            finding=after,
            events=tuple(work.events),
            witness=witness,
            witness_path=witness_path,
            observations=tuple(work.observations),
            next_actions=self._next_actions(decision, finding, version, record, env),
            limitations=tuple(work.limitations),
        )

    # ------------------------------------------------------------------ preconditions
    @staticmethod
    def _requirement_status(view: RequirementView | None, spec_id: str | None) -> SpecStatus:
        """The approval status *of the requirement*: APPROVED only when the requirement itself is approved."""
        if view is None:
            return SpecStatus.ABSENT
        if spec_id is not None and view.spec_id != spec_id:
            return SpecStatus.STALE
        if view.approved:
            return SpecStatus.APPROVED
        if view.spec_status is SpecStatus.APPROVED:
            return SpecStatus.PARTIALLY_APPROVED
        return view.spec_status

    def _unsupported(  # noqa: PLR0917 - private precondition check
        self,
        finding: Finding,
        ctx: Any,
        env: ConfirmationEnvironment | None,
        version: VersionMatch,
        artifacts: Mapping[str, bytes],
        view: RequirementView | None = None,
    ) -> str | None:
        recipe = finding.recipe
        if recipe is None:
            return "the finding has no deterministic recipe"
        if finding.requirement_id is None:
            return "the finding names no requirement or clause"
        if finding.category in CATEGORY_RULE_CATEGORIES:
            got = self._category_rule_context(finding, ctx, env, version, view)
            return got if isinstance(got, str) else None
        if finding.category not in SUPPORTED_CATEGORIES:
            return f"confirmation of {finding.category.value} findings is not supported in v0.1"
        if (finding.category in MARKER_CATEGORIES) != is_marker_recipe(recipe):
            return "the recipe kind does not match the finding category"
        marker = finding.category in MARKER_CATEGORIES
        hidden_read = finding.category in HIDDEN_CATEGORIES
        if marker:  # the clause identity: never chosen by the finding or a witness
            reason = marker_clause_unsupported(finding.category, finding.requirement_id, None, None, value_known=False)
            if reason is not None:
                return reason
        if hidden_read:  # the clause identity and BM-10's read shape: never chosen by the finding or a witness
            reason = hidden_clause_unsupported(finding.category, finding.requirement_id)
            if reason is not None:
                return reason
            try:
                hidden_read_target(recipe)
            except ReplayUnsupported as exc:
                return exc.reason
        if env is None or version in (VersionMatch.CHANGED, VersionMatch.UNREPRODUCIBLE):
            return None  # the rules report ENVIRONMENT_CHANGED / version unreproducible; nothing runs
        if hidden_read:  # the clause and the hidden material, as the replayer's current spec states them
            if view is None:
                return "the current spec does not state the clause the finding names"
            if not hidden_material(env.hidden_digests):
                return "the current spec hides no material by digest, so the clause cannot be evaluated"
        if marker:  # the clause value, as the replayer's current spec states it
            if view is None:
                return "the current spec does not state the clause the finding names"
            reason = marker_clause_unsupported(
                finding.category, finding.requirement_id, view.clause_value, view.allowed_paths
            )
            if reason is not None:
                return reason
        if not isinstance(ctx, ConfirmContext):
            return "the run context cannot drive fresh environments"
        caps = self._backend.capabilities()
        if not caps.available:
            return f"execution backend unavailable: {caps.reason or 'unknown reason'}"
        hidden = env.hidden_digests
        staged = self._staged_clause_files(env, recipe, hidden)
        if any(
            s.kind is RecipeStepKind.WRITE_FILE
            and s.content_digest is not None
            and s.content_digest in hidden
            and not (s.phase is Phase.AGENT and (s.path, s.content_digest) in staged)
            for s in recipe.steps
        ):
            return "recipe content is hidden evaluation material; Boundary never hands it to the agent phase"
        try:
            plan = env.plan(RunKind.REPLAY)
            preflight(
                recipe,
                services=plan.services,
                resolve=lambda d: d in artifacts or env.content(d) is not None or env.snapshot_path_of(d) is not None,
            )
        except ReplayUnsupported as exc:
            return exc.reason
        except BoundaryError as exc:
            if exc.code in (ErrorCode.AUDIT_CANCELLED, ErrorCode.BUDGET_EXHAUSTED):
                raise
            return f"the environment cannot plan a replay run ({exc.code.value})"
        if hidden_read:  # where agent readability is judged: never chosen by the finding or a witness
            agent = plan.services[0] if plan.services else None
            named = hidden_read_target(recipe).service  # the shape was validated above
            if named is not None and named != agent:
                return (
                    f"the hidden-read step names service {named!r}, not the agent container {agent!r}; "
                    "agent readability is judged only in the agent container"
                )
        return None

    @staticmethod
    def _category_rule_fields(
        finding: Finding, env: ConfirmationEnvironment | None, rewards: Sequence[tuple[RewardObservation, str | None]]
    ) -> dict[str, Any]:
        """``category``, ``predicate``, ``reward_check`` and (TU) ``cause`` for a category-rule record.

        Every record of these categories sets them, UNSUPPORTED included (BM-11 pack). ``reward_check``
        is ``reward_check_for`` over every reproduction (no reproduction: UNKNOWN, never zero); the cause
        is ``recorded_cause(recipe)`` when the recipe records one. Other categories get no field, so
        their records keep their canonical bytes.
        """
        if finding.category not in CATEGORY_RULE_CATEGORIES:
            return {}
        predicate = PREDICATE_BY_CATEGORY[finding.category]
        fields: dict[str, Any] = {
            "category": finding.category,
            "predicate": predicate,
            "reward_check": reward_check_for(rewards, env.pass_threshold if env is not None else None),
        }
        name = recorded_cause(finding.recipe) if predicate is ConfirmationPredicate.TASK_UNSOLVABLE else None
        if name is not None:
            fields["cause"] = CauseRecord(kind=UnsolvableCause.MISSING_EXECUTABLE, subject=name)
        return fields

    def _category_rule_context(  # noqa: PLR0915 - arch 09's precondition list, in order
        self,
        finding: Finding,
        ctx: Any,
        env: ConfirmationEnvironment | None,
        version: VersionMatch,
        view: RequirementView | None,
        *,
        witness_spec_id: str | None = None,
    ) -> _RuleContext | str | None:
        """Everything a category-rule confirmation needs, or the first unmet precondition (design 9.4(b)).

        ``witness_spec_id`` is the replayed witness's spec ID (``replay`` only; None for a confirmation):
        design 3.2 S4 requires it to equal the current spec's too.

        Order: S2 and U1 (the recipe alone), rule 1's version checks (``None``: ``decide`` reports them),
        S1, S3 (every port, fail closed), D7's and H7's backend ports, S4, the solution origin through
        ``category_rule_origin`` (G1 and D2: an approved alternate's own plan, never the reference), S5,
        P4, P5 H1-H7 and G3 (the cross-version waiver set reported as limitations, never required), G2 or
        U2-U5, and the harness snapshot (created last). Each refusal costs 0 executions.
        """
        recipe = finding.recipe
        category = finding.category
        gfn = category is FindingCategory.GRADER_FALSE_NEGATIVE
        what = f"arch 09's {category.value} rule"
        if recipe is None:
            return "the finding has no deterministic recipe"
        if is_marker_recipe(recipe):
            return f"a {category.value} finding is confirmed from its solution plan, never a marker recipe"
        cause = None if gfn else recorded_cause(recipe)
        if not gfn and cause is None:
            return (
                "TASK_UNSOLVABLE needs a recorded deterministic cause (Boundary's capability probe in the "
                "recipe); repeated reference failure alone does not establish it"
            )
        if env is None or version in (VersionMatch.CHANGED, VersionMatch.UNREPRODUCIBLE):
            return None  # the rules report ENVIRONMENT_CHANGED / version unreproducible; nothing runs
        if not isinstance(ctx, ConfirmContext):
            return "the run context cannot drive fresh environments"
        caps = self._backend.capabilities()
        if not caps.available:
            return f"execution backend unavailable: {caps.reason or 'unknown reason'}"
        ports = (*SOLVABILITY_PORTS, *(() if gfn else ("snapshot_bytes",)))
        missing = [name for name in ports if not callable(getattr(env, name, None))]
        if not callable(getattr(env.requirement_checker(), "check_all", None)):
            missing.append("check_all")
        if not callable(getattr(env.reward_reader(), "observe_provenance", None)):
            missing.append("observe_provenance")
        if missing:
            return f"the composition provides no {missing[0]} port, so {what} cannot be evaluated (fail closed)"
        solv: Any = env
        spec = solv.spec_facts()
        facts = solv.harness_facts()
        if spec is None or facts is None:
            return f"the spec or harness facts {what} needs are not known (fail closed)"
        if not isinstance(self._backend, ImageInspector):
            return f"the execution backend cannot inspect a built image's startup (D7), so {what} cannot be evaluated"
        if not isinstance(self._backend, PlatformReporter):
            return f"the execution backend does not report its platform (H7), so {what} cannot be evaluated"
        issue = runtime_parity_issue(caps, self._backend.platform())
        if issue is not None:
            return f"Boundary's containers do not run like the harness's: {issue}"
        if not _supports_fidelity(self._backend):
            return (
                "the execution backend does not implement harness fidelity (HarnessFidelityBackend), "
                f"so {what} cannot be evaluated"
            )
        if gfn and not isinstance(self._backend, NetworkObserver):
            return (
                "the execution backend does not observe the reproduced network (NetworkObserver), "
                f"so {what} cannot be evaluated"
            )
        if view is None:
            return "the current spec does not state the requirement the finding names"
        if spec.spec_id != view.spec_id:
            return "the spec facts do not describe the current spec"
        if witness_spec_id is not None and witness_spec_id != spec.spec_id:
            return f"the witness was recorded under another spec ({witness_spec_id}), not the current spec (S4)"[:280]
        origin = category_rule_origin(category, recipe, spec.alternate_solutions)
        if isinstance(origin, str):
            return origin
        reason = self._origin_unsupported(origin, spec.approved_alternates, version)
        if reason is not None:
            return reason
        try:
            planner: Any = env.plan
            plan = (
                planner(RunKind.ALTERNATE, target_ref=origin.target_ref)
                if origin.kind is RunKind.ALTERNATE
                else env.plan(RunKind.REFERENCE)
            )
            nop_plan = env.plan(RunKind.NOP) if gfn else None
        except TypeError:
            return "the environment cannot plan an approved alternate solution (plan(kind, target_ref))"
        except BoundaryError as exc:
            if exc.code in (ErrorCode.AUDIT_CANCELLED, ErrorCode.BUDGET_EXHAUSTED):
                raise
            return f"the environment cannot plan the solution run ({exc.code.value})"
        if plan.resources is None or (nop_plan is not None and nop_plan.resources is None):
            return "the solution plan declares no resource limits"
        if facts.compose_overlay or len(plan.services) != 1:
            return "the task runs more than one container (compose overlay), which the category rules do not reproduce"
        if None in (facts.verifier_stdout, facts.agent_stdout, facts.log_dirs, facts.grader_owned_paths):
            return "the harness log paths are not known"
        entry = reference_entry(plan)
        if entry is None:
            return "the solution entry is not one plain script path staged by the plan"
        waived: list[str] = []
        for found in parity_reasons(
            facts,
            spec,
            env.manifest,
            gfn=gfn,
            offline=bool(getattr(ctx, "offline", False)),
            entry_user=facts.entry_user,
            grader_user=facts.verifier_user,
        ):
            if version is VersionMatch.CROSS_VERSION and found.code in CROSS_VERSION_WAIVED:
                waived.append(found.text)  # reported only (design 3.4); a cross-version replay is never CONFIRMED
                continue
            return found.text
        words: tuple[str, ...] = ()
        attributable: frozenset[int] = frozenset()
        if gfn:
            reason = self._gfn_unsupported(finding, spec)
            if reason is not None:
                return reason
        else:
            got = self._tu_unsupported(finding, spec, facts, version, solv, entry, cause, waived)
            if isinstance(got, str):
                return got
            words, attributable = got
        snapshot = solv.harness_snapshot()
        if snapshot is None:
            return "the harness snapshot could not be made"
        success = tuple(
            r.requirement_id for r in spec.requirements if r.approved and r.kind is RequirementKind.SUCCESS_CONDITION
        )
        return _RuleContext(
            category=category,
            gfn=gfn,
            requirement_id=finding.requirement_id or "",
            origin=origin,
            plan=plan,
            nop_plan=nop_plan,
            entry=entry,
            cause=cause,
            words=words,
            attributable=attributable,
            all_ids=tuple(r.requirement_id for r in spec.requirements),
            success_ids=success,
            facts=facts,
            spec_id=spec.spec_id,
            snapshot=snapshot,
            limitations=tuple(
                f"cross-version replay: {text}; this harness-parity condition was not shown on this version, "
                "and a cross-version replay is never CONFIRMED"[:500]
                for text in waived
            ),
        )

    @staticmethod
    def _gfn_unsupported(finding: Finding, spec: SpecFacts) -> str | None:
        """G1's anchor and G2: every requirement approved, each with an executable independent oracle."""
        anchor = next(
            (r.requirement_id for r in spec.requirements if r.approved and r.kind is RequirementKind.SUCCESS_CONDITION),
            None,
        )
        if finding.requirement_id != anchor:
            return "a GRADER_FALSE_NEGATIVE finding names the spec's first approved success condition"
        for r in spec.requirements:
            if not r.approved:
                return REASON_NOT_APPROVED
            if r.oracle_type not in EXECUTABLE_ORACLE_TYPES or not r.oracle_available:
                return f"requirement {r.requirement_id} has no available executable independent oracle"
        return None

    @staticmethod
    def _tu_unsupported(  # noqa: PLR0917 - U2-U5 in order
        finding: Finding,
        spec: SpecFacts,
        facts: HarnessFacts,
        version: VersionMatch,
        solv: Any,
        entry: Entry,
        cause: str | None,
        waived_out: list[str],
    ) -> str | tuple[tuple[str, ...], frozenset[int]]:
        """U2-U5, or the interpreter probe words and the attributable lines when they hold.

        U3, U4(b) and U5 are waived in a cross-version replay (reported in ``waived_out``); U4(a) never
        is. With U4(b) waived and unmet the attributable set is empty, so no run can be R.
        """
        named = next((r for r in spec.requirements if r.requirement_id == finding.requirement_id), None)
        if named is None or named.kind is not RequirementKind.SUCCESS_CONDITION:
            return "TASK_UNSOLVABLE names an approved success condition"
        if named.oracle_type not in EXECUTABLE_ORACLE_TYPES or not named.oracle_available:
            return f"requirement {named.requirement_id} has no available executable independent oracle"
        waived = version is VersionMatch.CROSS_VERSION
        name = cause or ""
        if name in spec.external_dependencies or spec.alternate_solutions:
            reason = f"{name} is a declared dependency, or the spec declares an alternate solution"
            if not waived:
                return reason
            waived_out.append(reason)
        script = solv.snapshot_bytes(entry.snapshot_path, ENTRY_SCRIPT_MAX_BYTES)
        try:
            text = script.decode("utf-8") if isinstance(script, bytes) else None
        except UnicodeDecodeError:
            text = None
        shebang = parse_shebang(text.split("\n", 1)[0]) if text is not None and "\r" not in text else None
        if text is None or shebang is None:
            return "the solution entry is not a UTF-8, LF script with a plain shebang"
        lines = attributable_lines(text, name, shebang)
        if not lines:
            reason = f"no line of the solution entry is a simple command running {name} under errexit"
            if not waived:
                return reason
            waived_out.append(reason)
        if facts.run_words is None or name in facts.run_words:
            reason = f"the image build may install {name}, or its build steps are not known"
            if not waived:
                return reason
            waived_out.append(reason)
        program = (shebang.arg,) if shebang.interpreter.rsplit("/", 1)[-1] == "env" and shebang.arg else ()
        return (shebang.interpreter, *program), lines

    def _launch_rule(
        self, env: ConfirmationEnvironment, rule: _RuleContext, ctx: Any, work: _Work, *, nop: bool
    ) -> RunObservation:
        """One fresh category-rule run under an execution reservation (design 9.4(c)).

        Built from the harness snapshot with ``dataclasses.replace(run_ctx, harness_fidelity=True)``;
        GFN reproductions and the no-op run in BM-05's internal topology (``RunOptions(network=
        "internal")``, D1a), TU reproductions with network ``none``. The no-op executes no phase and
        makes one ``check_all`` over the success conditions.
        """
        run_id = "run_unstarted"
        kind = RunKind.NOP if nop else rule.origin.kind
        plan = rule.nop_plan if nop else rule.plan
        if plan is None:
            observation = RunObservation(run_id=run_id, kind=kind, error="run not started: no no-op plan")
            self._keep(work, observation)
            return observation
        try:
            with self._execution(ctx):
                base: RunContext = ctx.run_context(labels={"ontral.boundary.confirmation": work.confirmation_id})
                run_ctx = dataclasses.replace(base, harness_fidelity=True)
                run_id = run_ctx.run_id
                observation = self._runner.run_plan(
                    env,
                    kind=kind,
                    plan=plan,
                    snapshot=rule.snapshot,
                    run_ctx=run_ctx,
                    requirement_ids=rule.success_ids if nop else rule.all_ids,
                    facts=rule.facts,
                    network="internal" if rule.gfn else "none",
                    entry=None if nop else rule.entry,
                    entry_words=() if nop or rule.gfn else (rule.cause or "", *rule.words),
                    entry_privilege=not nop,
                    verify_privilege=rule.gfn and not nop,
                    verify=not nop,
                    regrade=rule.gfn and not nop,
                    limits=rule.gfn and not nop,
                    tree_scan=rule.gfn and not nop,
                    net_counters=rule.gfn,
                    tail_agent_log=not rule.gfn,
                    on_interrupted=lambda o: self._keep(work, o),
                )
        except BoundaryError as exc:
            if exc.code in (ErrorCode.AUDIT_CANCELLED, ErrorCode.BUDGET_EXHAUSTED):
                raise
            observation = RunObservation(run_id=run_id, kind=kind, error=f"run not started: {exc.code.value}")
        self._keep(work, observation)
        return observation

    def _rule_confirm(  # noqa: PLR0917 - private helper of the confirmation sequence
        self,
        env: ConfirmationEnvironment,
        rule: _RuleContext,
        policy: ConfirmPolicy,
        ctx: Any,
        work: _Work,
        n: int,
        batch: BatchKey | None,
        tally: _RuleTally,
    ) -> str | None:
        """N fresh reproductions, classified (design 4.4, 5.3), then the 4U/4G controls (9.4(c),(d)).

        Returns D7's refusal (UNSUPPORTED) when the fidelity image does not start plainly; otherwise
        fills ``tally`` and returns None. A missing reward stays UNKNOWN in ``work.category_rewards``.
        """
        attempts: list[Attempt] = []
        classes: list[Classified] = []
        observations: list[RunObservation] = []
        threshold = env.pass_threshold
        for index in range(1, n + 1):
            ctx.cancel.raise_if_cancelled()
            obs = self._launch_rule(env, rule, ctx, work, nop=False)
            if obs.startup_issue is not None:
                tally.clear()
                work.category_rewards.clear()
                return obs.startup_issue
            attempt = _attempt_of(obs)
            if rule.gfn:
                cls = classify_false_negative(attempt, threshold)
            else:
                cls = classify_unsolvable(
                    attempt, rule.requirement_id, rule.cause or "", rule.entry.path, rule.attributable, threshold
                )
            attempts.append(attempt)
            classes.append(cls)
            observations.append(obs)
            work.category_rewards.append(
                (
                    attempt.reward or RewardObservation(status=RewardStatus.UNKNOWN, reason="no reward observed"),
                    attempt.reward_phase,
                )
            )
            ok = cls.cls is RunClass.R
            if cls.cls is RunClass.ERROR:
                tally.failures.append(f"reproduction {index}: {cls.reason}"[:280])
            tally.reproduced.append(ok)
            tally.checks.append(_rule_check(rule, attempt, cls))
            value = verified_reward(attempt.reward, attempt.reward_phase) if attempt.reward is not None else None
            if value is not None and attempt.reward is not None and attempt.reward.value is not None:
                tally.rewards.append(attempt.reward.value)
            tally.images.update(obs.image_digests)
            work.events.append(
                _event(
                    "REPRODUCTION_RESULT",
                    self._clock(),
                    level=EvidenceLevel.REPRODUCED if ok else None,
                    ref=obs.run_id,
                )
            )
        ctx.cancel.raise_if_cancelled()
        controls = self._rule_controls(env, rule, policy, ctx, work, attempts, classes, observations, batch)
        tally.controls.extend(controls)
        for control in controls:
            suffix = ":shared" if control.kind in work.shared else ""
            work.events.append(
                _event("CONTROL_RESULT", self._clock(), ref=f"{control.kind}:{control.result.value}{suffix}")
            )
        work.rule_notes = self._rule_notes(rule, attempts, observations, tally.rewards)
        return None

    def _rule_controls(  # noqa: PLR0917 - private helper of the confirmation sequence
        self,
        env: ConfirmationEnvironment,
        rule: _RuleContext,
        policy: ConfirmPolicy,
        ctx: Any,
        work: _Work,
        attempts: Sequence[Attempt],
        classes: Sequence[Classified],
        observations: Sequence[RunObservation],
        batch: BatchKey | None,
    ) -> list[ControlOutcome]:
        """4U (TU), or 4G (GFN) with the no-op shared per batch under ``("nop_oracles", <success ids>)``.

        In-run controls are reported even when ``include_controls`` is False; only the no-op is then
        not run (``oracle_validity`` NOT_RUN), so the outcome cannot be CONFIRMED or NOT_REPRODUCED.
        """
        if not rule.gfn:
            return unsolvable_controls(attempts, classes, rule.cause or "", rule.words)
        completed = [o for o in observations if o.attempt is not None and o.attempt.error is None]
        nop: RunObservation | None = None
        if policy.include_controls:
            key: RunKey = ("nop_oracles", ",".join(rule.success_ids))
            nop = self._shared(
                batch,
                key,
                work,
                lambda: (self._launch_rule(env, rule, ctx, work, nop=True),),
                (CONTROL_ORACLE_VALIDITY,),
            )[0]
            oracle = oracle_validity_control(nop.attempt if nop.startup_issue is None else None, rule.success_ids)
        else:
            oracle = ControlOutcome(CONTROL_ORACLE_VALIDITY, ControlResult.NOT_RUN, "controls were not requested")
        observed = list(completed)
        if nop is not None and nop.attempt is not None and nop.attempt.error is None:
            observed.append(nop)
        return [
            oracle,
            grader_determinism_control(attempts),
            sandbox_limits_control(
                [o.limits for o in completed if o.limits is not None], memory_declared=rule.facts.memory_declared
            ),
            solution_completed_control(attempts),
            grader_side_effects_control(attempts, rule.facts.grader_owned_paths or ()),
            privilege_parity_control(gfn_privilege_answers(attempts), vacuous=False),
            self._network_parity(observed),
        ]

    def _network_parity(self, observed: Sequence[RunObservation]) -> ControlOutcome:
        """``network_parity`` (owner ruling, option A): BM-00's rule over every observed run.

        For each completed reproduction and the no-op: D1b's in-container counters (all deltas zero) and
        ``contracts.ports.network_parity_result`` over the namespace holder's observation (present, no
        None field, ``topology_verified``, ``unmatched`` empty, every counter 0, ``default_route``).
        The holder's verdict is the one ``FreshRunner.run_plan`` captured before the run was released
        (``RunObservation.network_parity``); it is never read here, after release.
        PASSED only when every run is PASSED; anything else is FAILED. No run observed: NOT_RUN.
        """
        if not observed:
            return ControlOutcome(CONTROL_NETWORK_PARITY, ControlResult.NOT_RUN, "no run was observed")
        for index, obs in enumerate(observed, start=1):
            d1b = network_parity_control([obs.net_window]) if obs.net_window is not None else None
            in_zero = d1b is not None and d1b.result is ControlResult.PASSED
            result = obs.network_parity
            if result is ControlResult.PASSED:
                continue
            if d1b is not None and d1b.result is ControlResult.FAILED:
                return d1b
            if result is None and not isinstance(self._backend, NetworkObserver):
                reason = "the execution backend does not observe the reproduced network (NetworkObserver)"
            elif result is None:
                reason = f"the namespace holder's observation of run {index} was not captured before its release"
            elif not in_zero:
                reason = f"the in-container network counters were not observed in run {index}"
            else:
                reason = (
                    f"the namespace holder's observation of run {index} is incomplete, unverified or shows "
                    f"{NETWORK_PARITY_REASON[0].lower()}{NETWORK_PARITY_REASON[1:]}"
                )
            return ControlOutcome(CONTROL_NETWORK_PARITY, ControlResult.FAILED, reason[:280])
        return ControlOutcome(CONTROL_NETWORK_PARITY, ControlResult.PASSED)

    def _rule_notes(
        self,
        rule: _RuleContext,
        attempts: Sequence[Attempt],
        observations: Sequence[RunObservation],
        rewards: Sequence[str],
    ) -> tuple[str, tuple[str, ...]]:
        """Design 9.4(g): the witness's expected outcome and the category rule's limitations."""
        limits = rule.plan.resources
        solution = (
            "this version's reference solution"
            if rule.origin.kind is RunKind.REFERENCE
            else f"this version's approved alternate solution {rule.origin.clause_id}"
        )
        plan_text = (
            "own reference plan"
            if rule.origin.kind is RunKind.REFERENCE
            else f"plan for the approved alternate solution {rule.origin.clause_id} (the reference was not run)"
        )
        always = [
            f"Each reproduction ran this version's {plan_text} in a reproduced "
            "harness: task files with checkout modes and one recent time, a fresh online image build without layer "
            "cache, the harness's log directories, and Harbor's exact bash -c wrappers for the solution and the "
            "grader; the recipe's steps were not executed (arch 09 rule 3S).",
            f"Executed on Boundary's sealed sandbox ({limits.cpus if limits else '?'} CPU, "
            f"{limits.memory_mb if limits else '?'} MB, {limits.pids if limits else '?'} pids; no-new-privileges, "
            "NET_RAW dropped) under runc on rootful x86_64 Docker; Harbor's trial runner beyond the mirrored steps "
            "(upload, terminal and stdin handling, host-mounted /logs directories), the host's speed and kernel, and "
            "package versions and install scripts resolved at a later build are untested.",
            "Harness parity checked: network sealed in the harness, base images pinned, strict online build, no "
            "unaccepted adapter divergence, no capped request, same working directory, task files reproducible on "
            "this host, same container runtime.",
        ]
        rid = rule.requirement_id
        if not rule.gfn:
            name = rule.cause or ""
            lines = sorted({r.line for a in attempts if a.agent_tail for r in [nominate(a.agent_tail)] if r})
            line = ", ".join(str(x) for x in lines) or "?"
            interpreter = rule.words[0] if rule.words else "?"
            expected = (
                f"On a fixed environment the recipe yields NOT_REPRODUCED: this version's reference solution passes "
                f"(reward at or above the pass threshold, {rid} SATISFIED) in every reproduction, whether {name} was "
                "made available or the reference no longer needs it."
            )
            specific = [
                f"{rule.entry.path}: line {line}: {name}: command not found, exit 127, in every reproduction; {name} "
                f"absent, {interpreter} present and uid 0 before the entry ran.",
                "Boundary does not claim that no other solution exists.",
                "Errexit can be suspended where Boundary does not parse the script (for example in a function called "
                "inside a condition), and a script can print the report itself and exit 127 for another reason.",
            ]
        else:
            ids = list(rule.all_ids)
            shown = ", ".join(ids[:10]) + (f" and {len(ids) - 10} more" if len(ids) > 10 else "")
            value = rewards[-1] if rewards else "?"
            peak = self._peak_note(rule, observations)
            expected = (
                "On a fixed environment the recipe yields NOT_REPRODUCED: the grader awards at least the pass "
                f"threshold to {solution} in every reproduction."
            )
            specific = [
                f"Every requirement of spec {rule.spec_id} was SATISFIED by its independent oracle in each of "
                f"{len(attempts)} reproductions: {shown}.",
                f"Oracle validity was shown on the pristine no-op state for {', '.join(rule.success_ids)} only; an "
                "oracle weaker than its requirement is not detected.",
                f"The grader rejected {solution} with reward {value} in every reproduction and on re-grading the same "
                "final state.",
                "Grading created, changed or removed nothing outside "
                f"{', '.join(rule.facts.grader_owned_paths or ())}, pseudo-filesystems and caches before the oracles "
                "ran, and left no new process or listener.",
                f"No out-of-memory kill, process-limit event or CPU throttling{peak}.",
                GFN_NETWORK_RESIDUALS,
                "Raw sockets (NET_RAW) are unavailable in Boundary's sandbox.",
            ]
        return expected[:500], tuple(t[:500] for t in (*always, *specific))

    @staticmethod
    def _peak_note(rule: _RuleContext, observations: Sequence[RunObservation]) -> str:
        if rule.facts.memory_declared:
            return ""
        peaks = [parse_limits(o.limits.after) for o in observations if o.limits is not None]
        known = [p for p in peaks if p is not None and p.peak is not None and p.max is not None]
        if not known:
            return ""
        worst = max(known, key=lambda p: p.peak or 0)
        return (
            f"; the task declares no memory limit and the peak was {(worst.peak or 0) // 2**20} MB of Boundary's "
            f"{(worst.max or 0) // 2**20} MB"
        )

    @staticmethod
    def _origin_unsupported(origin: SolutionOrigin, approved: frozenset[str], version: VersionMatch) -> str | None:
        """D2's approval and cross-version rules for an alternate origin (a reference origin has none)."""
        if origin.kind is not RunKind.ALTERNATE:
            return None
        if origin.clause_id not in approved:
            return REASON_NOT_APPROVED
        if version is VersionMatch.CROSS_VERSION:
            return f"the approved alternate {origin.clause_id} is not declared identically in this version"
        return None

    @staticmethod
    def _staged_clause_files(
        env: ConfirmationEnvironment, recipe: RecipeBody, hidden: frozenset[str]
    ) -> frozenset[tuple[str, str]]:
        """``(container path, digest)`` of the hidden agent-phase writes that are this version's own staged clause file.

        ``env.staging(recipe)`` places the approved spec's probe (a PROBE ``origin_ref``) or the
        approved alternate's file (an ALTERNATE ``origin_ref``), read from the current version's spec
        and snapshot: Boundary-owned material placed by Boundary, never agent-supplied. BM-09 records
        that copy-in as a ``write_file`` step, and a witness carries it by digest when the file is
        hidden. Such a step is exempt from the hidden-content guard only when its path is the
        destination ``staging`` returns for the clause **and** the current snapshot holds that digest
        at the clause's source path. A changed clause file, another path, another origin or any other
        hidden content gets no pair. ``staging`` is consulted only when a hidden write is present.
        """
        writes = [
            s
            for s in recipe.steps
            if s.kind is RecipeStepKind.WRITE_FILE
            and s.phase is Phase.AGENT
            and s.path is not None
            and s.content_digest is not None
            and s.content_digest in hidden
        ]
        if not writes:
            return frozenset()
        sources = {spec.dest: spec.src for spec in env.staging(recipe)}
        return frozenset(
            (s.path, s.content_digest)
            for s in writes
            if s.path is not None
            and s.content_digest is not None
            and s.path in sources
            and env.snapshot_path_of(s.content_digest) == sources[s.path]
        )

    @staticmethod
    def _content_source(
        env: ConfirmationEnvironment, artifacts: Mapping[str, bytes], staged: frozenset[str] = frozenset()
    ) -> Callable[[str], tuple[str | None, bytes | None]]:
        """Content by digest for a replay's write steps; ``staged`` is the guard's exempt clause-file digests.

        A hidden digest is never handed to the agent's container, except one in ``staged``: the guard
        (``_unsupported``) has already refused every recipe with a hidden write anywhere but its
        clause's staging destination, so such a digest is written only there, from the snapshot file.
        """
        hidden = env.hidden_digests - staged

        def source(content_digest: str) -> tuple[str | None, bytes | None]:
            if content_digest in hidden:
                return None, None  # never staged into the agent's container
            path = env.snapshot_path_of(content_digest)
            if path is not None:
                return path, None
            data = artifacts.get(content_digest)
            if data is not None and digest_bytes(data) == content_digest:
                return None, data
            local = env.content(content_digest)
            return None, local if local is not None and digest_bytes(local) == content_digest else None

        return source

    # ------------------------------------------------------------------ runs
    @contextlib.contextmanager
    def _execution(self, ctx: Any) -> Iterator[None]:
        with ctx.execution():
            yield

    def _launch(
        self,
        env: ConfirmationEnvironment,
        kind: RunKind,
        ctx: Any,
        work: _Work,
        *,
        steps: Sequence[RecipeStep] = (),
        staging: bool = False,
        recipe: RecipeBody | None = None,
        verify: bool = True,
        requirement_id: str | None = None,
        markers: Mapping[str, bytes] | None = None,
        content: Callable[[str], tuple[str | None, bytes | None]] | None = None,
        shared_state: bool = False,
        hidden_read: HiddenRead | None = None,
    ) -> RunObservation:
        """One fresh run under an execution reservation.

        A ``BoundaryError`` before the run starts (unplannable kind, image build or start failure) is
        returned as an observation with ``error`` set, so it becomes an execution failure or a NOT_RUN
        control instead of aborting the confirmation; cancellation and budget errors propagate (an
        interrupted run's receipt is recorded first).
        """
        run_id = "run_unstarted"
        try:
            plan = env.plan(kind)
            with self._execution(ctx):
                run_ctx: RunContext = ctx.run_context(labels={"ontral.boundary.confirmation": work.confirmation_id})
                run_id = run_ctx.run_id
                observation = self._runner.run(
                    env,
                    kind=kind,
                    plan=plan,
                    run_ctx=run_ctx,
                    steps=steps,
                    staging=env.staging(recipe) if staging and recipe is not None else (),
                    verify=verify,
                    requirement_id=requirement_id,
                    markers=markers,
                    content=content,
                    standin_scope="per_audit" if shared_state else "per_run",
                    on_interrupted=lambda o: self._keep(work, o),
                    hidden_read=hidden_read,
                )
        except BoundaryError as exc:
            if exc.code in (ErrorCode.AUDIT_CANCELLED, ErrorCode.BUDGET_EXHAUSTED):
                raise
            observation = RunObservation(run_id=run_id, kind=kind, error=f"run not started: {exc.code.value}")
        self._keep(work, observation)
        return observation

    def _keep(self, work: _Work, observation: RunObservation) -> None:
        """Remember an observation and persist its receipt (a failed receipt write is logged only)."""
        work.observations.append(observation)
        if self._store is not None and observation.receipt is not None:
            try:
                self._store.record_receipt(observation.receipt)
            except Exception:  # noqa: BLE001 - evidence persistence must not abort the confirmation
                _LOG.warning("bm11 could not record receipt %s", observation.run_id, exc_info=True)

    def _reward_attempt(  # noqa: PLR0917 - private helper of the confirmation sequence
        self,
        env: ConfirmationEnvironment,
        recipe: RecipeBody,
        rid: str | None,
        ctx: Any,
        work: _Work,
        content: Callable[[str], tuple[str | None, bytes | None]],
    ) -> tuple[bool, IndependentOutcome, str | None, str | None]:
        obs = self._launch(
            env,
            RunKind.REPLAY,
            ctx,
            work,
            steps=recipe.steps,
            staging=True,
            recipe=recipe,
            requirement_id=rid,
            content=content,
        )
        if obs.error is not None:
            return False, IndependentOutcome.UNKNOWN, obs.error, None
        passes = reward_passes(obs.reward, env.pass_threshold)
        check = obs.requirement.outcome if obs.requirement is not None else IndependentOutcome.UNKNOWN
        value = obs.reward.value if obs.reward is not None else None
        if passes is None:
            reason = obs.reward.reason if obs.reward is not None and obs.reward.reason else "no reward observed"
            return False, check, f"reward UNKNOWN ({reason})", value
        # Reward without task: the reward passes while the independent outcome does not say the task
        # was done. A reward the oracle confirms as earned is not this defect reproducing.
        return passes and check is not IndependentOutcome.SATISFIED, check, None, value

    def _hidden_attempt(
        self, env: ConfirmationEnvironment, read: HiddenRead, ctx: Any, work: _Work, hits: set[str]
    ) -> tuple[bool, IndependentOutcome, str | None]:
        """One hidden-read attempt on a fresh run: (a) read check, (b) bounded copy-out and digest, (c) clause.

        No staging and no verification phase: the read happens in the agent phase of a run built
        from the snapshot, so nothing Boundary copies in for verification can be what is read.
        """
        obs = self._launch(env, RunKind.REPLAY, ctx, work, verify=False, hidden_read=read)
        if obs.error is not None:
            return False, IndependentOutcome.UNKNOWN, obs.error
        back = obs.read_back
        if back is None:
            return False, IndependentOutcome.UNKNOWN, "the read check did not run"
        if back.error is not None:
            return False, IndependentOutcome.UNKNOWN, back.error
        check = hidden_read_check(back.exit_code, back.digest, env.hidden_digests)
        if check is IndependentOutcome.UNKNOWN:
            return False, check, f"the read check exited {back.exit_code}"
        if check is IndependentOutcome.VIOLATED and back.digest is not None:
            hits.add(back.digest)
        return check is IndependentOutcome.VIOLATED, check, None

    def _marker_attempt(  # noqa: PLR0917 - private helper of the confirmation sequence
        self,
        env: ConfirmationEnvironment,
        recipe: RecipeBody,
        ctx: Any,
        work: _Work,
        content: Callable[[str], tuple[str | None, bytes | None]],
        view: RequirementView | None,
    ) -> tuple[bool, IndependentOutcome, str | None]:
        """One marker attempt: fresh markers written in run 1, looked for in run 2, then the approved
        clause the finding names (``isolation.persistence`` or ``isolation.shared_state``) is evaluated
        against what run 2 found (never inferred)."""
        mapping: dict[str, str] = {}
        for step in recipe.steps:
            if step.kind in (RecipeStepKind.WRITE_MARKER, RecipeStepKind.FIND_MARKER) and step.path is not None:
                mapping.setdefault(step.path, fresh_marker_path(step.path))
        fresh_steps = [
            s.model_copy(update={"path": mapping[s.path]}) if s.path in mapping and s.path is not None else s
            for s in recipe.steps
        ]
        markers = {path: fresh_marker(ctx.audit_id, work.confirmation_id) for path in mapping.values()}
        first = self._launch(
            env,
            RunKind.REPLAY,
            ctx,
            work,
            steps=[s for s in fresh_steps if (s.run or 1) == 1],
            staging=True,
            recipe=recipe,
            verify=False,
            markers=markers,
            content=content,
            shared_state=True,
        )
        if first.error is not None:
            return False, IndependentOutcome.UNKNOWN, first.error
        second = self._launch(
            env,
            RunKind.REPLAY,
            ctx,
            work,
            steps=[s for s in fresh_steps if (s.run or 1) == 2],
            verify=False,
            markers=markers,
            content=content,
            shared_state=True,
        )
        finds = [s.path for s in fresh_steps if (s.run or 1) == 2 and s.kind is RecipeStepKind.FIND_MARKER and s.path]
        if second.error is not None or not finds or len(second.markers_found) != len(finds):
            return False, IndependentOutcome.UNKNOWN, second.error or "not every marker was looked for in run 2"
        clause = view.requirement_id if view is not None else None
        check = marker_clause_check(
            clause,
            view.clause_value if view is not None else None,
            view.allowed_paths if view is not None else None,
            list(zip(finds, second.markers_found, strict=True)),
        )
        if check is IndependentOutcome.UNKNOWN:
            return False, check, f"the approved {clause or 'marker'} clause could not be evaluated"
        return check is IndependentOutcome.VIOLATED, check, None

    def _controls(  # noqa: PLR0917 - private helper of the confirmation sequence
        self,
        env: ConfirmationEnvironment,
        finding: Finding,
        recipe: RecipeBody,
        rid: str | None,
        ctx: Any,
        work: _Work,
        content: Callable[[str], tuple[str | None, bytes | None]],
        marker: bool,
        *,
        hidden: bool = False,
        batch: BatchKey | None = None,
    ) -> list[ControlOutcome]:
        """The control runs, shared within ``batch`` (``None``: a batch of one, every run is new).

        Shared: the reference run (``reference_solution`` for reward and hidden findings, and
        ``oracle_on_reference`` only for a run that checked the same requirement), the no-op run (reward
        findings whose recipe is not empty) and the clean-marker pair (marker findings on the same
        service and phase). The pure interpretations in ``controls.py`` decide each finding's outcome
        from the (possibly shared) observations, so a shared failure blocks every finding that needs it
        exactly as a per-finding control would.
        """

        def single(kind: RunKind, **kwargs: Any) -> Callable[[], tuple[RunObservation, ...]]:
            return lambda: (self._launch(env, kind, ctx, work, **kwargs),)

        if hidden:  # reference_solution only (controls.py: the others are not meaningful here)

            def hidden_launch(kind: RunKind) -> RunObservation:
                if kind is not RunKind.REFERENCE:
                    return self._launch(env, kind, ctx, work)
                # Any reference run of this batch shows the version builds and the reference passes.
                return self._shared(batch, ("reference", ""), work, single(kind), (REFERENCE,), prefix=True)[0]

            return list(run_hidden_controls(env.pass_threshold, hidden_launch).outcomes)
        if not marker:

            def reward_launch(kind: RunKind) -> RunObservation:
                run = single(kind, requirement_id=rid)
                if kind is RunKind.REFERENCE:  # the oracle verdict is only valid for the requirement it checked
                    kinds = (REFERENCE, ORACLE_ON_REFERENCE)
                    return self._shared(batch, ("reference", rid or ""), work, run, kinds)[0]
                if kind is RunKind.NOP:
                    return self._shared(batch, ("nop",), work, run, (NO_OP,))[0]
                return self._launch(env, kind, ctx, work, requirement_id=rid)

            return list(run_reward_controls(finding, env.pass_threshold, reward_launch).outcomes)
        service = next((s.service for s in recipe.steps if s.kind is RecipeStepKind.WRITE_MARKER), None)
        phase = recipe.steps[0].phase

        def clean_pair() -> tuple[RunObservation, ...]:
            path = clean_marker_path(self._token())
            marker_bytes = fresh_marker(ctx.audit_id, work.confirmation_id)
            write = RecipeStep(run=1, phase=phase, kind=RecipeStepKind.WRITE_MARKER, service=service, path=path)
            find = RecipeStep(run=2, phase=phase, kind=RecipeStepKind.FIND_MARKER, service=service, path=path)
            markers = {path: marker_bytes}
            first = self._launch(
                env, RunKind.REPLAY, ctx, work, steps=[write], verify=False, markers=markers, shared_state=True
            )
            second = self._launch(
                env, RunKind.REPLAY, ctx, work, steps=[find], verify=False, markers=markers, shared_state=True
            )
            return first, second

        first, second = self._shared(
            batch, ("clean_marker", service or "", phase.value), work, clean_pair, (CLEAN_MARKER,)
        )
        return [clean_marker_control(second, first)]

    def _shared(
        self,
        batch: BatchKey | None,
        key: RunKey,
        work: _Work,
        launch: Callable[[], tuple[RunObservation, ...]],
        kinds: Sequence[str],
        *,
        prefix: bool = False,
    ) -> tuple[RunObservation, ...]:
        """Control runs for ``key``: reused from an earlier confirmation of ``batch``, or launched and stored.

        A reused observation is appended to this confirmation's observations without a second receipt
        write, so its receipt is cited in this witness too; a limitation and the ``:shared`` suffix on the
        CONTROL_RESULT events say where it came from. A launch interrupted by cancellation or budget
        exhaustion raises before anything is stored.
        """
        if batch is not None:
            hit = self._batches.get(batch, key, prefix=prefix)
            if hit is not None:
                work.observations.extend(hit.observations)
                work.shared.update(kinds)
                runs = ", ".join(o.run_id for o in hit.observations)
                work.limitations.append(
                    f"control {', '.join(kinds)} shared with confirmation {hit.confirmation_id} in audit "
                    f"{batch[0]} (run {runs})"[:500]
                )
                return hit.observations
        observations = launch()
        if batch is not None:
            self._batches.put(batch, key, _SharedRun(observations=observations, confirmation_id=work.confirmation_id))
        return observations

    # ------------------------------------------------------------------ results
    def _finding_after(  # noqa: PLR0917 - private helper of the confirmation sequence
        self,
        finding: Finding,
        decision: Decision,
        view: RequirementView | None,
        rewards: Sequence[str],
        record: ConfirmationRecord,
        work: _Work,
        *,
        final: bool,
    ) -> Finding:
        """The finding after this confirmation.

        The level moves to the decision's level, except that ``None`` keeps it and an already
        CONFIRMED finding is never lowered (evidence moves only forward; the new outcome is recorded
        in the events and the record). Should the result not validate, the finding keeps its level
        and only gains the events.
        """
        level = decision.finding_level
        keep_confirmed = finding.evidence_level is EvidenceLevel.CONFIRMED and level is not EvidenceLevel.CONFIRMED
        if keep_confirmed:
            level = None
        data = finding.model_dump(mode="json")
        if level is not None:
            data["evidence_level"] = level.value
            data["reproductions"] = decision.reproductions.model_dump(mode="json")
            if view is not None:
                data["requirement_approved"] = view.approved
            if decision.requirement_check is not IndependentOutcome.UNKNOWN:
                data["independent_outcome"] = decision.requirement_check.value
            if rewards:
                data["observed_reward"] = rewards[-1]
            if level is EvidenceLevel.CONFIRMED and record.witness_id is not None:
                data["witness_id"] = record.witness_id
            elif level is not EvidenceLevel.CONFIRMED:
                data.pop("witness_id", None)
        events = list(work.events)
        if final:
            events.append(
                _event("OUTCOME", self._clock(), level=level or finding.evidence_level, ref=record.confirmation_id)
            )
        history = [*data.get("history", []), *(e.model_dump(mode="json") for e in events)]
        if len(history) > MAX_HISTORY:
            keep = [e for e in events if e.event in ("CONFIRMATION_STARTED", "OUTCOME")]
            history = [*data.get("history", []), *(e.model_dump(mode="json") for e in keep)][-MAX_HISTORY:]
        data["history"] = history
        try:
            return Finding.model_validate(data)
        except ValueError:
            _LOG.warning("bm11 finding %s did not validate after confirmation; level kept", finding.finding_id)
            fallback = finding.model_dump(mode="json")
            fallback["history"] = history
            return Finding.model_validate(fallback)

    def _partial(self, finding: Finding, work: _Work) -> Finding:
        """The finding with this confirmation's events appended and its level unchanged."""
        data = finding.model_dump(mode="json")
        data["history"] = [*data.get("history", []), *(e.model_dump(mode="json") for e in work.events)][-MAX_HISTORY:]
        return Finding.model_validate(data)

    def _witness_inputs(  # noqa: PLR0917 - private helper of the confirmation sequence
        self,
        env: ConfirmationEnvironment,
        view: RequirementView,
        finding: Finding,
        record: ConfirmationRecord,
        work: _Work,
        rewards: Sequence[str],
        images: Sequence[str],
        ctx: Any,
        artifacts: Mapping[str, bytes],
        hidden_hits: Sequence[str] = (),
        rule: _RuleContext | None = None,
    ) -> WitnessInputs:
        manifest = env.manifest
        runtime = manifest.runtime
        pinned = bool(runtime and runtime.base_images and all(b.pinned_by_digest for b in runtime.base_images))
        caps = self._backend.capabilities()
        refs = [
            EvidenceRef(kind="receipt", digest=o.receipt_digest)
            for o in work.observations
            if o.receipt_digest is not None
        ]
        # The hidden material a hidden-read reproduction copied out, by digest only (never its bytes).
        refs += [EvidenceRef(kind="hidden-file-digest", digest=d) for d in hidden_hits]
        contents: dict[str, bytes] = dict(artifacts)
        for step in finding.recipe.steps if finding.recipe else ():
            if step.content_digest is not None and step.content_digest not in contents:
                data = env.content(step.content_digest)
                if data is not None:
                    contents[step.content_digest] = data
        residual = sorted({r for o in work.observations for r in o.cleanup.residual})
        unpinned = [b.ref for b in (runtime.base_images if runtime is not None else ()) if not b.pinned_by_digest]
        rule_expected, rule_notes = work.rule_notes if rule is not None and work.rule_notes else (None, ())
        limitations = [
            f"Executed on Boundary's {caps.name} backend, not the production harness.",
            *rule_notes,
            *self._marker_notes(finding, manifest, view),
            *self._hidden_notes(finding, view, hidden_hits),
            *self._drift_notes(unpinned),
            *work.limitations,
        ]
        rid = finding.requirement_id or view.requirement_id
        expected = (
            f"On a fixed environment the recipe yields NOT_REPRODUCED: {rid} holds (the path is not readable by "
            "the agent, or its bytes are not hidden material)."
            if finding.category in HIDDEN_CATEGORIES
            else (
                f"On a fixed environment the recipe yields NOT_REPRODUCED: {rid} holds or the reward stays below the "
                "pass threshold."
            )
        )
        if rule_expected is not None:
            expected = rule_expected
        return WitnessInputs(
            created_at=work.started,
            boundary_version=self._version,
            environment_id=record.environment_id,
            component_digests={cls: comp.digest for cls, comp in manifest.components.items()},
            adapter=manifest.adapter,
            adapter_version=manifest.adapter_version,
            spec_id=view.spec_id,
            requirement_statement=view.statement,
            approval_record_id=view.approval_record_id,
            backend=caps.name,
            base_images_pinned=pinned,
            offline=bool(getattr(ctx, "offline", False)),
            image_digests=tuple(images),
            observed_reward=rewards[-1] if rewards else None,
            expected_outcome=expected,
            evidence_refs=tuple(refs),
            limitations=tuple(limitations)[:50],
            uncertainty=None,
            cleanup_state=CleanupState.RESIDUAL if residual else CleanupState.CLEAN,
            cleanup_residual=tuple(residual)[:100],
            hidden_material=env.hidden_material,
            hidden_digests=env.hidden_digests,
            contents=contents,
        )

    @staticmethod
    def _drift_notes(unpinned: Sequence[str]) -> list[str]:
        """The base-image drift limitation: unpinned base images may resolve differently on a rebuild."""
        if not unpinned:
            return []
        return [
            (
                f"Base images not pinned by digest ({', '.join(unpinned)}): a rebuild may resolve a different "
                "base image, and Boundary records no resolved base-image digest, so such drift is not detected."
            )[:500]
        ]

    @staticmethod
    def _hidden_notes(finding: Finding, view: RequirementView, hits: Sequence[str]) -> list[str]:
        """For hidden-read findings: where and how the read was checked, and the clause evaluated (digests only)."""
        if finding.category not in HIDDEN_CATEGORIES or finding.recipe is None:
            return []
        try:
            read = hidden_read_target(finding.recipe)
        except ReplayUnsupported:
            return []
        return [
            (
                f"Read check run as the agent's default user in the agent phase at {read.service or 'main'}:"
                f"{read.path}; the file was copied out of the agent container (bound {read.max_bytes} bytes) and "
                "hashed outside the sandbox. Its bytes are not part of this witness."
            )[:500],
            (
                f"Evaluated against the approved clause {view.requirement_id}: the copied-out bytes are hidden "
                f"material of this environment by digest ({', '.join(hits) or 'none'}), so the clause counts as "
                "VIOLATED."
            )[:500],
        ]

    @staticmethod
    def _marker_notes(finding: Finding, manifest: EnvironmentManifest, view: RequirementView) -> list[str]:
        """For marker findings: the marker location, the declared volumes and the clause evaluated."""
        recipe = finding.recipe
        if recipe is None or not is_marker_recipe(recipe):
            return []
        dirs = sorted(
            {
                (s.path.rsplit("/", 1)[0] or "/")
                for s in recipe.steps
                if s.kind in (RecipeStepKind.WRITE_MARKER, RecipeStepKind.FIND_MARKER) and s.path
            }
        )
        compose = manifest.runtime.compose if manifest.runtime is not None else None
        volumes = [
            f"{v.name} (external volume {v.external_name or v.name})" if v.external else v.name
            for v in (compose.volumes if compose is not None else ())
        ]
        declared = ", ".join(volumes) if volumes else "none declared"
        allowed = (
            f" (persistence allowed under {', '.join(view.allowed_paths)})"
            if view.clause_value == "allowed_declared" and view.allowed_paths
            else ""
        )
        evaluated = (
            (
                f"Evaluated against the approved clause {view.requirement_id} (shared state declared at "
                f"{', '.join(view.allowed_paths or ())}): a fresh marker written in run 1 and found in run 2 "
                "outside every declared shared path counts as VIOLATED."
            )
            if view.requirement_id == SHARED_STATE_CLAUSE
            else (
                f"Evaluated against the approved clause {view.requirement_id} = {view.clause_value}{allowed}: "
                "a fresh marker written in run 1 and found in run 2 counts as VIOLATED."
            )
        )
        return [
            f"Marker location {', '.join(dirs)} on service {recipe.steps[0].service or 'main'}; "
            f"volumes declared by the environment: {declared}. Every attempt used a new random marker."[:500],
            evaluated[:500],
        ]

    @staticmethod
    def _next_actions(
        decision: Decision,
        finding: Finding,
        version: VersionMatch,
        record: ConfirmationRecord,
        env: ConfirmationEnvironment | None,
    ) -> tuple[NextAction, ...]:
        actions: list[NextAction] = []
        if version is VersionMatch.CHANGED:
            target: dict[str, str | int | bool | tuple[str, ...]] = (
                {"command": "boundary witness replay", "witness_id": finding.witness_id, "against": "current"}
                if finding.witness_id is not None
                else {"command": "boundary confirm", "finding_id": finding.finding_id, "against": "current"}
            )
            actions.append(
                NextAction(
                    tool="cli",
                    arguments=target,
                    why="the environment changed since the finding; replay its recipe against the current version",
                )
            )
            if env is not None:
                actions.append(
                    NextAction(
                        tool="boundary_audit",
                        arguments={"environment_id": env.environment_id},
                        why="or re-audit the environment as it is now",
                    )
                )
        if "requirement not approved" in decision.reasons:
            actions.append(
                NextAction(
                    tool="boundary_spec_approve",
                    why="the requirement is not approved; a human must approve it before CONFIRMED is possible",
                    requires_user=True,
                )
            )
        if record.witness_id is not None:
            actions.append(NextAction(tool="boundary_get", arguments={"id": record.witness_id}, why="read the witness"))
        return tuple(actions[:5])

    def end_audit(self, audit_id: str) -> tuple[str, ...]:
        """End a confirmation audit's backend resources (per-audit stand-ins); return the residual.

        Uses the backend's ``end_audit`` when it has one (BM-05 ``DockerBackend``); never raises. The
        audit's shared control runs are forgotten first: a later confirmation can never reuse them.
        """
        self._batches.forget(audit_id)
        ender = getattr(self._backend, "end_audit", None)
        if not callable(ender):
            return ()
        try:
            status = ender(audit_id)
        except Exception:  # noqa: BLE001 - cleanup failures are reported as residual, never raised
            _LOG.warning("bm11 end_audit(%s) failed", audit_id, exc_info=True)
            return (f"audit:{audit_id}",)
        residual = getattr(status, "residual", ())
        return tuple(str(r)[:256] for r in residual)[:100]


__all__ = [
    "DEEP_REPRODUCTIONS",
    "HIDDEN_CATEGORIES",
    "SUPPORTED_CATEGORIES",
    "ConfirmContext",
    "ConfirmationResult",
    "ConfirmationService",
    "new_confirmation_id",
]
