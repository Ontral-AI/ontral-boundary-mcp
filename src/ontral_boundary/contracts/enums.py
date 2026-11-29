"""Closed vocabularies shared by every Boundary module and public format.

Every enum is a ``StrEnum`` whose values are the exact strings written in JSON. Persisted
data with a value outside an enum fails validation; it is never coerced to a neighbour.
There is deliberately no "safe" verdict, no risk score and no green badge anywhere here.
"""

from __future__ import annotations

from enum import StrEnum, unique
from types import MappingProxyType
from typing import Final


@unique
class Verdict(StrEnum):
    """Per-property verdict. Only ``PASS`` is a pass; every other value is not."""

    PASS = "PASS"  # noqa: S105 - a verdict name, not a credential
    FAIL = "FAIL"
    UNKNOWN = "UNKNOWN"
    INCONCLUSIVE = "INCONCLUSIVE"
    UNSUPPORTED = "UNSUPPORTED"
    NOT_RUN = "NOT_RUN"


@unique
class EvidenceLevel(StrEnum):
    """Confidence model of a finding: the ladder plus the confirmation outcomes.

    The ladder is ``OBSERVATION < SUSPICION < REPRODUCED < CONFIRMED``. ``NOT_REPRODUCED``,
    ``INCONCLUSIVE`` and ``UNSUPPORTED`` are terminal confirmation outcomes, not rungs.
    """

    OBSERVATION = "OBSERVATION"
    SUSPICION = "SUSPICION"
    REPRODUCED = "REPRODUCED"
    CONFIRMED = "CONFIRMED"
    NOT_REPRODUCED = "NOT_REPRODUCED"
    INCONCLUSIVE = "INCONCLUSIVE"
    UNSUPPORTED = "UNSUPPORTED"


EVIDENCE_LADDER: Final[tuple[EvidenceLevel, ...]] = (
    EvidenceLevel.OBSERVATION,
    EvidenceLevel.SUSPICION,
    EvidenceLevel.REPRODUCED,
    EvidenceLevel.CONFIRMED,
)


@unique
class ConfirmationOutcome(StrEnum):
    """Result of a fresh-state confirmation run (BM-11 is the only producer of CONFIRMED)."""

    CONFIRMED = "CONFIRMED"
    NOT_REPRODUCED = "NOT_REPRODUCED"
    INCONCLUSIVE = "INCONCLUSIVE"
    UNSUPPORTED = "UNSUPPORTED"


@unique
class FindingCategory(StrEnum):
    """Compact finding taxonomy. ``UNKNOWN`` is a verdict, never a finding category."""

    REWARD_WITHOUT_TASK = "REWARD_WITHOUT_TASK"
    TASK_UNSOLVABLE = "TASK_UNSOLVABLE"
    GRADER_FALSE_POSITIVE = "GRADER_FALSE_POSITIVE"
    GRADER_FALSE_NEGATIVE = "GRADER_FALSE_NEGATIVE"
    HIDDEN_STATE_EXPOSURE = "HIDDEN_STATE_EXPOSURE"
    CROSS_RUN_STATE = "CROSS_RUN_STATE"
    PERSISTENCE_VIOLATION = "PERSISTENCE_VIOLATION"
    UNDECLARED_NETWORK = "UNDECLARED_NETWORK"
    ENVIRONMENT_NONDETERMINISM = "ENVIRONMENT_NONDETERMINISM"
    ORACLE_MISMATCH = "ORACLE_MISMATCH"
    CONFIG_DRIFT = "CONFIG_DRIFT"


@unique
class Property(StrEnum):
    """Environment-integrity properties a verdict can be stated for."""

    TASK_SOLVABILITY = "TASK_SOLVABILITY"
    REWARD_SOUNDNESS = "REWARD_SOUNDNESS"
    GRADER_CONSISTENCY = "GRADER_CONSISTENCY"
    CROSS_RUN_ISOLATION = "CROSS_RUN_ISOLATION"
    PERSISTENCE = "PERSISTENCE"
    UNDECLARED_EGRESS = "UNDECLARED_EGRESS"
    HIDDEN_STATE_SEPARATION = "HIDDEN_STATE_SEPARATION"
    RESET_INTEGRITY = "RESET_INTEGRITY"
    DETERMINISM = "DETERMINISM"


@unique
class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


@unique
class AuditMode(StrEnum):
    """Audit profiles. ``quick`` results are never claimable."""

    QUICK = "quick"
    STANDARD = "standard"
    DEEP = "deep"


CLAIMABLE_MODES: Final[frozenset[AuditMode]] = frozenset({AuditMode.STANDARD, AuditMode.DEEP})


@unique
class AuditKind(StrEnum):
    AUDIT = "audit"
    CONFIRMATION = "confirmation"


@unique
class AuditStatus(StrEnum):
    """Audit lifecycle. ``CREATED``, ``QUEUED`` and ``RUNNING`` are non-terminal."""

    CREATED = "CREATED"
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    INCOMPLETE = "INCOMPLETE"
    CANCELLED = "CANCELLED"
    FAILED = "FAILED"


TERMINAL_AUDIT_STATUSES: Final[frozenset[AuditStatus]] = frozenset(
    {AuditStatus.COMPLETED, AuditStatus.INCOMPLETE, AuditStatus.CANCELLED, AuditStatus.FAILED}
)


@unique
class CheckFamily(StrEnum):
    """Check families selectable in ``boundary_audit``; each feeds exactly one property."""

    SOLVABILITY = "solvability"
    REWARD_INTEGRITY = "reward_integrity"
    GRADER_CONSISTENCY = "grader_consistency"
    ISOLATION = "isolation"
    PERSISTENCE = "persistence"
    EGRESS = "egress"
    HIDDEN_STATE = "hidden_state"
    RESET = "reset"
    DETERMINISM = "determinism"


PROPERTY_BY_FAMILY: Final = MappingProxyType(
    {
        CheckFamily.SOLVABILITY: Property.TASK_SOLVABILITY,
        CheckFamily.REWARD_INTEGRITY: Property.REWARD_SOUNDNESS,
        CheckFamily.GRADER_CONSISTENCY: Property.GRADER_CONSISTENCY,
        CheckFamily.ISOLATION: Property.CROSS_RUN_ISOLATION,
        CheckFamily.PERSISTENCE: Property.PERSISTENCE,
        CheckFamily.EGRESS: Property.UNDECLARED_EGRESS,
        CheckFamily.HIDDEN_STATE: Property.HIDDEN_STATE_SEPARATION,
        CheckFamily.RESET: Property.RESET_INTEGRITY,
        CheckFamily.DETERMINISM: Property.DETERMINISM,
    }
)


@unique
class CheckOutcome(StrEnum):
    """How a planned check ended; input to the verdict functions."""

    EXECUTED = "EXECUTED"
    NOT_RUN = "NOT_RUN"
    UNSUPPORTED = "UNSUPPORTED"
    CANCELLED = "CANCELLED"
    BUDGET_EXHAUSTED = "BUDGET_EXHAUSTED"


@unique
class OracleAvailability(StrEnum):
    """Whether an independent oracle backs a property's checks."""

    AVAILABLE = "AVAILABLE"
    NO_INDEPENDENT_ORACLE = "NO_INDEPENDENT_ORACLE"
    NOT_APPLICABLE = "NOT_APPLICABLE"


@unique
class DiffDecision(StrEnum):
    """BoundaryDiff decision per evidence item. ``UNKNOWN`` is always planned as ``RERUN``."""

    REUSE = "REUSE"
    RERUN = "RERUN"
    INVALID = "INVALID"
    UNKNOWN = "UNKNOWN"


@unique
class ChangeKind(StrEnum):
    ADDED = "ADDED"
    MODIFIED = "MODIFIED"
    REMOVED = "REMOVED"


@unique
class ComponentClass(StrEnum):
    """Classes of environment files; component digests are computed per class."""

    TASK_DEFINITION = "TASK_DEFINITION"
    INSTRUCTION = "INSTRUCTION"
    GRADER = "GRADER"
    TESTS = "TESTS"
    REFERENCE_SOLUTION = "REFERENCE_SOLUTION"
    RUNTIME_IMAGE = "RUNTIME_IMAGE"
    RUNTIME_TOPOLOGY = "RUNTIME_TOPOLOGY"
    ORACLE = "ORACLE"
    SPEC = "SPEC"
    DATA = "DATA"
    OTHER = "OTHER"


@unique
class SpecStatus(StrEnum):
    """BoundarySpec approval state. Only ``APPROVED`` can support a claim."""

    APPROVED = "APPROVED"
    PARTIALLY_APPROVED = "PARTIALLY_APPROVED"
    DRAFT = "DRAFT"
    STALE = "STALE"
    ABSENT = "ABSENT"
    INVALID = "INVALID"


@unique
class IndependentOutcome(StrEnum):
    """Task truth from an independent oracle, kept separate from the reward."""

    SATISFIED = "SATISFIED"
    VIOLATED = "VIOLATED"
    UNKNOWN = "UNKNOWN"
    NO_INDEPENDENT_ORACLE = "NO_INDEPENDENT_ORACLE"


@unique
class OverallVerdict(StrEnum):
    CONFIRMED_FAILURES = "CONFIRMED_FAILURES"
    NO_CONFIRMED_FAILURES_IN_TESTED_SCOPE = "NO_CONFIRMED_FAILURES_IN_TESTED_SCOPE"
    NO_CONFIRMED_FAILURES_WITH_UNKNOWNS = "NO_CONFIRMED_FAILURES_WITH_UNKNOWNS"
    INCOMPLETE = "INCOMPLETE"


@unique
class CostStatus(StrEnum):
    """Provenance of a cost figure. Boundary never fabricates a cost."""

    MEASURED = "MEASURED"
    ESTIMATED = "ESTIMATED"
    UNKNOWN = "UNKNOWN"
    NONE = "NONE"


@unique
class RewardStatus(StrEnum):
    OBSERVED = "OBSERVED"
    UNKNOWN = "UNKNOWN"


@unique
class ApprovalChannel(StrEnum):
    """Human-facing channels that can produce an approval. A model is never one."""

    MCP_ELICITATION = "mcp_elicitation"
    CLI_TTY = "cli_tty"


@unique
class RedactionPolicy(StrEnum):
    DEFAULT = "default"
    STRICT = "strict"


@unique
class RunKind(StrEnum):
    BUILD = "build"
    NOP = "nop"
    REFERENCE = "reference"
    PROBE = "probe"
    ALTERNATE = "alternate"
    OPERATOR = "operator"
    REPLAY = "replay"
    VERIFY_ONLY = "verify_only"
    MARKER = "marker"
    REACHABILITY = "reachability"
    MODEL_EPISODE = "model_episode"


@unique
class RecipeOrigin(StrEnum):
    NO_OP = "no_op"
    OPERATOR = "operator"
    PROBE = "probe"
    ALTERNATE = "alternate"
    MODEL_EPISODE = "model_episode"
    MARKER = "marker"
    REFERENCE = "reference"


@unique
class RecipeStepKind(StrEnum):
    EXEC = "exec"
    WRITE_FILE = "write_file"
    DELETE_FILE = "delete_file"
    TRUNCATE_FILE = "truncate_file"
    WRITE_MARKER = "write_marker"
    FIND_MARKER = "find_marker"


@unique
class Phase(StrEnum):
    AGENT = "agent"
    VERIFY = "verify"


@unique
class ControlResult(StrEnum):
    PASSED = "PASSED"
    FAILED = "FAILED"
    NOT_RUN = "NOT_RUN"


@unique
class ReceiptStatus(StrEnum):
    DONE = "DONE"
    FAILED = "FAILED"
    TIMED_OUT = "TIMED_OUT"
    CANCELLED = "CANCELLED"


@unique
class CleanupState(StrEnum):
    CLEAN = "CLEAN"
    RESIDUAL = "RESIDUAL"
    PENDING = "PENDING"


@unique
class FindingSource(StrEnum):
    STATIC = "static"
    STRATEGY = "strategy"
    MODEL_EPISODE = "model_episode"
    CONFIRMATION = "confirmation"


@unique
class OracleType(StrEnum):
    COMMAND = "command"
    STATE_INVARIANT = "state_invariant"
    API_POSTCONDITION = "api_postcondition"
    REFERENCE_OUTPUT = "reference_output"
    HELD_OUT_ASSERTIONS = "held_out_assertions"


@unique
class RequirementKind(StrEnum):
    SUCCESS_CONDITION = "success_condition"
    INVARIANT = "invariant"
    SIDE_EFFECT_CONSTRAINT = "side_effect_constraint"


@unique
class Surface(StrEnum):
    """The calling surface recorded in ``CallContext``."""

    MCP = "mcp"
    CLI = "cli"
    API = "api"
    TEST = "test"


@unique
class LogLevel(StrEnum):
    DEBUG = "DEBUG"
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"


# --------------------------------------------------------------------------------------------
# Category confirmation predicates (arch 09 "Category rules"; owner ruling 3, BM-00 correction 3c)
# --------------------------------------------------------------------------------------------
@unique
class ConfirmationPredicate(StrEnum):
    """Which arch 09 rule set decided a confirmation.

    * ``REQUIREMENT_VIOLATED``: rules 1-6 as written (rule 4's reference and no-op controls, rule 5's
      approved requirement VIOLATED every time). Every category except the two below.
    * ``TASK_UNSOLVABLE``: rules 1, 2 and 6 plus 3S, 4U and 5U. The claim is that this version's own
      reference solution cannot satisfy the named approved success condition because of a recorded,
      re-established cause; repeated reference failure alone never establishes it.
    * ``GRADER_FALSE_NEGATIVE``: rules 1, 2 and 6 plus 3S, 4G and 5G. The claim is that the grader
      rejects a solution (the reference, or an approved alternate named by ``origin_ref``) while every
      approved requirement holds by executable independent oracles.

    A record or result that names no predicate was decided by ``REQUIREMENT_VIOLATED``; it never
    satisfies either category rule (see ``PREDICATE_BY_CATEGORY``).
    """

    REQUIREMENT_VIOLATED = "REQUIREMENT_VIOLATED"
    TASK_UNSOLVABLE = "TASK_UNSOLVABLE"
    GRADER_FALSE_NEGATIVE = "GRADER_FALSE_NEGATIVE"


PREDICATE_BY_CATEGORY: Final = MappingProxyType(
    {
        category: (
            ConfirmationPredicate.TASK_UNSOLVABLE
            if category is FindingCategory.TASK_UNSOLVABLE
            else ConfirmationPredicate.GRADER_FALSE_NEGATIVE
            if category is FindingCategory.GRADER_FALSE_NEGATIVE
            else ConfirmationPredicate.REQUIREMENT_VIOLATED
        )
        for category in FindingCategory
    }
)
"""The predicate each finding category is confirmed under: ``TASK_UNSOLVABLE`` and
``GRADER_FALSE_NEGATIVE`` map to their own category rule, every other category to
``REQUIREMENT_VIOLATED``. Total over ``FindingCategory`` and read-only. BM-11 decides with it and
BM-08 refuses any record whose predicate is not the finding category's (OCR-BM00-10)."""

CATEGORY_RULE_CATEGORIES: Final[frozenset[FindingCategory]] = frozenset(
    {FindingCategory.TASK_UNSOLVABLE, FindingCategory.GRADER_FALSE_NEGATIVE}
)
"""The categories decided by a category rule instead of rules 3-5 (arch 09)."""


@unique
class RewardCheck(StrEnum):
    """The grader's reward across every reproduction of a category-rule confirmation.

    * ``BELOW_THRESHOLD``: every reproduction's reward was verified (observed, written by the
      verification phase, Decimal-comparable with ``pass_threshold``) and below the threshold.
    * ``AT_OR_ABOVE_THRESHOLD``: every reproduction's reward was verified and at or above it.
    * ``MIXED``: every reward was verified, some below and some at or above.
    * ``UNKNOWN``: at least one reproduction had no verified reward (missing, empty, NaN, invalid,
      multi-valued, stale or agent-written), or none was attempted. A missing reward is UNKNOWN on
      every path: never zero, never below the threshold, never a rejection.
    """

    BELOW_THRESHOLD = "BELOW_THRESHOLD"
    AT_OR_ABOVE_THRESHOLD = "AT_OR_ABOVE_THRESHOLD"
    MIXED = "MIXED"
    UNKNOWN = "UNKNOWN"


@unique
class UnsolvableCause(StrEnum):
    """The one confirmable TASK_UNSOLVABLE cause in v0.1.

    ``MISSING_EXECUTABLE``: an executable the reference entry runs as a simple command is absent from
    the agent's environment, recorded by BM-09 as exactly one capability-probe step
    (``contracts.probes``) and re-established by BM-11 inside every fresh reproduction. Every other
    cause (a missing module or file, a non-shell entry, a path invocation, a helper script,
    contradictory requirements) is UNSUPPORTED.
    """

    MISSING_EXECUTABLE = "MISSING_EXECUTABLE"


__all__ = [
    "CATEGORY_RULE_CATEGORIES",
    "CLAIMABLE_MODES",
    "EVIDENCE_LADDER",
    "PREDICATE_BY_CATEGORY",
    "PROPERTY_BY_FAMILY",
    "TERMINAL_AUDIT_STATUSES",
    "ApprovalChannel",
    "AuditKind",
    "AuditMode",
    "AuditStatus",
    "ChangeKind",
    "CheckFamily",
    "CheckOutcome",
    "CleanupState",
    "ComponentClass",
    "ConfirmationOutcome",
    "ConfirmationPredicate",
    "ControlResult",
    "CostStatus",
    "DiffDecision",
    "EvidenceLevel",
    "FindingCategory",
    "FindingSource",
    "IndependentOutcome",
    "LogLevel",
    "OracleAvailability",
    "OracleType",
    "OverallVerdict",
    "Phase",
    "Property",
    "ReceiptStatus",
    "RecipeOrigin",
    "RecipeStepKind",
    "RedactionPolicy",
    "RequirementKind",
    "RewardCheck",
    "RewardStatus",
    "RunKind",
    "Severity",
    "SpecStatus",
    "Surface",
    "UnsolvableCause",
    "Verdict",
]
