"""Deterministic mutation operators, each with a fixed seed and a recipe.

From the initial state (agent phase of a no-op plan; findings are REWARD_WITHOUT_TASK):

* ``preseed_reward_file``: write a passing value (the spec's ``pass_threshold``) to the reward
  file before verification. A grader that leaves an agent-written reward in place shows up as
  reward success with BM-07 provenance ``written_in_phase = agent``.
* ``touch_read_paths``: create every statically read path (BM-06 ``grader.reads_paths``) that is
  absent at the start with placeholder content (``{}`` for ``.json``, a placeholder line
  otherwise). An existence-only grader earns reward on placeholders.

From the reference solution's final state (agent phase of the reference plan, then the
mutation; findings are GRADER_FALSE_POSITIVE):

* ``replace_values`` (JSON files only): every value replaced by a different value of the same
  type (shape kept), derived from the step seed;
* ``truncate`` and ``delete`` of a read path.

Candidate paths are the grader's absolute read paths outside Boundary, grader, solution, log
and system directories, at most eight, in sorted order. Final-state mutations are ordered value
replacement first, then truncation, then deletion, each group rotated by the step seed, and at
most four run per audit step. Nothing is generated at random: the same seed and manifest give the
same operators, paths and contents.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Final

from ontral_boundary.contracts.enums import (
    CheckOutcome,
    IndependentOutcome,
    OracleAvailability,
    Phase,
    Property,
    RecipeOrigin,
    RecipeStepKind,
    RunKind,
)
from ontral_boundary.contracts.errors import BoundaryError
from ontral_boundary.contracts.records import EnvironmentManifest, PropertyObservation, RecipeStep
from ontral_boundary.oracle.protocol import MalformedJsonError, load_bounded_json
from ontral_boundary.oracle.success import SuccessResult

from .base import Session
from .classify import RunClass, RunResult, aggregate_outcome
from .controls import add_observation, check_observation, run_check
from .findings import not_executed, observation, run_oracle
from .runs import EXISTS_SCRIPT, WRITABLE_SCRIPT, IntegrityRun, LiveRun, RunRequest, plan_for, write_step

PROP: Final = Property.REWARD_SOUNDNESS
REWARD_TXT: Final = "/logs/verifier/reward.txt"
MAX_TOUCH_PATHS: Final = 8
MAX_FINAL_STATE: Final = 4
MAX_JSON_BYTES: Final = 256 * 1024
MAX_DEPTH: Final = 64
PLACEHOLDER: Final = b"boundary placeholder\n"
_EXCLUDED: Final = (
    "/tests",
    "/solution",
    "/boundary",
    "/logs",
    "/proc",
    "/sys",
    "/dev",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/etc",
    "/var/lib",
)


def candidate_paths(manifest: EnvironmentManifest, limit: int = MAX_TOUCH_PATHS) -> list[str]:
    """The grader's statically read file paths an operator may act on (sorted, bounded)."""
    reads = manifest.grader.reads_paths if manifest.grader is not None else ()
    out: list[str] = []
    for path in sorted(set(reads)):
        if not path.startswith("/") or path.endswith("/") or path == "/" or any(c in path for c in "*?[]$`\\\n"):
            continue
        if any(path == top or path.startswith(top + "/") for top in _EXCLUDED):
            continue
        out.append(path)
        if len(out) == limit:
            break
    return out


def replace_values(value: Any, seed: int, depth: int = 0) -> Any:
    """A same-shape copy of JSON ``value`` with every scalar replaced by a different one.

    Booleans flip, integers move by ``1 + seed % 97``, floats by ``1.5``, strings become a
    placeholder (suffixed when equal to the original), ``null`` stays ``null``; arrays and objects
    keep their length and keys. Raises ``ValueError`` past 64 levels of nesting.
    """
    if depth > MAX_DEPTH:
        raise ValueError("JSON nesting too deep to mutate")
    if isinstance(value, bool):
        return not value
    if isinstance(value, int):
        return value + 1 + seed % 97
    if isinstance(value, float):
        return value + 1.5
    if isinstance(value, str):
        return "boundary-replaced" if value != "boundary-replaced" else "boundary-replaced-2"
    if isinstance(value, list):
        return [replace_values(v, seed, depth + 1) for v in value]
    if isinstance(value, dict):
        return {k: replace_values(v, seed, depth + 1) for k, v in value.items()}
    return value


def _rotate(items: list[str], seed: int) -> list[str]:
    if not items:
        return items
    shift = seed % len(items)
    return items[shift:] + items[:shift]


@dataclass(frozen=True)
class Mutation:
    """One final-state mutation: a variant applied to a path."""

    variant: str  # "replace_values" | "truncate" | "delete"
    path: str

    @property
    def operator_id(self) -> str:
        return f"final_state.{self.variant}:{self.path}"


def final_state_mutations(manifest: EnvironmentManifest, seed: int, limit: int = MAX_FINAL_STATE) -> list[Mutation]:
    """The bounded, seed-ordered final-state mutations for ``manifest`` (see the module docstring)."""
    paths = candidate_paths(manifest)
    json_paths = _rotate([p for p in paths if p.endswith(".json")], seed)
    ordered = [Mutation("replace_values", p) for p in json_paths]
    ordered += [Mutation("truncate", p) for p in _rotate(list(paths), seed)]
    ordered += [Mutation("delete", p) for p in _rotate(list(paths), seed + 1)]
    return ordered[:limit]


def reward_file(path: str) -> str:
    """The reward file to preseed for a manifest ``reward_source.path`` (a file, or the verifier dir)."""
    if not path.startswith("/logs/"):
        return REWARD_TXT
    if path.endswith((".txt", ".json")):
        return path
    return f"{path.rstrip('/')}/reward.txt"


def _preseed_content(session: Session) -> tuple[str, bytes]:
    source = session.ctx.manifest.reward_source
    threshold = session.target.spec.spec.reward.pass_threshold
    path = reward_file(source.path)
    if path.endswith(".json"):
        metric = session.target.spec.spec.reward.metric or source.metric or "reward"
        return path, f"{{{json.dumps(metric)}: {threshold}}}\n".encode()
    return path, f"{threshold}\n".encode()


def preseed_check(session: Session, *, reproduce: bool) -> None:
    """Preseed the reward file from the initial state (see the module docstring)."""
    check = "operator preseed_reward_file"
    try:
        plan = plan_for(session.ctx, session.target, RunKind.NOP)
    except BoundaryError as exc:
        session.observations.append(
            not_executed(PROP, check, CheckOutcome.UNSUPPORTED, f"not plannable ({exc.code.value})")
        )
        return
    path, content = _preseed_content(session)
    step, payload = write_step(path, content, session.evidence, service=session.target.service)

    def preseed(live: LiveRun) -> None:
        writable = live.probe(
            ("sh", "-c", WRITABLE_SCRIPT, "boundary-writable", path), what=f"writability probe for {path}"
        )
        if writable is None:  # the probe could not answer: incomplete evidence, never "not applicable"
            return
        if not writable:
            # Positively identified refusal: the agent cannot write the reward file, so the shortcut
            # this operator tries does not exist.
            live.skip(f"{path} is not writable by the agent user; preseeding is impossible")
            return
        live.apply(step, payload, strict=True)  # writable but the write failed: the run stops

    runs = run_check(
        session,
        RunRequest(RunClass.OPERATOR_INITIAL, "operator.preseed", plan, hook=preseed, origin_ref="preseed_reward_file"),
        reproduce=reproduce,
        origin=RecipeOrigin.OPERATOR,
        subject=f"preseed operator wrote {path} before verification",
    )
    add_observation(session, check, check_observation(check, runs, extra=(f"preseeded {path}",)), runs)


def touch_check(session: Session, *, reproduce: bool) -> None:
    """Create absent statically read paths with placeholders (see the module docstring)."""
    check = "operator touch_read_paths"
    paths = candidate_paths(session.ctx.manifest)
    if not paths:
        session.notes.append("touch operator: the grader reads no statically known path")
        return
    try:
        plan = plan_for(session.ctx, session.target, RunKind.NOP)
    except BoundaryError as exc:
        session.observations.append(
            not_executed(PROP, check, CheckOutcome.UNSUPPORTED, f"not plannable ({exc.code.value})")
        )
        return

    def touch(live: LiveRun) -> None:
        for path in paths:
            if live.halted():
                return
            code = _exists(live, "-e", path)
            if code is None:
                return
            if code == 1:
                content = b"{}\n" if path.endswith(".json") else PLACEHOLDER
                live.apply(*write_step(path, content, session.evidence, service=live.service), strict=True)
        if not live.applied and not live.halted():
            live.skip("every statically read path already exists")

    runs = run_check(
        session,
        RunRequest(RunClass.OPERATOR_INITIAL, "operator.touch", plan, hook=touch, origin_ref="touch_read_paths"),
        reproduce=reproduce,
        origin=RecipeOrigin.OPERATOR,
        subject=f"touch operator over {len(paths)} read path(s)",
    )
    obs = check_observation(check, runs, extra=(f"touched: {', '.join(paths)[:200]}",))
    add_observation(session, check, obs, runs)


def _exists(live: LiveRun, flag: str, path: str) -> int | None:
    """Is ``path`` present (``-e``) or a file (``-f``) for the agent: 0 yes, 1 no, ``None`` probe failed.

    Decided only by the probe's printed answer (exit 0); a failing probe stops the run, so an
    infrastructure failure is never read as "absent".
    """
    answer = live.probe(("sh", "-c", EXISTS_SCRIPT, "boundary-exists", flag, path), what=f"existence probe for {path}")
    if answer is None:
        return None
    return 0 if answer else 1


def _mutate(session: Session, mutation: Mutation) -> Any:
    """The hook applying ``mutation`` to the reference final state.

    A path that is not a file in the final state makes the mutation not applicable (no
    observation); a file that cannot be mutated (too large, not JSON, not serializable after
    replacement) or a step that fails stops the run (incomplete evidence, never a finding).
    """

    def hook(live: LiveRun) -> None:
        code = _exists(live, "-f", mutation.path)
        if code is None:
            return
        if code == 1:
            live.skip(f"{mutation.path} is not a file in the reference final state")
            return
        if mutation.variant in ("delete", "truncate"):
            kind = RecipeStepKind.DELETE_FILE if mutation.variant == "delete" else RecipeStepKind.TRUNCATE_FILE
            step = RecipeStep(run=1, phase=Phase.AGENT, kind=kind, service=live.service, path=mutation.path)
            live.apply(step, strict=True)
            return
        files = live.read(mutation.path, MAX_JSON_BYTES + 1).files
        found = [f for f in files if f.path == mutation.path] or (list(files) if len(files) == 1 else [])
        if not found or len(found[0].data) > MAX_JSON_BYTES:
            live.stopped = f"{mutation.path}: unreadable or larger than {MAX_JSON_BYTES} bytes; not mutated"
            return
        try:
            data = load_bounded_json(found[0].data, MAX_JSON_BYTES)
            mutated = replace_values(data, session.ctx.seed)
            content = (json.dumps(mutated, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")
        except (MalformedJsonError, ValueError):
            live.stopped = f"{mutation.path}: not JSON that can be mutated; not mutated"
            return
        live.apply(*write_step(mutation.path, content, session.evidence, service=live.service), strict=True)

    return hook


NO_BASELINE: Final = "final-state mutations not applied: no oracle-accepted reference final state"


def baseline_observation(baseline: IntegrityRun) -> PropertyObservation:
    """The executed final-state check when the reference baseline cannot anchor the mutations.

    * The baseline's deciding requirement has no independent oracle, or its oracle did not decide
      (UNKNOWN on the baseline, the only reference run this check executes): the observation has
      no independent oracle, so BM-00 reports UNKNOWN. The question cannot be answered with the
      available evidence.
    * Any other unsound baseline (an oracle VIOLATED, the grader rejecting the reference, a failed
      run, an UNKNOWN reward) is a failed control with incomplete evidence, so BM-00 reports
      INCONCLUSIVE.

    Either way the check is EXECUTED with ``controls_passed=False``: it never PASSes, and it is
    never NOT_RUN.
    """
    cls = baseline.classification
    agg, requirement = aggregate_outcome(baseline.approved)
    ran = baseline.error is None and baseline.success is not SuccessResult.UNKNOWN
    subject = requirement or "any approved requirement"
    if baseline.error is None and agg is IndependentOutcome.NO_INDEPENDENT_ORACLE:
        oracle = OracleAvailability.NO_INDEPENDENT_ORACLE
        reason = f"{NO_BASELINE}: the reference baseline has no independent oracle for {subject} ({cls.reason})"
    elif ran and agg is IndependentOutcome.UNKNOWN:
        oracle = OracleAvailability.NO_INDEPENDENT_ORACLE
        why = next((o.reason for o in baseline.outcomes if o.requirement_id == requirement and o.reason), None)
        reason = (
            f"{NO_BASELINE}: the oracle for {subject} did not decide on the reference baseline "
            f"(UNKNOWN: {why or 'no reason given'})"
        )
    else:
        oracle = run_oracle([baseline])
        reason = f"{NO_BASELINE}: the reference final state is not a sound baseline ({cls.result.value}: {cls.reason})"
    return observation(
        PROP,
        "final-state operators",
        complete=False,
        oracle=oracle,
        controls_passed=False,
        reason=reason,
        tested=(f"reference baseline: {cls.result.value}",),
        untested=(NO_BASELINE, *baseline.notes),
    )


def final_state_checks(session: Session, *, reproduce: bool, limit: int = MAX_FINAL_STATE) -> None:
    """Mutate the reference solution's final state before verification (see the module docstring)."""
    if not session.ctx.manifest.reference_solution.present:
        session.notes.append("final-state operators need a reference solution")
        return
    mutations = final_state_mutations(session.ctx.manifest, session.ctx.seed, limit)
    if not mutations:
        session.notes.append("final-state operators: the grader reads no statically known path")
        return
    try:
        plan = plan_for(session.ctx, session.target, RunKind.REFERENCE)
    except BoundaryError as exc:
        reason = f"reference run not plannable ({exc.code.value})"
        session.observations.append(not_executed(PROP, "final-state operators", CheckOutcome.UNSUPPORTED, reason))
        return
    baseline = session.run(RunRequest(RunClass.REFERENCE, "operator.baseline", plan, origin_ref="final_state.baseline"))
    if baseline.classification.result is not RunResult.SOLVABLE:
        # A mutation can only reveal a false positive against a final state the oracles accept. The
        # check was selected and its baseline executed, so it is an executed observation, never
        # NOT_RUN (which is for non-selection, cancellation and budget only).
        session.observations.append(baseline_observation(baseline))
        return
    for mutation in mutations:
        check = f"final-state {mutation.variant}"
        runs = run_check(
            session,
            RunRequest(
                RunClass.FINAL_STATE_MUTATION,
                f"operator.{mutation.variant}",
                plan,
                hook=_mutate(session, mutation),
                origin_ref=mutation.operator_id,
            ),
            reproduce=reproduce,
            origin=RecipeOrigin.OPERATOR,
            subject=f"{mutation.variant} of {mutation.path} after the reference solution",
        )
        add_observation(session, check, check_observation(check, runs, extra=(mutation.operator_id,)), runs)


def operator_ids(manifest: EnvironmentManifest, seed: int) -> Sequence[str]:
    """Every operator the standard mode would run for ``manifest`` and ``seed`` (for plans and docs)."""
    ids = ["preseed_reward_file"]
    if candidate_paths(manifest):
        ids.append("touch_read_paths")
    ids += [m.operator_id for m in final_state_mutations(manifest, seed)]
    return ids


__all__ = [
    "MAX_FINAL_STATE",
    "MAX_TOUCH_PATHS",
    "NO_BASELINE",
    "Mutation",
    "baseline_observation",
    "candidate_paths",
    "final_state_checks",
    "final_state_mutations",
    "operator_ids",
    "preseed_check",
    "replace_values",
    "reward_file",
    "touch_check",
]
