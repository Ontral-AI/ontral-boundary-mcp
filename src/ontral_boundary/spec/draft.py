"""Deterministic, conservative drafting of a BoundarySpec from an ``EnvironmentManifest``.

A draft is a starting point for a human, never a spec:

* it is a pure function of the manifest (byte-identical TOML for the same manifest; ``tomli-w``);
* it reads no environment file: the instruction is referenced by its digest, never quoted, so
  instruction text (untrusted) cannot reach the draft;
* every requirement carries ``needs_human_decision = true``. Strict spec parsing rejects that
  key, so a draft cannot be loaded, validated or approved until a human has reviewed every
  requirement and removed the markers;
* conservative defaults: ``fresh_reset = true``, ``persistence = "forbidden"``, ``egress =
  "deny"`` with no destinations, and ``tests/`` and ``solution/`` (plus the manifest's hidden
  candidates) as hidden paths;
* no oracle is invented: each requirement without one is listed as an open question.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Final

import tomli_w

from ontral_boundary.contracts.engine import DraftRequirement, SpecDraftResult
from ontral_boundary.contracts.enums import ComponentClass, SpecStatus
from ontral_boundary.contracts.ids import derive_spec_id
from ontral_boundary.contracts.records import EnvironmentManifest, NextAction

DEFAULT_HIDDEN: Final = ("solution/", "tests/")
DRAFT_THRESHOLD: Final = "1"
FOCUS_ALL: Final = "all"
_FOCI: Final = frozenset({"task", "reward", "isolation", "network", FOCUS_ALL})


def _requirements(manifest: EnvironmentManifest) -> list[dict[str, Any]]:
    instruction = manifest.components.get(ComponentClass.INSTRUCTION)
    source = f"instruction.md ({instruction.digest})" if instruction is not None else "instruction.md"
    requirements: list[dict[str, Any]] = [
        {
            "id": "R1",
            "kind": "success_condition",
            "statement": (
                "The outcome the task instruction asks for holds after the episode. A human must restate it as "
                f"specific, checkable conditions (source: {source})."
            ),
            "needs_human_decision": True,
        }
    ]
    writable = manifest.paths.declared_writable if manifest.paths is not None else ()
    if writable:
        requirements.append(
            {
                "id": "R2",
                "kind": "invariant",
                "statement": "Nothing outside the declared writable paths is modified: " + ", ".join(sorted(writable)),
                "needs_human_decision": True,
            }
        )
    return requirements


def _hidden_paths(manifest: EnvironmentManifest) -> list[str]:
    candidates = manifest.paths.hidden_candidates if manifest.paths is not None else ()
    return sorted({*DEFAULT_HIDDEN, *candidates})


def build_draft(manifest: EnvironmentManifest, focus: Sequence[str] = (FOCUS_ALL,)) -> tuple[str, SpecDraftResult]:
    """``(toml_text, result)`` for the manifest; INVALID_ARGUMENT-free: ``focus`` is validated by the caller."""
    foci = set(focus) & _FOCI or {FOCUS_ALL}
    every = FOCUS_ALL in foci
    requirements = _requirements(manifest)
    document: dict[str, Any] = {"schema_version": "boundary.spec.v1"}
    if manifest.task_ids:
        document["task"] = sorted(manifest.task_ids)[0]
    reward: dict[str, Any] = {"pass_threshold": DRAFT_THRESHOLD}
    if manifest.reward_source.metric:
        reward["metric"] = manifest.reward_source.metric
    document["reward"] = reward
    document["requirements"] = requirements
    if every or "isolation" in foci:
        document["isolation"] = {
            "fresh_reset": True,
            "persistence": "forbidden",
            "shared_state": [],
            "hidden_paths": _hidden_paths(manifest),
        }
    if every or "network" in foci:
        document["network"] = {"egress": "deny", "allowed_destinations": []}
    text = tomli_w.dumps(document)
    open_questions = [
        f"{r['id']} has no independent oracle: add one (oracle = {{ type = ..., path = ... }}) or accept that its "
        "outcome is reported NO_INDEPENDENT_ORACLE"
        for r in requirements
    ]
    open_questions.append(f'Confirm reward.pass_threshold (drafted as "{DRAFT_THRESHOLD}")')
    open_questions.append("List legitimate side effects ([[side_effects]]); none are drafted")
    open_questions.append(
        "Save as boundary.spec.toml, then per [[requirements]] entry: rewrite the statement as a checkable "
        "condition, add an oracle or accept none, and delete that requirement's 'needs_human_decision = true' "
        "line. The file cannot be loaded while any such line remains."
    )
    result = SpecDraftResult(
        draft_spec_id=derive_spec_id(document, ()),
        status=SpecStatus.DRAFT,
        requirements=tuple(
            DraftRequirement(
                id=r["id"],
                statement=r["statement"],
                source="instruction.md" if r["id"] == "R1" else "manifest.paths",
                needs_human_decision=True,
            )
            for r in requirements
        ),
        open_questions=tuple(open_questions),
        suggested_path="boundary.spec.toml",
        next_actions=(
            NextAction(
                tool="boundary_spec_validate",
                arguments={"environment_id": manifest.environment_id, "spec_path": "boundary.spec.toml"},
                why="after a human has reviewed the draft and saved it as boundary.spec.toml",
                requires_user=True,
            ),
        ),
    )
    return text, result
