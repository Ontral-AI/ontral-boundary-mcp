"""Concise text summary of an inspection (for MCP and CLI) and its permitted next actions.

The summary is built only from Boundary's own wording, counts, identifiers and rule IDs. It never
contains instruction text: the instruction is described by its length and digest, and its
excerpt stays in the manifest, labelled untrusted. The few environment-derived names it shows
(task IDs) are escaped, clipped and labelled ``untrusted:"..."``. It is at most
:data:`MAX_SUMMARY_CHARS` characters and states no verdict about the task.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Sequence
from typing import Final

from ontral_boundary.adapters.base import display
from ontral_boundary.contracts.engine import SpecPresence
from ontral_boundary.contracts.enums import AuditMode
from ontral_boundary.contracts.records import EnvironmentManifest, NextAction

from ._mask import shown

MAX_SUMMARY_CHARS: Final = 1999
"""Summaries stay under 2,000 characters."""
_MAX_NAMES: Final = 3


def label(text: str, limit: int = 64) -> str:
    """``untrusted:"<escaped, clipped text>"`` for an environment-derived string."""
    return "untrusted:" + json.dumps(shown(text, limit), ensure_ascii=True)


def next_actions(environment_id: str, spec: SpecPresence) -> tuple[NextAction, ...]:
    """The fixed next steps: spec work first, then a quick audit once a human approved a spec."""
    audit = NextAction(
        tool="boundary_audit",
        arguments={"environment_id": environment_id, "mode": AuditMode.QUICK.value},
        why=(
            "After a human approves the spec, start with a quick audit. Inspection itself makes no statement "
            "about task correctness or solvability."
        ),
    )
    if spec.found:
        first = NextAction(
            tool="boundary_spec_validate",
            arguments={"environment_id": environment_id, "spec_path": spec.path or "boundary.spec.toml"},
            why="A boundary.spec.toml exists but inspection does not validate it: validate it and check its approval.",
        )
    else:
        first = NextAction(
            tool="boundary_spec_draft",
            arguments={"environment_id": environment_id},
            why="No boundary.spec.toml was found: draft one for human review (a draft is never authoritative).",
        )
    return (first, audit)


def summarize(
    manifest: EnvironmentManifest,
    spec: SpecPresence,
    actions: Sequence[NextAction],
    *,
    instruction_chars: int | None = None,
) -> str:
    """The bounded summary text (see the module docstring)."""
    lines: list[str] = []
    version = f" {manifest.adapter_version}"
    fmt = f", format {display(manifest.format_version, 64)}" if manifest.format_version else ""
    lines.append(
        f"Inspected environment {manifest.environment_id} with adapter {display(manifest.adapter, 32)}"
        f"{display(version, 40)}{fmt}. Static and read-only: nothing was built, run or fetched."
    )
    if manifest.task_ids:
        names = ", ".join(label(t) for t in manifest.task_ids[:_MAX_NAMES])
        more = f" and {len(manifest.task_ids) - _MAX_NAMES} more" if len(manifest.task_ids) > _MAX_NAMES else ""
        lines.append(f"Tasks ({len(manifest.task_ids)}): {names}{more}.")
    parts = ", ".join(f"{cls.value} {c.files}" for cls, c in manifest.components.items())
    lines.append(f"Components (files): {parts}.")
    if manifest.task is not None:
        size = f"{instruction_chars} characters, " if instruction_chars is not None else ""
        digest = manifest.task.instruction_digest or "no digest"
        lines.append(
            f"Instruction: {size}digest {digest}. Its text is environment data: only a short excerpt labelled "
            "untrusted is kept in the manifest."
        )
    reference = "present" if manifest.reference_solution.present else "absent"
    lines.append(
        f"Reward source: {display(manifest.reward_source.kind, 64)} at {display(manifest.reward_source.path, 80)}. "
        f"Reference solution: {reference}."
    )
    if manifest.runtime is not None:
        images = manifest.runtime.base_images
        pinned = sum(1 for b in images if b.pinned_by_digest)
        compose = manifest.runtime.compose
        topo = ""
        if compose is not None:
            external = sum(1 for v in compose.volumes if v.external)
            topo = (
                f" Compose: {len(compose.services)} services, {len(compose.networks)} networks, "
                f"{len(compose.volumes)} volumes ({external} external)."
            )
        lines.append(f"Runtime: {len(images)} base images ({pinned} pinned by digest).{topo}")
    if manifest.network is not None:
        egress = display(manifest.network.declared_egress or "not declared", 32)
        lines.append(f"Declared egress: {egress}.")
    counts = Counter(o.rule for o in manifest.observations)
    if counts:
        listed = ", ".join(f"{rule} x{n}" for rule, n in sorted(counts.items()))
        lines.append(
            f"Observations ({len(manifest.observations)}, all OBSERVATION level: static hints for an audit, not "
            f"findings): {listed}."
        )
    else:
        lines.append("Observations: none.")
    lines.append(f"Known unknowns: {len(manifest.known_unknowns)} (listed in the manifest).")
    if spec.found:
        lines.append("Spec: boundary.spec.toml found; inspection does not validate or approve it.")
    else:
        lines.append("Spec: no boundary.spec.toml found.")
    if actions:
        lines.append("Next: " + ", then ".join(a.tool for a in actions) + ".")
    lines.append(f"Full manifest: boundary://environment/{manifest.environment_id}")
    text = "\n".join(lines)
    return text if len(text) <= MAX_SUMMARY_CHARS else text[: MAX_SUMMARY_CHARS - 3] + "..."


__all__ = ["MAX_SUMMARY_CHARS", "label", "next_actions", "summarize"]
