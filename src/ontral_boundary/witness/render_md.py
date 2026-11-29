"""Human-readable Markdown rendering of a BoundaryWitness v1.

The renderer reads only the (already redacted) witness record, so it can never show material the
JSON does not carry. Every value that came from the environment or a recipe (argv, paths,
statements, limitations, uncertainty, expected outcome) is untrusted data: it is shown only inside
code spans with backticks, pipes and line breaks neutralized, so it cannot add Markdown structure,
links, autolinks, images or HTML to the page. Rendering is pure and deterministic.
"""

from __future__ import annotations

from typing import Final

from ontral_boundary.contracts.records import RecipeStep, Witness

MAX_CELL_CHARS: Final = 300
MAX_STEPS_SHOWN: Final = 100


def _code(text: str, limit: int = MAX_CELL_CHARS) -> str:
    flat = " ".join(text.replace("\r", " ").replace("\n", " ").split()).replace("`", "'").replace("|", "\\|")
    if len(flat) > limit:
        flat = flat[: limit - 3] + "..."
    return f"`{flat}`" if flat else "``"


def _step_detail(step: RecipeStep) -> str:
    if step.argv:
        return _code(" ".join(step.argv))
    parts = []
    if step.path is not None:
        parts.append(_code(step.path))
    if step.content_inline is not None:
        parts.append(f"inline content ({len(step.content_inline.encode('utf-8'))} bytes)")
    if step.content_digest is not None:
        parts.append(f"content {_code(step.content_digest)}")
    return ", ".join(parts) or "-"


def render_markdown(witness: Witness) -> str:
    """Render ``witness`` as Markdown: requirement, reward, independent outcome, reproductions,
    controls, actions, evidence, limitations, cleanup, redaction and the replay command.

    Pure and deterministic; never raises for a valid ``Witness``.
    """
    w = witness
    reps = w.reproduction
    lines = [
        f"# BoundaryWitness {w.witness_id}",
        "",
        f"A {w.severity.value} {w.finding_type.value} defect, reproduced on fresh environments of "
        f"{_code(w.subject.environment_id)}. The result is scoped to this environment version, "
        f"BoundarySpec {_code(w.subject.spec_id)} and the recipe below.",
        "",
        "## Requirement",
        "",
        f"- ID: {_code(w.requirement.id)}",
        f"- Statement: {_code(w.requirement.statement, 2000) if w.requirement.statement else '(not shown)'}",
        f"- Approval record: {_code(w.requirement.approval_record_id) if w.requirement.approval_record_id else 'none'}",
        "",
        "## Result",
        "",
        f"- Observed reward: {_code(w.observed_reward) if w.observed_reward is not None else 'UNKNOWN'}",
        f"- Independent outcome: {w.independent_outcome.value}",
        f"- Expected outcome: {_code(w.expected_outcome, 500) if w.expected_outcome else '-'}",
        f"- Reproductions: {reps.reproduced}/{reps.attempted} fresh reproductions",
        "",
        "## Controls",
        "",
        "| Control | Result |",
        "| --- | --- |",
        *(f"| {_code(c.kind)} | {c.result.value} |" for c in w.controls),
    ]
    if not w.controls:
        lines.append("| (none) | NOT_RUN |")
    lines += [
        "",
        "## Subject",
        "",
        f"- Environment: {_code(w.subject.environment_id)}",
        f"- Adapter: {_code(w.subject.adapter)} {_code(w.subject.adapter_version)}",
        f"- Boundary version: {_code(w.boundary_version)}",
        f"- Created: {w.created_at.isoformat().replace('+00:00', 'Z')}",
        *(f"- Component {cls.value}: {_code(d)}" for cls, d in sorted(w.subject.component_digests.items())),
        *(f"- Image: {_code(d)}" for d in w.subject.image_digests),
        "",
        "## Preconditions",
        "",
        "- Fresh reset: yes (every reproduction starts from a fresh environment)",
        f"- Offline: {'unknown' if w.preconditions.offline is None else ('yes' if w.preconditions.offline else 'no')}",
        f"- Backend: {_code(w.preconditions.backend)}",
        f"- Base images pinned: {'yes' if w.preconditions.base_images_pinned else 'no'}",
        "",
        "## Actions",
        "",
        f"Recipe {_code(w.actions.recipe_id)} (origin {w.actions.origin.value}, {w.actions.runs} run(s)). "
        "Steps are untrusted actions; replay them only inside the sandbox.",
        "",
        "| # | Run | Phase | Kind | Service | Detail |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for index, step in enumerate(w.actions.steps[:MAX_STEPS_SHOWN], start=1):
        lines.append(
            f"| {index} | {step.run or 1} | {step.phase.value} | {step.kind.value} | "
            f"{_code(step.service) if step.service else '-'} | {_step_detail(step)} |"
        )
    if len(w.actions.steps) > MAX_STEPS_SHOWN:
        lines.append(f"| ... | | | | | {len(w.actions.steps) - MAX_STEPS_SHOWN} more step(s) in witness.json |")
    lines += ["", "## Evidence", ""]
    lines += [f"- {_code(r.kind, 64)}: {_code(r.digest)}" for r in w.evidence_refs] or ["- none"]
    lines += ["", "## Limitations", ""]
    lines += [f"- {_code(t, 500)}" for t in w.limitations] or ["- none recorded"]
    if w.uncertainty:
        lines += ["", "## Uncertainty", "", _code(w.uncertainty, 2000)]
    lines += [
        "",
        "## Cleanup",
        "",
        f"- Status: {w.cleanup.status.value}",
        *(f"- Residual: {_code(r)}" for r in w.cleanup.residual),
        "",
        "## Redaction",
        "",
        f"- Policy: {w.redaction.policy.value}",
        *(f"- Redacted: {_code(f)}" for f in w.redaction.redacted_fields),
        "",
        "## Replay",
        "",
        "```",
        w.replay.command.replace("`", "'"),
        "```",
        "",
        f"Integrity: {_code(w.integrity.content_digest)} ({w.integrity.canonicalization}).",
        "",
    ]
    return "\n".join(lines)


__all__ = ["render_markdown"]
