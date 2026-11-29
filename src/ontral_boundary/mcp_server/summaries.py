"""Fixed text templates for tool results (at most 4,000 characters each).

Every template states what was observed, the counts, the overall scoped statement and the next
step. Environment-derived strings (finding summaries, known unknowns, requirement text, file
names, issue messages) are rendered as ``untrusted: "..."``: control characters are removed, quotes
escaped and the excerpt capped, so environment text can be read as data but never looks like an
instruction from Boundary. The templates never call an environment "safe" and never merge reward
with the independent outcome.

Lines carry a priority. When the text would exceed 4,000 characters, the least important lines
are dropped first (item lists such as findings, then context such as resources), never the
status line, the overall scoped statement, the claim limits or the first next step; a final line
says what was left out and where to read it in full.
"""

from __future__ import annotations

import json
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final

from ontral_boundary.contracts.engine import (
    CancelResult,
    ConfirmResult,
    EvidenceBuildResult,
    GetResult,
    InspectResult,
    SpecApproveResult,
    SpecDraftResult,
    SpecValidateResult,
    VerifyResult,
)
from ontral_boundary.contracts.records import AuditResult, DiffResult, Limits, NextAction

TEXT_LIMIT: Final = 4000
LINE_LIMIT: Final = 700
UNTRUSTED_TEXT_CHARS: Final = 200
MAX_LISTED: Final = 20

ESSENTIAL: Final = 0
"""Status, scope, overall statement, claim limits, first next step: never dropped."""
TABLE: Final = 1
"""Property table and counts."""
CONTEXT: Final = 2
"""Further next steps, untested and unsupported scope."""
DETAIL: Final = 3
"""Profile, consumption, resources, previews."""
ITEMS: Final = 4
"""Item lists (findings, requirements, issues, changed paths): dropped first, from the end."""


def untrusted(text: str | None, limit: int = UNTRUSTED_TEXT_CHARS) -> str:
    """``untrusted: "..."`` with control and format characters removed and the excerpt capped."""
    raw = text or ""
    cleaned = "".join(
        " " if ch in "\r\n\t" else ch for ch in raw if ch in "\r\n\t" or unicodedata.category(ch)[0] != "C"
    )
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > limit:
        cleaned = cleaned[: limit - 3] + "..."
    return "untrusted: " + json.dumps(cleaned, ensure_ascii=False)


def _args(arguments: dict[str, Any] | None) -> str:
    if not arguments:
        return ""
    return " " + json.dumps(arguments, sort_keys=True, ensure_ascii=True, separators=(", ", ": "))


def _cap(line: str) -> str:
    return line if len(line) <= LINE_LIMIT else line[: LINE_LIMIT - 3] + "..."


@dataclass
class Text:
    """Prioritized lines rendered within the character budget (see the module docs)."""

    where: str
    lines: list[tuple[int, str]] = field(default_factory=list)

    def add(self, line: str, priority: int = ESSENTIAL) -> None:
        self.lines.append((priority, _cap(" ".join(line.split()) if "\n" in line else line)))

    def extend(self, lines: Iterable[str], priority: int) -> None:
        for line in lines:
            self.add(line, priority)

    def next_steps(self, actions: Sequence[NextAction]) -> None:
        """``Next:`` lines; the first is essential, a ``requires_user`` step says so explicitly."""
        if not actions:
            self.add("Next: no further call is required.")
        for index, action in enumerate(actions):
            who = " [requires the user]" if action.requires_user else ""
            self.add(
                f"Next{who}: {action.tool}{_args(action.arguments)} - {action.why}",
                ESSENTIAL if index == 0 else CONTEXT,
            )

    def resources(self, uris: Iterable[str]) -> None:
        listed = list(uris)
        if listed:
            self.add(f"Resources: {', '.join(listed)}", DETAIL)

    def render(self, limit: int = TEXT_LIMIT) -> str:
        kept = list(range(len(self.lines)))
        dropped = 0

        def size(indices: list[int], note: bool) -> int:
            body = sum(len(self.lines[i][1]) + 1 for i in indices)
            return body + (len(self._note(dropped)) + 1 if note else 0)

        while kept and size(kept, dropped > 0) > limit:
            worst = max(self.lines[i][0] for i in kept)
            if worst == ESSENTIAL:
                break
            victim = max(i for i in kept if self.lines[i][0] == worst)
            kept.remove(victim)
            dropped += 1
        text = "\n".join(self.lines[i][1] for i in kept)
        if dropped:
            text = f"{text}\n{self._note(dropped)}"
        return text if len(text) <= limit else text[: limit - 3] + "..."

    def _note(self, dropped: int) -> str:
        return f"... ({dropped} lines left out to stay within 4,000 characters; read {self.where} for everything)"


def fit(lines: Sequence[str], where: str, limit: int = TEXT_LIMIT) -> str:
    """Join ``lines`` within ``limit`` characters (later lines are dropped first)."""
    text = Text(where)
    for index, line in enumerate(lines):
        text.add(line, ESSENTIAL if index == 0 else ITEMS)
    return text.render(limit)


def _yes(value: bool) -> str:
    return "yes" if value else "no"


def _limits(text: Text, limits: Limits) -> None:
    text.add(f"Limits: may_claim={_yes(limits.may_claim)}. {limits.statement}")
    if limits.untested:
        text.add("Untested: " + "; ".join(limits.untested[:MAX_LISTED]), CONTEXT)
    if limits.unsupported:
        text.add("Unsupported: " + "; ".join(limits.unsupported[:MAX_LISTED]), CONTEXT)


def audit_text(tool: str, result: AuditResult, *, findings_total: int | None = None) -> str:
    """Audit or status result: status, property table, counts, findings, overall statement, next step."""
    text = Text(f"boundary://audit/{result.audit_id}")
    kind = result.kind.value if result.kind is not None else "audit"
    text.add(f"{tool}: {result.status.value}, {kind} {result.audit_id}")
    subject = result.subject
    status = subject.spec_status.value
    spec = f"spec {subject.spec_id} ({status})" if subject.spec_id else f"no spec ({status})"
    backend = f"; backend {subject.execution_backend}" if subject.execution_backend else ""
    text.add(f"Subject: environment {subject.environment_id}; {spec}; adapter {subject.adapter}{backend}")
    if result.poll_after_ms is not None:
        text.add(
            f"Still running: call boundary_status with audit_id {result.audit_id} after {result.poll_after_ms} ms; "
            "do not start the audit again. Nothing can be claimed until it finishes."
        )
    if result.profile is not None:
        checks = ", ".join(c.value for c in result.profile.checks) or "default"
        text.add(
            f"Profile: {result.profile.mode.value}; checks: {checks}; offline: {_yes(result.profile.offline)}", DETAIL
        )
    if result.properties:
        text.add("| Property | Verdict | Evidence level | Requirements |", TABLE)
        text.add("| --- | --- | --- | --- |", TABLE)
        for prop in result.properties:
            level = prop.evidence_level.value if prop.evidence_level else "-"
            reqs = ", ".join(prop.requirement_ids) or "-"
            text.add(f"| {prop.property.value} | {prop.verdict.value} | {level} | {reqs} |", TABLE)
    if result.counts is not None:
        counts = result.counts
        text.add(
            f"Counts: {counts.confirmed} confirmed, {counts.suspected} suspected, "
            f"{counts.unknown_properties} properties unknown",
            TABLE,
        )
    if result.findings:
        total = findings_total if findings_total is not None else len(result.findings)
        text.add(
            f"Findings ({len(result.findings)} shown of {total}; full list: boundary://audit/{result.audit_id}/findings):",
            TABLE,
        )
        for finding in result.findings:
            reward = finding.observed_reward if finding.observed_reward is not None else "not observed"
            outcome = finding.independent_outcome.value if finding.independent_outcome else "not checked"
            reps = f"; reproductions {finding.reproductions}" if finding.reproductions else ""
            req = f" requirement {finding.requirement_id}" if finding.requirement_id else ""
            text.add(
                f"- {finding.finding_id} {finding.severity.value} {finding.evidence_level.value} "
                f"{finding.category.value}{req}; reward {reward}; independent outcome {outcome}{reps}; "
                f"summary {untrusted(finding.summary)}",
                ITEMS,
            )
    if result.overall is not None:
        text.add(f"Overall: {result.overall.verdict.value}. {result.overall.statement}")
    _limits(text, result.limits)
    if result.consumption is not None:
        c = result.consumption
        cost = f"{c.cost_usd} USD ({c.cost_status.value})" if c.cost_usd is not None else c.cost_status.value
        text.add(f"Consumption: {c.executions} executions, {c.wall_time_s} s wall time, cost {cost}", DETAIL)
    text.next_steps(result.next_actions)
    text.resources(result.resources)
    return text.render()


def confirm_text(result: ConfirmResult) -> str:
    """Confirmation result: status, outcome and level, reproductions, controls, scope, next step."""
    target = result.audit_id or "unknown"
    text = Text(f"boundary://audit/{target}")
    text.add(f"boundary_confirm: {result.status.value}, confirmation run {target}")
    if result.poll_after_ms is not None:
        text.add(
            f"Still running: call boundary_status with audit_id {target} after {result.poll_after_ms} ms; "
            "do not start the confirmation again."
        )
    outcome = result.outcome.value if result.outcome else "not decided"
    level = result.evidence_level.value if result.evidence_level else "-"
    text.add(f"Outcome: {outcome}; evidence level {level}")
    if result.reproductions is not None:
        text.add(f"Reproductions: {result.reproductions.reproduced}/{result.reproductions.attempted}", TABLE)
    if result.controls:
        text.add("Controls: " + ", ".join(f"{c.kind} {c.result.value}" for c in result.controls), TABLE)
    if result.requirement_check is not None:
        text.add(f"Independent requirement check: {result.requirement_check.value}", TABLE)
    if result.witness_id:
        text.add(f"Witness: {result.witness_id} (boundary://witness/{result.witness_id})", TABLE)
    _limits(text, result.limits)
    text.next_steps(result.next_actions)
    text.resources(result.resources)
    return text.render()


def inspect_text(result: InspectResult) -> str:
    text = Text(f"boundary://environment/{result.environment_id}")
    version = f" {result.subject.adapter_version}" if result.subject.adapter_version else ""
    text.add(f"boundary_inspect: environment {result.environment_id} (adapter {result.subject.adapter}{version})")
    spec = result.spec
    if spec.found:
        where = f" at {untrusted(spec.path)}" if spec.path else ""
        text.add(f"Spec: found{where}; {spec.spec_id or 'no spec_id'}; status {spec.status.value}")
    else:
        text.add(f"Spec: not found (status {spec.status.value})")
    if result.components:
        listed = ", ".join(f"{k.value} (files: {v.files})" for k, v in sorted(result.components.items()))
        text.add(f"Components: {listed}", TABLE)
    if result.capabilities:
        listed = ", ".join(f"{k}={_yes(v)}" for k, v in sorted(result.capabilities.items()))
        text.add(f"Capabilities: {listed}", TABLE)
    if result.known_unknowns:
        text.add(f"Known unknowns ({len(result.known_unknowns)}):", TABLE)
        text.extend((f"- {untrusted(item)}" for item in result.known_unknowns[:MAX_LISTED]), ITEMS)
    text.next_steps(result.next_actions)
    text.resources(result.resources)
    return text.render()


def draft_text(result: SpecDraftResult) -> str:
    text = Text(f"boundary://spec/{result.draft_spec_id}")
    pending = sum(1 for r in result.requirements if r.needs_human_decision)
    text.add(
        f"boundary_spec_draft: {result.status.value} spec {result.draft_spec_id} (not authoritative; nothing is "
        "approved and nothing was written to the repository)"
    )
    text.add(f"Requirements: {len(result.requirements)} candidates, {pending} need a human decision")
    for req in result.requirements[:MAX_LISTED]:
        flag = "needs human decision" if req.needs_human_decision else "no decision needed"
        text.add(f"- {req.id} ({flag}): {untrusted(req.statement)}", ITEMS)
    if result.open_questions:
        text.add(f"Open questions ({len(result.open_questions)}):", CONTEXT)
        text.extend((f"- {untrusted(q)}" for q in result.open_questions[:MAX_LISTED]), ITEMS)
    if result.suggested_path:
        text.add(f"Suggested path: {untrusted(result.suggested_path)}", DETAIL)
    text.next_steps(result.next_actions)
    text.resources(result.resources)
    return text.render()


def validate_text(result: SpecValidateResult) -> str:
    text = Text(f"boundary://spec/{result.spec_id}")
    errors = sum(1 for i in result.issues if i.severity == "ERROR")
    text.add(f"boundary_spec_validate: spec {result.spec_id} status {result.status.value}")
    text.add(f"Issues: {len(result.issues)} ({errors} errors)")
    for issue in result.issues[:MAX_LISTED]:
        where = f" at {untrusted(issue.location, 80)}" if issue.location else ""
        text.add(f"- {issue.severity} {issue.code}{where}: {untrusted(issue.message)}", ITEMS)
    if result.oracle_coverage:
        text.add("Oracle coverage per requirement:", TABLE)
        text.extend((f"- {c.requirement_id}: {c.status}" for c in result.oracle_coverage[:50]), CONTEXT)
    if result.approval is not None:
        a = result.approval
        text.add(
            f"Approval: {a.approval_record_id} via {a.channel.value} at {a.approved_at.isoformat()} "
            f"({len(a.approved_requirements)} requirements)"
        )
    text.next_steps(result.next_actions)
    text.resources(result.resources)
    return text.render()


def approve_text(result: SpecApproveResult) -> str:
    text = Text(f"boundary://spec/{result.spec_id}")
    channel = result.channel.value if result.channel else "not reported"
    text.add(f"boundary_spec_approve: {result.status} for spec {result.spec_id} (decided by the human via {channel})")
    text.add(f"Approved requirements: {', '.join(result.approved_requirements) or 'none'}")
    if result.approval_record_id:
        text.add(f"Approval record: {result.approval_record_id}")
    text.next_steps(result.next_actions)
    return text.render()


def cancel_text(result: CancelResult) -> str:
    text = Text(f"boundary://audit/{result.audit_id}")
    text.add(f"boundary_cancel: {result.status} for audit {result.audit_id}")
    if result.cleanup is not None:
        cleanup = result.cleanup
        containers = "unknown" if cleanup.containers_removed is None else cleanup.containers_removed
        workspaces = "unknown" if cleanup.workspaces_removed is None else cleanup.workspaces_removed
        residual = len(cleanup.residual)
        text.add(f"Cleanup: {containers} containers, {workspaces} workspaces removed; {residual} residual items", TABLE)
    if result.partial_evidence_retained is not None:
        retained = _yes(result.partial_evidence_retained)
        text.add(f"Partial evidence retained: {retained} (a cancelled audit never reports PASS)")
    text.next_steps(result.next_actions)
    return text.render()


def diff_text(result: DiffResult) -> str:
    text = Text(f"boundary://diff/{result.diff_id}")
    decisions: dict[str, int] = {}
    for item in result.evidence:
        decisions[item.decision.value] = decisions.get(item.decision.value, 0) + 1
    counted = ", ".join(f"{decisions.get(d, 0)} {d}" for d in ("REUSE", "RERUN", "INVALID", "UNKNOWN"))
    truncated = "; inline lists truncated (read the resource for every decision)" if result.truncated else ""
    text.add(f"boundary_diff: {result.diff_id}; {len(result.changed)} changed paths inline{truncated}")
    text.add(f"Evidence decisions inline: {counted} (UNKNOWN is planned as RERUN)")
    text.extend(
        (
            f"- {change.change.value} {change.component_class.value} {untrusted(change.path, 120)}"
            for change in result.changed[:MAX_LISTED]
        ),
        ITEMS,
    )
    if result.unclassified_changes:
        text.add(f"Unclassified changes: {len(result.unclassified_changes)} (rerun conservatively)", TABLE)
    plan = result.rerun_plan
    checks = ", ".join(c.value for c in plan.checks) or "none"
    text.add(f"Minimal rerun plan: checks {checks}; about {plan.estimated_executions} executions")
    text.next_steps(result.next_actions)
    text.resources(result.resources)
    return text.render()


def evidence_text(result: EvidenceBuildResult) -> str:
    text = Text(f"boundary://evidence/{result.packet_id}")
    text.add(
        f"boundary_evidence: packet {result.packet_id} ({result.completeness.status}); content digest "
        f"{result.content_digest}; signed: {_yes(result.signed)} (a signature proves provenance, not correctness)"
    )
    text.extend((f"- {f.format}: {untrusted(f.path, 160)} {f.sha256}" for f in result.files[:MAX_LISTED]), ITEMS)
    if result.completeness.missing:
        text.add("Missing evidence: " + "; ".join(result.completeness.missing[:MAX_LISTED]))
    text.next_steps(result.next_actions)
    text.resources(result.resources)
    return text.render()


def verify_text(result: VerifyResult) -> str:
    text = Text("the verified file")
    text.add(
        f"boundary_verify: verified={_yes(result.verified)}; signature {result.signature}; "
        f"environment match {result.environment_match or 'NOT_CHECKED'} (verification does not prove findings correct)"
    )
    for check in result.checks[:MAX_LISTED]:
        detail = f" - {untrusted(check.detail, 120)}" if check.detail else ""
        priority = ESSENTIAL if check.result == "FAIL" else ITEMS
        text.add(f"- {check.check}: {check.result}{detail}", priority)
    if result.limits is not None:
        _limits(text, result.limits)
    text.next_steps(result.next_actions)
    return text.render()


def get_text(result: GetResult, page_bytes: int, preview_chars: int = 2500) -> str:
    text = Text(result.resource_uri or f"boundary_get id {result.id}")
    section = result.section or "all"
    text.add(
        f"boundary_get: {result.kind} {result.id}, section {section}; page of {page_bytes} bytes; "
        f"truncated: {_yes(result.truncated)}"
    )
    if result.next_cursor:
        follow: dict[str, Any] = {"id": result.id, "cursor": result.next_cursor}
        if result.section:
            follow["section"] = result.section
        text.add(f"More: call boundary_get{_args(follow)}")
    else:
        text.add("This is the last page.")
    if result.resource_uri:
        text.add(f"Resource: {result.resource_uri}")
    preview = json.dumps(result.content, ensure_ascii=False, separators=(",", ":"))
    if len(preview) > preview_chars:
        text.add(f"Content: first {preview_chars} characters below; the full page is in structuredContent.", DETAIL)
        preview = preview[:preview_chars] + "..."
    else:
        text.add("Content:", DETAIL)
    text.lines.append((DETAIL, preview))
    return text.render()


def error_text(tool: str, info: Mapping[str, Any]) -> str:
    """One line from an (already masked) ``error`` payload: tool, code, retryability, message, first next action."""
    retry = "retryable" if info.get("retryable") else "not retryable"
    line = f"{tool} failed: {info.get('code')} ({retry}): {info.get('message', '')}"
    actions = info.get("next_actions") or []
    if actions and isinstance(actions[0], Mapping):
        action = actions[0]
        who = " [requires the user]" if action.get("requires_user") else ""
        arguments = action.get("arguments")
        args = _args(arguments) if isinstance(arguments, dict) else ""
        line += f" Next{who}: {action.get('tool')}{args} - {action.get('why', '')}"
    return " ".join(line.split())[:TEXT_LIMIT]


__all__ = [
    "TEXT_LIMIT",
    "Text",
    "approve_text",
    "audit_text",
    "cancel_text",
    "confirm_text",
    "diff_text",
    "draft_text",
    "error_text",
    "evidence_text",
    "fit",
    "get_text",
    "inspect_text",
    "untrusted",
    "validate_text",
    "verify_text",
]
