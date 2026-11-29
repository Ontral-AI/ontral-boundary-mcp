"""Terminal rendering: check marks, property table, findings and the scoped statement.

Human output only; ``--json`` prints the engine record instead. No third-party UI library. Colour
is used only on a terminal and never when ``NO_COLOR`` is set (https://no-color.org). Environment
text (summaries, statements) is shown as data: control characters are removed and lines capped.
Boundary never prints that an environment is safe: verdicts are scoped, and UNKNOWN, INCONCLUSIVE,
UNSUPPORTED and NOT_RUN are printed as themselves, never as PASS.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, Mapping
from typing import Any, Final, TextIO

_CONTROL: Final = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")
MAX_LINE: Final = 400
_MARKS: Final[Mapping[str, str]] = {
    "PASS": "\u2713",
    "FAIL": "\u2717",
    "UNKNOWN": "?",
    "INCONCLUSIVE": "~",
    "UNSUPPORTED": "-",
    "NOT_RUN": ".",
}
_ASCII_MARKS: Final[Mapping[str, str]] = {**_MARKS, "PASS": "+", "FAIL": "x"}
_COLOURS: Final[Mapping[str, str]] = {"PASS": "32", "FAIL": "31", "UNKNOWN": "33", "INCONCLUSIVE": "33"}


def clean(text: object, limit: int = MAX_LINE) -> str:
    """Environment-derived text as one safe line: control characters removed, capped."""
    value = _CONTROL.sub("", str(text)).replace("\n", " ")
    return value if len(value) <= limit else value[: limit - 3] + "..."


class Renderer:
    """Writes human output to ``out``; ``colour`` only on a TTY without ``NO_COLOR``."""

    def __init__(self, out: TextIO, *, colour: bool | None = None) -> None:
        self.out = out
        if colour is None:
            try:
                colour = bool(out.isatty()) and "NO_COLOR" not in os.environ
            except (AttributeError, ValueError):
                colour = False
        self.colour = colour
        encoding = getattr(out, "encoding", None) or "ascii"
        try:
            "✓✗".encode(encoding)
            self._marks: Mapping[str, str] = _MARKS
        except (LookupError, UnicodeEncodeError):
            self._marks = _ASCII_MARKS

    def _paint(self, verdict: str, text: str) -> str:
        code = _COLOURS.get(verdict)
        return f"\x1b[{code}m{text}\x1b[0m" if self.colour and code else text

    def line(self, text: str = "") -> None:
        self.out.write(text + "\n")

    def mark(self, verdict: str) -> str:
        return self._paint(verdict, self._marks.get(verdict, "?"))

    # -- records --------------------------------------------------------------------------
    def inspect(self, result: Any, manifest: Any | None, warnings: Iterable[str] = ()) -> None:
        """Identity, task, grader, reward source, solution, runtime, network, observations, unknowns."""
        self.line(f"Environment {result.environment_id}  (adapter {clean(result.subject.adapter)})")
        if manifest is not None:
            task = manifest.task
            if task is not None:
                raw = task.instruction_excerpt
                excerpt = getattr(raw, "text", raw) or "(no excerpt)"
                self.line(
                    f'  task:        {", ".join(manifest.task_ids) or "task"}: untrusted: "{clean(excerpt, 160)}"'
                )
            grader = manifest.grader
            self.line(f"  grader:      {clean(grader.entry if grader is not None and grader.entry else 'not found')}")
            reward = manifest.reward_source
            self.line(f"  reward:      {clean(f'{reward.kind} {reward.path}')}")
            solution = manifest.reference_solution
            self.line(f"  solution:    {clean(solution.entry or 'present') if solution.present else 'none'}")
            runtime = manifest.runtime
            images = ", ".join(i.ref for i in runtime.base_images[:3]) if runtime is not None else ""
            self.line(f"  runtime:     {clean((runtime.dockerfile or '') + ' ' + images) if runtime else 'unknown'}")
            network = manifest.network
            egress = network.declared_egress if network is not None else None
            source = network.effective_intent_source if network is not None else None
            self.line(f"  network:     {clean(egress or 'undeclared')} (intent from {clean(source or 'unknown')})")
            if manifest.observations:
                self.line("  observations:")
                for obs in manifest.observations[:20]:
                    self.line(f"    - {obs.rule} at {clean(obs.location, 120)}: {clean(obs.detail or '')}")
        spec = result.spec
        status = spec.status.value if hasattr(spec.status, "value") else spec.status
        found = "found" if spec.found else "absent"
        suffix = " " + spec.spec_id if spec.spec_id else ""
        self.line(f"  spec:        {found} ({status}){suffix}")
        if result.known_unknowns:
            self.line("  known unknowns:")
            for item in result.known_unknowns[:20]:
                self.line(f"    - {clean(item)}")
        for warning in warnings:
            self.line(f"  warning: {clean(warning)}")
        self.next_actions(result.next_actions)

    def audit(self, result: Any, *, evidence_path: str | None = None) -> None:
        """Status, the property table, findings and the scoped statement."""
        self.line(f"Audit {result.audit_id}: {result.status.value}")
        if result.properties:
            self.line("")
            for prop in result.properties:
                verdict = prop.verdict.value
                self.line(f"  {self.mark(verdict)} {prop.property.value:<26} {verdict}")
        if result.findings:
            self.line("")
            self.line("Findings:")
            for finding in result.findings:
                level = finding.evidence_level.value
                req = f" [{clean(finding.requirement_id, 80)}]" if finding.requirement_id else ""
                self.line(f"  {finding.finding_id} {finding.category.value} {level}{req}")
                self.line(f"      {clean(finding.summary)}")
        if result.counts is not None:
            self.line("")
            self.line(f"Counts: {clean(result.counts.model_dump(mode='json'))}")
        if result.overall is not None:
            self.line("")
            self.line(f"Overall: {result.overall.verdict.value}")
            self.line(clean(result.overall.statement, 2000))
        if evidence_path:
            self.line(f"Evidence: {evidence_path}")
        self.next_actions(result.next_actions)

    def next_actions(self, actions: Iterable[Any]) -> None:
        listed = list(actions)[:5]
        if listed:
            self.line("Next:")
            for action in listed:
                self.line(f"  - {clean(getattr(action, 'why', None) or getattr(action, 'tool', action))}")

    def mapping(self, title: str, data: Mapping[str, Any]) -> None:
        """A titled key/value block (doctor, verify, cancel)."""
        self.line(title)
        for key, value in data.items():
            self.line(f"  {key}: {clean(value)}")


__all__ = ["Renderer", "clean"]
