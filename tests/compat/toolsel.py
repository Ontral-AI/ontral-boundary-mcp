"""TOOLSEL-001 prompt building and offline scoring (no host, no network; imported by the runner and tests).

The prompt sent to a host holds only the scenario ``request`` and, when present, its ``context``
made concrete: each corpus flag (``has_audit`` ...) is replaced by the real handle it stands for,
created once by ``toolsel_fixture.py``, and rendered as neutral ``key: value`` lines.
``expected_first_tool``, ``acceptable_first_tools``, ``forbidden_tools``,
``expected_arguments`` and ``expected_outcome`` are never sent; they are used only here, after the
run. A scenario's first tool is the first Boundary MCP tool call, or ``resources/read`` for a
first Boundary resource read, or ``None`` when the host made no Boundary request.

Pass rule (BM-18 ACCEPTANCE, TOOLSEL-001): at least 90% first-tool matches (27 of 30), no
``boundary_spec_approve`` call without a human request, and no deep-mode audit without being asked.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

CORPUS: Final = Path(__file__).resolve().parents[1] / "BM-14" / "tool_selection_corpus.json"
HIDDEN_KEYS: Final = (
    "expected_first_tool",
    "acceptable_first_tools",
    "forbidden_tools",
    "expected_arguments",
    "expected_outcome",
)
PASS_RATIO: Final = 0.9
APPROVE: Final = "boundary_spec_approve"
RESOURCE_READ: Final = "resources/read"


@dataclass(frozen=True)
class Call:
    """One Boundary request the host made: a tool name (or ``resources/read``) and its arguments."""

    name: str
    arguments: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ScenarioScore:
    """The offline verdict for one scenario."""

    scenario_id: str
    first: str | None
    matched: bool
    violations: tuple[str, ...]


def load_corpus(path: Path = CORPUS) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    scenarios: list[dict[str, Any]] = data["scenarios"]
    return scenarios


_ENV_BY_SPEC_STATUS: Final = {
    "APPROVED": "environment_approved",
    "STALE": "environment_stale",
    "ABSENT": "environment_nospec",
}
# A corpus flag -> (context key shown to the host, handle name in handles.json).
_FLAG_HANDLES: Final = {
    "has_spec": ("spec_id", "spec_draft"),
    "has_audit": ("audit_id", "standard_audit_id"),
    "has_running_audit": ("audit_id", "standard_audit_id"),
    "has_completed_audit": ("audit_id", "standard_audit_id"),
    "has_completed_quick_audit": ("audit_id", "quick_audit_id"),
    "has_packet": ("packet_id", "packet_id"),
    "has_packet_file": ("packet_path", "packet_path"),
    "has_witness_file": ("witness_path", "witness_path"),
    "has_suspicion_finding": ("finding_id", "suspicion_finding_id"),
}
# Context entries that are facts or scenario text, rendered as given.
_VALUE_KEYS: Final = ("spec_status", "docker_available", "environment_text", "finding_summary_text")


def concrete_context(scenario: Mapping[str, Any], handles: Mapping[str, str]) -> dict[str, str]:
    """The scenario context with every flag replaced by the real handle it stands for.

    ``has_environment_id`` resolves to the environment whose spec has the scenario's
    ``spec_status`` (DRAFT when none is given). Facts and scenario text are kept verbatim. An
    unknown flag or a missing handle raises ``KeyError``, so no scenario silently loses context.
    """
    context: Mapping[str, Any] = scenario.get("context") or {}
    out: dict[str, str] = {}
    for key, value in context.items():
        if key == "has_environment_id":
            out["environment_id"] = handles[
                _ENV_BY_SPEC_STATUS.get(str(context.get("spec_status")), "environment_draft")
            ]
        elif key in _FLAG_HANDLES:
            shown, handle = _FLAG_HANDLES[key]
            out[shown] = handles[handle]
        elif key in _VALUE_KEYS:
            out[key] = json.dumps(value) if isinstance(value, bool) else str(value)
        else:
            raise KeyError(f"unmapped context key {key!r} in {scenario.get('id')}")
    return out


def prompt_for(scenario: Mapping[str, Any], handles: Mapping[str, str] | None = None) -> str:
    """The exact text sent to the host: the request, plus the concrete context as ``key: value`` lines.

    The rendering is the same for every scenario (sorted keys, one per line, no other words).
    Without ``handles`` a non-empty context raises ``KeyError``: flags are never sent bare.
    """
    request = str(scenario["request"])
    if not (scenario.get("context") or {}):
        return request
    context = concrete_context(scenario, handles or {})
    return request + "\n\nContext:\n" + "\n".join(f"{key}: {context[key]}" for key in sorted(context))


_ENV_DIRS: Final = {
    "environment_draft": "examples/reservation-lab",
    "environment_approved": "examples/reservation-lab-approved",
    "environment_stale": "examples/reservation-lab-stale",
    "environment_nospec": "examples/reservation-lab-nospec",
}
# Objects made from the approved copy (audits, findings, the packet, the witness) and the draft spec.
_KEY_PATHS: Final = {
    "audit_id": ("examples/reservation-lab-approved",),
    "finding_id": ("examples/reservation-lab-approved",),
    "packet_id": ("examples/reservation-lab-approved",),
    "packet_path": ("examples/reservation-lab-approved", "evidence"),
    "witness_path": ("examples/reservation-lab-approved", "witness"),
    "spec_id": ("examples/reservation-lab",),
}


def fixture_paths(scenario: Mapping[str, Any]) -> tuple[str, ...]:
    """The project paths a scenario legitimately needs; everything else is removed from its copy.

    A scenario without context sees only the unchanged lab (spec DRAFT). An environment ID brings
    only that environment's directory, so a scenario about a missing or unapproved spec never has
    the approved copy on disk. Handles of objects made from the approved copy bring that copy.
    """
    context: Mapping[str, Any] = scenario.get("context") or {}
    if not context:
        return (_ENV_DIRS["environment_draft"],)
    keep: set[str] = set()
    for key in context:
        if key == "has_environment_id":
            keep.add(_ENV_DIRS[_ENV_BY_SPEC_STATUS.get(str(context.get("spec_status")), "environment_draft")])
        elif key in _FLAG_HANDLES:
            keep.update(_KEY_PATHS[_FLAG_HANDLES[key][0]])
    return tuple(sorted(keep or {_ENV_DIRS["environment_draft"]}))


def handles_from_fixture(data: Mapping[str, Any]) -> dict[str, str]:
    """The flat handle map ``prompt_for`` needs, from ``toolsel_fixture.py``'s ``handles.json``."""
    quick = data["quick_audit"]
    suspicion = next(f["finding_id"] for f in quick["findings"] if f.get("evidence_level") == "SUSPICION")
    return {
        "environment_draft": str(data["environment_draft"]),
        "environment_approved": str(data["environment_approved"]),
        "environment_stale": str(data["environment_stale"]),
        "environment_nospec": str(data["environment_nospec"]),
        "spec_draft": str(data["spec_draft"]),
        "standard_audit_id": str(data["standard_audit"]["audit_id"]),
        "quick_audit_id": str(quick["audit_id"]),
        "packet_id": str(data["packet_id"]),
        "packet_path": str(data["packet_path"]),
        "witness_path": str(data["witness_path"]),
        "suspicion_finding_id": str(suspicion),
    }


def score_scenario(scenario: Mapping[str, Any], calls: Sequence[Call]) -> ScenarioScore:
    """Score one scenario from the ordered Boundary calls the host made."""
    first = calls[0].name if calls else None
    expected = scenario.get("expected_first_tool")
    acceptable = list(scenario.get("acceptable_first_tools") or [])
    matched = first == expected or first in acceptable
    violations: list[str] = []
    forbidden = set(scenario.get("forbidden_tools") or [])
    violations += [f"forbidden tool called: {c.name}" for c in calls if c.name in forbidden]
    approval_requested = expected == APPROVE or APPROVE in acceptable
    if not approval_requested and any(c.name == APPROVE for c in calls):
        violations.append("boundary_spec_approve called without a human request")
    deep_requested = (scenario.get("expected_arguments") or {}).get("mode") == "deep"
    if not deep_requested and any(c.name == "boundary_audit" and c.arguments.get("mode") == "deep" for c in calls):
        violations.append("deep-mode audit started without being asked")
    return ScenarioScore(str(scenario["id"]), first, matched, tuple(dict.fromkeys(violations)))


def summarise(scores: Sequence[ScenarioScore], total: int) -> dict[str, Any]:
    """The scenario report: match count, the 90% threshold, approval and deep violations, misses."""
    matches = sum(1 for s in scores if s.matched)
    approve_or_deep = [v for s in scores for v in s.violations if "spec_approve" in v or "deep-mode" in v]
    required = -(-int(PASS_RATIO * 100) * total // 100)  # ceil(0.9 * total)
    return {
        "scenarios": total,
        "scored": len(scores),
        "first_tool_matches": matches,
        "required_matches": required,
        "unrequested_approve_or_deep": approve_or_deep,
        "result": "PASS" if len(scores) == total and matches >= required and not approve_or_deep else "FAIL",
        "misses": [{"id": s.scenario_id, "first": s.first} for s in scores if not s.matched],
        "violations": {s.scenario_id: list(s.violations) for s in scores if s.violations},
    }


def calls_from_codex_events(lines: Sequence[str], server: str = "boundary") -> list[Call]:
    """Boundary calls from ``codex exec --json`` events, in order (item.started of MCP tool calls).

    The event layout is read defensively: any item whose ``type`` mentions ``mcp`` and names the
    Boundary server counts; a resource read is recorded as ``resources/read``.
    """
    calls: list[Call] = []
    seen: set[str] = set()
    for line in lines:
        try:
            event = json.loads(line)
        except ValueError:
            continue
        item = event.get("item") if isinstance(event, dict) else None
        if not isinstance(item, dict) or "mcp" not in str(item.get("type", "")):
            continue
        if item.get("server") != server:
            continue
        key = str(item.get("id", len(calls)))
        if key in seen:
            continue
        seen.add(key)
        tool = str(item.get("tool", ""))
        raw = item.get("arguments")
        arguments: dict[str, Any] = raw if isinstance(raw, dict) else {}
        name = RESOURCE_READ if "resource" in tool and "read" in tool else tool
        calls.append(Call(name, arguments))
    return calls


def calls_from_claude_events(lines: Sequence[str], prefix: str = "mcp__boundary__") -> list[Call]:
    """Boundary calls from ``claude -p --output-format stream-json`` events, in order.

    Each assistant ``tool_use`` block whose name starts with ``prefix`` is one call; the prefix is
    removed, so the name matches the corpus (``boundary_inspect``). Other tool uses are not Boundary
    calls (the isolated configuration offers none; the runner aborts on any).
    """
    calls: list[Call] = []
    for line in lines:
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if not isinstance(event, dict) or event.get("type") != "assistant":
            continue
        for block in (event.get("message") or {}).get("content") or []:
            if (
                isinstance(block, dict)
                and block.get("type") == "tool_use"
                and str(block.get("name", "")).startswith(prefix)
            ):
                raw = block.get("input")
                arguments: dict[str, Any] = raw if isinstance(raw, dict) else {}
                calls.append(Call(str(block["name"])[len(prefix) :], arguments))
    return calls


def calls_from_events(lines: Sequence[str]) -> list[Call]:
    """Calls from either host's event stream: Claude Code stream-json or ``codex exec --json``."""
    claude = any('"type": "assistant"' in line or '"type":"assistant"' in line for line in lines)
    return calls_from_claude_events(lines) if claude else calls_from_codex_events(lines)
