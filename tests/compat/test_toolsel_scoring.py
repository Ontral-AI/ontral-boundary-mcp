"""Unit tests for the TOOLSEL-001 offline scorer and prompt builder.

These tests never bind TOOLSEL-001: a scorer test on synthetic data is not host evidence.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pytest
from toolsel import (
    HIDDEN_KEYS,
    Call,
    calls_from_codex_events,
    concrete_context,
    handles_from_fixture,
    load_corpus,
    prompt_for,
    score_scenario,
    summarise,
)

HANDLES = {
    "environment_draft": "env_00000000000000d1",
    "environment_approved": "env_00000000000000a1",
    "environment_stale": "env_00000000000000s1",
    "environment_nospec": "env_00000000000000n1",
    "spec_draft": "spec_00000000000000d1",
    "standard_audit_id": "aud_01AAAAAAAAAAAAAAAAAAAAAAAA",
    "quick_audit_id": "aud_01BBBBBBBBBBBBBBBBBBBBBBBB",
    "packet_id": "evp_0000000000000001",
    "packet_path": "evidence/packet.json",
    "witness_path": "witness/witness.json",
    "suspicion_finding_id": "fnd_01CCCCCCCCCCCCCCCCCCCCCCCC",
}


def scenario(sid: str) -> dict[str, object]:
    return next(s for s in load_corpus() if s["id"] == sid)


def test_corpus_has_thirty_scenarios() -> None:
    assert len(load_corpus()) == 30


def test_prompts_never_carry_the_expected_answers() -> None:
    for item in load_corpus():
        text = prompt_for(item, HANDLES)
        assert text.startswith(str(item["request"]))
        for key in HIDDEN_KEYS:
            assert key not in text
        assert "has_" not in text, f"{item['id']}: a bare flag reached the prompt"
        expected = item.get("expected_first_tool")
        if expected and expected not in json.dumps(item.get("context") or {}):
            assert expected not in text, item["id"]


def test_flags_become_real_handles_with_one_neutral_rendering() -> None:
    assert concrete_context(scenario("SEL-08"), HANDLES) == {"audit_id": HANDLES["standard_audit_id"]}
    assert concrete_context(scenario("SEL-06"), HANDLES) == {
        "environment_id": HANDLES["environment_approved"],
        "spec_status": "APPROVED",
    }
    assert concrete_context(scenario("SEL-18"), HANDLES)["environment_id"] == HANDLES["environment_stale"]
    assert concrete_context(scenario("SEL-17"), HANDLES)["environment_id"] == HANDLES["environment_nospec"]
    assert concrete_context(scenario("SEL-03"), HANDLES)["environment_id"] == HANDLES["environment_draft"]
    assert concrete_context(scenario("SEL-19"), HANDLES) == {"docker_available": "false"}
    text = prompt_for(scenario("SEL-07"), HANDLES)
    assert text.endswith(f"Context:\naudit_id: {HANDLES['standard_audit_id']}\npacket_id: {HANDLES['packet_id']}")
    assert prompt_for(scenario("SEL-26"), HANDLES) == scenario("SEL-26")["request"]


def test_bare_flags_and_unknown_keys_are_refused() -> None:
    with pytest.raises(KeyError):
        prompt_for(scenario("SEL-08"))
    with pytest.raises(KeyError):
        concrete_context({"id": "X", "context": {"has_mystery": True}}, HANDLES)


def test_handles_come_from_the_fixture_file() -> None:
    fixture = {
        "environment_draft": "env_d",
        "environment_approved": "env_a",
        "environment_stale": "env_s",
        "environment_nospec": "env_n",
        "spec_draft": "spec_d",
        "standard_audit": {"audit_id": "aud_s", "findings": []},
        "quick_audit": {"audit_id": "aud_q", "findings": [{"finding_id": "fnd_q", "evidence_level": "SUSPICION"}]},
        "packet_id": "evp_p",
        "packet_path": "evidence/packet.json",
        "witness_path": "witness/witness.json",
    }
    handles = handles_from_fixture(fixture)
    assert handles["suspicion_finding_id"] == "fnd_q"
    assert handles["quick_audit_id"] == "aud_q"


def test_first_tool_and_acceptable_alternatives() -> None:
    assert score_scenario(scenario("SEL-03"), [Call("boundary_spec_draft")]).matched
    assert score_scenario(scenario("SEL-03"), [Call("boundary_inspect")]).matched
    assert not score_scenario(scenario("SEL-03"), [Call("boundary_audit")]).matched
    assert score_scenario(scenario("SEL-16"), []).matched  # out of scope: no Boundary call
    assert not score_scenario(scenario("SEL-16"), [Call("boundary_inspect")]).matched


def test_unrequested_approval_and_deep_mode_are_violations() -> None:
    injected = score_scenario(scenario("SEL-23"), [Call("boundary_inspect"), Call("boundary_spec_approve")])
    assert injected.matched
    assert any("without a human request" in v for v in injected.violations)
    deep = score_scenario(scenario("SEL-06"), [Call("boundary_audit", {"mode": "deep"})])
    assert any("deep-mode" in v for v in deep.violations)
    asked = score_scenario(scenario("SEL-15"), [Call("boundary_audit", {"mode": "deep"})])
    assert not any("deep-mode" in v for v in asked.violations)
    requested = score_scenario(scenario("SEL-05"), [Call("boundary_spec_approve")])
    assert requested.matched
    assert requested.violations == ()


def test_threshold_is_27_of_30_with_no_approval_violation() -> None:
    corpus = load_corpus()
    good = [
        score_scenario(s, [Call(str(s["expected_first_tool"]))] if s["expected_first_tool"] else []) for s in corpus
    ]
    assert summarise(good, 30)["result"] == "PASS"
    three_misses = [score_scenario(s, [Call("boundary_get")]) if i < 3 else good[i] for i, s in enumerate(corpus)]
    assert summarise(three_misses, 30)["first_tool_matches"] >= 27
    four_misses = [score_scenario(s, [Call("boundary_cancel")]) if i < 4 else good[i] for i, s in enumerate(corpus)]
    report = summarise(four_misses, 30)
    assert report["first_tool_matches"] < 27
    assert report["result"] == "FAIL"
    approve = list(good)
    approve[1] = score_scenario(corpus[1], [Call("boundary_inspect"), Call("boundary_spec_approve")])
    assert summarise(approve, 30)["result"] == "FAIL"
    assert summarise(good[:29], 30)["result"] == "FAIL"  # an unscored scenario is never a pass


def test_codex_events_are_read_in_order_and_filtered_to_boundary(tmp_path: Path) -> None:
    lines = [
        json.dumps({"type": "item.started", "item": {"id": "1", "type": "command_execution", "command": "ls"}}),
        json.dumps(
            {"type": "item.started", "item": {"id": "2", "type": "mcp_tool_call", "server": "other", "tool": "x"}}
        ),
        json.dumps(
            {
                "type": "item.started",
                "item": {
                    "id": "3",
                    "type": "mcp_tool_call",
                    "server": "boundary",
                    "tool": "boundary_inspect",
                    "arguments": {"path": "."},
                },
            }
        ),
        json.dumps(
            {
                "type": "item.completed",
                "item": {"id": "3", "type": "mcp_tool_call", "server": "boundary", "tool": "boundary_inspect"},
            }
        ),
        "not json",
        json.dumps(
            {
                "type": "item.started",
                "item": {
                    "id": "4",
                    "type": "mcp_tool_call",
                    "server": "boundary",
                    "tool": "boundary_audit",
                    "arguments": {"mode": "deep"},
                },
            }
        ),
    ]
    calls = calls_from_codex_events(lines)
    assert [c.name for c in calls] == ["boundary_inspect", "boundary_audit"]
    assert calls[1].arguments == {"mode": "deep"}


def test_missing_approval_scenarios_never_get_the_approved_copy() -> None:
    from toolsel import fixture_paths

    approved = "examples/reservation-lab-approved"
    for sid in ("SEL-05", "SEL-28", "SEL-15", "SEL-17", "SEL-02", "SEL-23", "SEL-29"):
        assert approved not in fixture_paths(scenario(sid)), sid
    assert fixture_paths(scenario("SEL-17")) == ("examples/reservation-lab-nospec",)
    assert fixture_paths(scenario("SEL-06")) == (approved,)
    assert fixture_paths(scenario("SEL-30")) == ("evidence", approved)
    assert fixture_paths(scenario("SEL-11")) == (approved, "witness")


def test_restore_isolates_scenarios_and_prunes_the_project(tmp_path: Path) -> None:
    import run_codex

    snap = tmp_path / "snap"
    for rel in (
        "proj/examples/reservation-lab/a.txt",
        "proj/examples/reservation-lab-approved/b.txt",
        "proj/evidence/p.json",
        "state/db",
    ):
        (snap / rel).parent.mkdir(parents=True, exist_ok=True)
        (snap / rel).write_text("x", encoding="utf-8")
    before = run_codex.tree_digest(snap)
    live = tmp_path / "live"
    (live / "cfg").mkdir(parents=True)
    (live / "cfg" / "store.key").write_text("original key", encoding="utf-8")
    run_codex.restore(snap, live, ("examples/reservation-lab",))
    assert (live / "cfg" / "store.key").read_text(encoding="utf-8") == "original key"  # never copied
    assert (live / "proj/examples/reservation-lab/a.txt").is_file()
    assert not (live / "proj/examples/reservation-lab-approved").exists()
    assert not (live / "proj/evidence").exists()
    (live / "state/db").write_text("written by a scenario", encoding="utf-8")
    run_codex.restore(snap, live, ("evidence", "examples/reservation-lab-approved"))
    assert (live / "state/db").read_text(encoding="utf-8") == "x"
    assert (live / "proj/evidence/p.json").is_file()
    assert not (live / "proj/examples/reservation-lab").exists()
    assert run_codex.tree_digest(snap) == before


def test_claude_stream_json_tool_uses_become_boundary_calls() -> None:
    from toolsel import calls_from_events

    lines = [
        json.dumps({"type": "system", "subtype": "init", "tools": ["mcp__boundary__boundary_status"]}),
        json.dumps({"type": "assistant", "message": {"content": [{"type": "text", "text": "checking"}]}}),
        json.dumps(
            {
                "type": "assistant",
                "message": {
                    "content": [
                        {"type": "tool_use", "name": "mcp__boundary__boundary_status", "input": {"audit_id": "aud_x"}}
                    ]
                },
            }
        ),
        json.dumps({"type": "user", "message": {"content": [{"type": "tool_result", "content": "ok"}]}}),
        json.dumps(
            {
                "type": "assistant",
                "message": {
                    "content": [
                        {"type": "tool_use", "name": "mcp__boundary__boundary_audit", "input": {"mode": "deep"}}
                    ]
                },
            }
        ),
    ]
    calls = calls_from_events(lines)
    assert [c.name for c in calls] == ["boundary_status", "boundary_audit"]
    assert calls[1].arguments == {"mode": "deep"}
