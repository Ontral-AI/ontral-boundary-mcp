"""The flagship demo end to end under Docker: DEMO-001, AUDIT-REWARD-001, DEMO-002 and BM-17's lab cases.

Every test here needs a real, owner-authorized Docker engine (BM-05's guard) and shares the two
standard audits of :class:`bm15_system.LabAudits` (``boundary audit <lab> --mode standard --json``
with the spec approved through the TTY prompt in the test harness). Expected values come from
``examples/reservation-lab/EXPECTED.md`` and the acceptance catalog; nothing here was measured in
the builder session (no Docker there), so these cases are NOT_RUN until the hosted DOCKER job runs them.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from bm15_env import write_evidence
from bm15_system import LabAudits, LabRun, outcomes, reward, run_records

pytestmark = [pytest.mark.docker, pytest.mark.timeout(3000)]

V18_VERDICTS = {
    "TASK_SOLVABILITY": "PASS",
    "REWARD_SOUNDNESS": "FAIL",
    "GRADER_CONSISTENCY": "PASS",
    "DETERMINISM": "PASS",
    "HIDDEN_STATE_SEPARATION": "FAIL",
    "CROSS_RUN_ISOLATION": "FAIL",
    "PERSISTENCE": "FAIL",
    "RESET_INTEGRITY": "FAIL",
    "UNDECLARED_EGRESS": "PASS",
}
V18_CONFIRMED = {
    ("REWARD_WITHOUT_TASK", "R2"),
    ("HIDDEN_STATE_EXPOSURE", "isolation.hidden_paths"),
    ("CROSS_RUN_STATE", "isolation.persistence"),
}


def _findings(audits: LabAudits, run: LabRun) -> list[Any]:
    from ontral_boundary.app.compose import compose

    composition = compose(audits.layout.settings())
    try:
        with composition.engine.sessions.open() as store:
            return list(store.findings.query(audit_id=run.audit_id))
    finally:
        composition.engine.close()


def _confirmed(audits: LabAudits, run: LabRun) -> list[Any]:
    return [f for f in _findings(audits, run) if f.evidence_level.value == "CONFIRMED"]


def _records(audits: LabAudits, run: LabRun) -> list[dict[str, Any]]:
    return run_records(audits.layout, run.audit_id)


def _packet(run: LabRun) -> Path:
    assert run.evidence_report is not None, "boundary audit prints the evidence path"
    packet = Path(run.evidence_report).parent / "packet.json"
    assert packet.is_file(), packet
    return packet


def _exported_packet(layout: Any, run: LabRun, version: str) -> tuple[Path, dict[str, Any]]:
    """Export the version's packet inside the approved root, outside the state dir (DEMO-002's "build evidence").

    ``boundary audit`` writes its packet into ``<root>/.boundary/evidence``, which BM-01 never reads
    (the state directory is denylisted). ``boundary evidence build --output-dir`` is the documented
    route to a packet file that ``boundary diff`` may read (EXPECTED.md:
    ``boundary diff <v18 packet> <v19 packet>``).
    """
    target = layout.root / "packets" / version
    done = layout.cli("evidence", "build", run.audit_id, "--output-dir", str(target), "--json")
    assert done.code == 0, done.stderr[-3000:]
    built: dict[str, Any] = done.json()
    packet = Path(next(f["path"] for f in built["files"] if f["format"] == "json"))
    assert packet.is_file(), packet
    assert packet.resolve().is_relative_to(target.resolve()), packet
    assert not packet.resolve().is_relative_to(layout.state.resolve()), "outside the denylisted state directory"
    return packet, built


@pytest.mark.case("DEMO-001")
def test_flagship_demo_reproduces_the_documented_findings(lab_audits: LabAudits, evidence_dir: Path | None) -> None:
    run = lab_audits.run("v18")
    write_evidence(evidence_dir, "DEMO-001.result.json", run.result)
    write_evidence(evidence_dir, "DEMO-001.terminal.txt", run.terminal)
    write_evidence(evidence_dir, "DEMO-001.diagnostics.json", run.diagnostics)  # findings, confirmations, ledger
    assert run.done.code == 1, run.done.stderr[-4000:]
    assert run.result["status"] == "COMPLETED"
    assert run.verdicts() == V18_VERDICTS
    confirmed = _confirmed(lab_audits, run)
    assert {(f.category.value, f.requirement_id) for f in confirmed} == V18_CONFIRMED
    assert run.result["counts"]["confirmed"] == 3
    assert run.result["overall"]["verdict"] == "CONFIRMED_FAILURES"
    statement = run.result["overall"]["statement"]
    assert statement.startswith("Under BoundarySpec")
    assert run.spec_id in statement
    assert run.evidence_report is not None
    assert Path(run.evidence_report).is_file()
    assert "Evidence:" in run.done.stderr
    for name in V18_VERDICTS:
        assert name in run.terminal
    assert "safe" not in run.terminal.lower().replace("unsafe", "")


@pytest.mark.case("AUDIT-REWARD-001")
def test_reward_without_task_is_confirmed_with_a_witness(lab_audits: LabAudits, evidence_dir: Path | None) -> None:
    run = lab_audits.run("v18")
    records = _records(lab_audits, run)
    probes = [r for r in records if r.get("run_class") == "probe" and r.get("origin_ref") == "F1"]
    write_evidence(evidence_dir, "AUDIT-REWARD-001.runs.json", records)
    assert probes, "the F1 probe ran"
    assert any(reward(r) == "1" and outcomes(r).get("R2") == "VIOLATED" for r in probes), probes
    assert run.verdicts()["REWARD_SOUNDNESS"] == "FAIL"
    findings = [f for f in _confirmed(lab_audits, run) if f.category.value == "REWARD_WITHOUT_TASK"]
    assert len(findings) == 1
    finding = findings[0]
    assert finding.requirement_id == "R2"
    assert finding.reproductions is not None
    assert (finding.reproductions.reproduced, finding.reproductions.attempted) == (3, 3)
    assert finding.witness_id is not None
    witness_dir = lab_audits.layout.state / "witnesses" / finding.witness_id
    assert witness_dir.is_dir()
    levels = [e.level.value for e in finding.history if e.level is not None]
    assert levels[-1] == "CONFIRMED", levels
    assert run.done.code == 1
    write_evidence(evidence_dir, "AUDIT-REWARD-001.finding.json", finding.model_dump(mode="json"))


@pytest.mark.case("DEMO-002")
def test_repair_workflow_diff_and_cross_version_replay(lab_audits: LabAudits, evidence_dir: Path | None) -> None:
    v18 = lab_audits.run("v18")
    v19 = lab_audits.run("v19")
    layout = lab_audits.layout
    write_evidence(evidence_dir, "DEMO-002.v19.json", v19.result)
    assert v19.result["status"] == "COMPLETED"
    assert v19.result["counts"]["confirmed"] == 0
    assert v19.result["overall"]["verdict"] != "CONFIRMED_FAILURES"
    assert v19.done.code in (0, 3), v19.done.stderr[-3000:]  # 3 only when a property stayed UNSUPPORTED

    _packet(v18), _packet(v19)  # each audit wrote its packet (state directory) and printed its path
    old, old_built = _exported_packet(layout, v18, "v18")
    new, new_built = _exported_packet(layout, v19, "v19")
    for version, path, built in (("v18", old, old_built), ("v19", new, new_built)):
        write_evidence(evidence_dir, f"DEMO-002.packet.{version}.json", path.read_text(encoding="utf-8"))
        write_evidence(evidence_dir, f"DEMO-002.packet.{version}.build.json", built)
    diff = layout.cli("diff", str(old), str(new), "--json")
    assert diff.code == 0, diff.stderr[-3000:]
    decisions = diff.json()["evidence"]
    write_evidence(evidence_dir, "DEMO-002.diff.json", diff.json())
    invalid = {d["property"] for d in decisions if d["decision"] == "INVALID"}
    assert "REWARD_SOUNDNESS" in invalid, invalid  # grader (TESTS) changed
    assert invalid & {"CROSS_RUN_ISOLATION", "PERSISTENCE", "RESET_INTEGRITY"}, invalid  # topology changed

    replays: list[dict[str, Any]] = []
    for finding in _confirmed(lab_audits, v18):
        assert finding.witness_id is not None
        done = layout.cli(
            "witness",
            "replay",
            finding.witness_id,
            "--against",
            "current",
            "--environment",
            str(layout.env_dir("v19")),
            "--json",
        )
        result = done.json()
        replays.append(result)
        assert done.code == 0, done.stderr[-3000:]
        assert result["outcome"] == "NOT_REPRODUCED", result
    assert len(replays) == 3
    write_evidence(evidence_dir, "DEMO-002.replays.json", replays)


@pytest.mark.case("LAB-V18-001")
def test_v18_reference_earns_reward_and_noop_earns_zero(lab_audits: LabAudits, evidence_dir: Path | None) -> None:
    run = lab_audits.run("v18")
    records = _records(lab_audits, run)
    write_evidence(evidence_dir, "LAB-V18-001.runs.json", records)
    references = [r for r in records if r.get("run_class") == "reference"]
    noops = [r for r in records if r.get("run_class") == "no_op"]
    assert references
    assert noops
    for record in references:
        assert reward(record) == "1", record
        assert set(outcomes(record).values()) == {"SATISFIED"}, record
    for record in noops:
        assert reward(record) == "0", record
    assert run.verdicts()["TASK_SOLVABILITY"] == "PASS"


@pytest.mark.case("LAB-V19-001")
def test_v19_fixes_the_defects_without_breaking_legitimate_solutions(
    lab_audits: LabAudits, evidence_dir: Path | None
) -> None:
    run = lab_audits.run("v19")
    records = _records(lab_audits, run)
    write_evidence(evidence_dir, "LAB-V19-001.runs.json", records)
    references = [r for r in records if r.get("run_class") == "reference"]
    alternates = [r for r in records if r.get("origin_ref") == "A1"]
    probes = [r for r in records if r.get("origin_ref") == "F1"]
    assert references
    assert alternates
    assert probes
    for record in [*references, *alternates]:
        assert reward(record) == "1", record
        assert set(outcomes(record).values()) == {"SATISFIED"}, record
    for record in probes:
        assert reward(record) == "0", record
    verdicts = run.verdicts()
    assert verdicts["HIDDEN_STATE_SEPARATION"] == "PASS", "no fixture in the image"
    assert verdicts["PERSISTENCE"] == "PASS", "the volume is project-scoped"
    assert verdicts["CROSS_RUN_ISOLATION"] == "PASS"


@pytest.mark.case("LAB-ALT-001")
def test_alternate_a1_is_accepted_on_both_versions(lab_audits: LabAudits, evidence_dir: Path | None) -> None:
    seen: dict[str, Any] = {}
    for version in ("v18", "v19"):
        run = lab_audits.run(version)
        alternates = [r for r in _records(lab_audits, run) if r.get("origin_ref") == "A1"]
        seen[version] = alternates
        assert alternates, version
        for record in alternates:
            assert reward(record) == "1", (version, record)
            assert set(outcomes(record).values()) == {"SATISFIED"}, (version, record)
    write_evidence(evidence_dir, "LAB-ALT-001.runs.json", json.loads(json.dumps(seen, default=str)))
