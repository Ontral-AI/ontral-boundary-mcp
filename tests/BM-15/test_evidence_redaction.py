"""Evidence BM-15's tests write never carries inline recipe content or hidden material (review round 5 finding 1).

``bm15_env.write_evidence`` is the one writer of every BM-15 evidence file, DOCKER cases included
(``bm15_bench.case_evidence`` goes through it too). It replaces each ``content_inline`` with its
SHA-256 and size, applies BM-00's ``contracts.redaction`` with every file BM-13 classes as hidden
(grader, tests, oracle, reference solution, and the spec's ``isolation.hidden_paths``) as the hidden
material, and withholds an artifact that would still leak. No Docker.
"""

from __future__ import annotations

import ast
import importlib
import json
import sys
from pathlib import Path
from typing import Any

import pytest
from bm15_env import LAB_V18, REPO, Layout, approve_all, evidence_leaks, hidden_files, hidden_texts, write_evidence
from bm15_system import confirmation_recording, diagnostics

from ontral_boundary.app.compose import compose
from ontral_boundary.contracts.engine import AuditRequest, InspectRequest
from ontral_boundary.contracts.enums import TERMINAL_AUDIT_STATUSES, AuditMode

BM05 = Path(__file__).resolve().parents[1] / "BM-05"
if str(BM05) not in sys.path:
    sys.path.append(str(BM05))
REFERENCE = (LAB_V18 / "solution" / "solve.sh").read_text(encoding="utf-8")
WRITER_DIRS = (REPO / "tests" / "BM-15", REPO / "tests" / "system")


def _factory(config: Any, sink: Any) -> Any:
    fakes = importlib.import_module("bm05_fakes")
    from ontral_boundary.execution.run import DockerBackend

    return DockerBackend(config, cli=fakes.backend_cli(), resolution=fakes.recorded_resolution(), sink=sink)


def _reference_prefixed_recipe() -> dict[str, Any]:
    """The shape BM-09's reference-prefixed recipes have (integrity/base.py copies copy_in files inline)."""
    return {
        "finding_id": "fnd_" + "1" * 26,
        "recipe": {
            "steps": [
                {"kind": "copy_in", "dest": "/solution/solve.sh", "content_inline": REFERENCE},
                {"kind": "exec", "argv": ["/bin/sh", "/solution/solve.sh"]},
            ]
        },
        "history": [{"event": "created", "note": "replays " + REFERENCE[:400]}],
    }


def _read(evidence: Path, name: str) -> str:
    return (evidence / "BM-15" / name).read_text(encoding="utf-8")


def test_the_reference_solution_is_hidden_material() -> None:
    rels = [rel for rel, _data in hidden_files(LAB_V18)]
    assert "solution/solve.sh" in rels
    assert "environment/fixtures/expected_inventory.json" in rels, "the spec's isolation.hidden_paths count"
    assert "instruction.md" not in rels
    assert REFERENCE in hidden_texts()


def test_diagnostics_written_carry_no_inline_content_or_reference_solution(tmp_path: Path, layout: Layout) -> None:
    composition = compose(layout.settings(docker_search_path=None), backend_factory=_factory)
    engine, ctx = composition.engine, composition.context()
    try:
        inspected = engine.inspect(InspectRequest(path=str(layout.env_dir())), ctx)
        assert inspected.spec.spec_id is not None
        approve_all(engine, ctx, inspected.spec.spec_id)
        with confirmation_recording() as confirmations:
            handle = engine.audit_start(
                AuditRequest(environment_id=inspected.environment_id, mode=AuditMode.STANDARD, wait_s=0), ctx
            )
            result = engine.audit_wait(handle.audit_id, 100, ctx)
            while result.status not in TERMINAL_AUDIT_STATUSES:
                result = engine.audit_wait(handle.audit_id, 100, ctx)
    finally:
        engine.close()
    captured = diagnostics(layout.settings(), handle.audit_id, layout.state, confirmations)
    assert "capture_error" not in captured, captured.get("capture_error")
    captured["findings"].append(_reference_prefixed_recipe())
    raw = json.dumps(captured, default=str)
    assert '"content_inline"' in raw, "the raw capture has inline content"
    assert json.dumps(REFERENCE)[1:-1] in raw, "and the reference solution"

    evidence = tmp_path / "evidence"
    write_evidence(evidence, "DEMO-001.diagnostics.json", captured)
    written = _read(evidence, "DEMO-001.diagnostics.json")
    assert '"withheld"' not in written, "redaction, not withholding, made it clean"
    assert '"content_inline"' not in written
    assert REFERENCE not in written
    assert json.dumps(REFERENCE)[1:-1] not in written
    assert evidence_leaks(written) == []
    document = json.loads(written)
    assert len(document["findings"]) == len(captured["findings"]), "every finding is kept, only redacted"
    step = document["findings"][-1]["recipe"]["steps"][0]
    assert step["content_inline_redacted"]["bytes"] == len(REFERENCE.encode("utf-8")), "size kept"
    assert len(step["content_inline_redacted"]["sha256"]) == 64, "digest kept"
    assert document["audit_id"] == handle.audit_id


def test_text_and_json_text_evidence_are_redacted(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    packet = json.dumps({"steps": [{"content_inline": REFERENCE}], "token": "abc-secret-value"})
    write_evidence(evidence, "packet.json", packet)
    write_evidence(evidence, "terminal.txt", "terminal output\n" + REFERENCE + "\nend\n")
    for name in ("packet.json", "terminal.txt"):
        written = _read(evidence, name)
        assert REFERENCE not in written, name
        assert json.dumps(REFERENCE)[1:-1] not in written, name
        assert '"content_inline"' not in written, name
        assert '"withheld"' not in written, name
    assert "abc-secret-value" not in _read(evidence, "packet.json"), "BM-00's secret-key rule applies"
    assert "terminal output" in _read(evidence, "terminal.txt")


def test_an_artifact_that_would_still_leak_is_withheld(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import bm15_env

    monkeypatch.setattr(bm15_env, "redact_evidence", lambda data, hidden=None: data)
    evidence = tmp_path / "evidence"
    write_evidence(evidence, "leaky.json", {"steps": [{"content_inline": REFERENCE}]})
    written = json.loads(_read(evidence, "leaky.json"))
    assert written["withheld"] == "leaky.json"
    assert written["leaks"], written
    assert REFERENCE not in _read(evidence, "leaky.json")


def _calls(tree: ast.AST) -> list[ast.Call]:
    return [node for node in ast.walk(tree) if isinstance(node, ast.Call)]


def test_every_bm15_evidence_file_is_written_through_the_redaction() -> None:
    """DOCKER and FIXTURE evidence alike: one writer, ``bm15_env.write_evidence``."""
    offenders: list[str] = []
    for folder in WRITER_DIRS:
        for path in sorted(folder.glob("*.py")):
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source)
            for node in ast.walk(tree):
                imports = isinstance(node, ast.ImportFrom) and any(a.name == "write_evidence" for a in node.names)
                if imports and isinstance(node, ast.ImportFrom) and node.module != "bm15_env":
                    offenders.append(f"{path.name}: write_evidence from {node.module}")
            if path.name == "bm15_env.py":
                continue
            for call in _calls(tree):
                func = call.func
                if isinstance(func, ast.Attribute) and func.attr in {"write_text", "write_bytes", "open"}:
                    target = ast.get_source_segment(source, func.value) or ""
                    if "evidence" in target or "BM-15" in target or target == "target":
                        offenders.append(f"{path.name}:{call.lineno}: {target}.{func.attr}")
    assert offenders == [], offenders
