"""Offline verification: tamper matrix, per-check results, environment match, no store or network.

Cases: EVIDENCE-TAMPER-001, MCP-TOOL-VERIFY-001, EVIDENCE-OFFLINE-001.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from bm13_lab import Lab, SeededAudit

from ontral_boundary.contracts.canonical import canonical_json, digest_hex, integrity_digest
from ontral_boundary.contracts.engine import VerifyResult
from ontral_boundary.contracts.enums import ComponentClass, RedactionPolicy
from ontral_boundary.contracts.ids import derive_content_id
from ontral_boundary.contracts.records import EvidencePacket
from ontral_boundary.evidence.__main__ import main
from ontral_boundary.evidence.verify import verify_packet_path, verify_witness_path

INTEGRITY_CHECKS = (
    "packet.readable",
    "packet.json_strict",
    "packet.canonical_bytes",
    "packet.content_digest",
    "packet.packet_id",
    "packet.schema",
    "artifacts.digests",
    "artifacts.file_manifest",
    "witnesses.digests",
)


def _results(result: VerifyResult) -> dict[str, str]:
    return {c.check: c.result for c in result.checks}


def _detail(result: VerifyResult, check: str) -> str:
    return next(c.detail or "" for c in result.checks if c.check == check)


def _bundle(lab: Lab, seeded: SeededAudit, formats: tuple[str, ...] = ("json", "markdown")) -> Path:
    result = lab.service().build(seeded.audit_id, formats, RedactionPolicy.DEFAULT, None, False, lab.ctx())
    return Path(result.files[0].path).parent


def _copy(bundle: Path, dest: Path) -> Path:
    target = dest / bundle.name
    shutil.copytree(bundle, target)
    return target


def _artifact_file(bundle: Path, packet: EvidencePacket, name: str) -> Path:
    art = next(a for a in packet.artifacts if a.name == name and a.path is not None)
    assert art.path is not None
    return bundle.joinpath(*art.path.split("/"))


def _load(bundle: Path) -> tuple[dict[str, Any], EvidencePacket]:
    raw = (bundle / "packet.json").read_bytes()
    return json.loads(raw), EvidencePacket.model_validate_json(raw)


# ------------------------------------------------------------------------------ positive baseline
@pytest.mark.case("MCP-TOOL-VERIFY-001")
def test_untouched_bundle_passes_every_integrity_check(lab: Lab, tmp_path: Path) -> None:
    bundle = _copy(_bundle(lab, lab.seed("v18")), tmp_path / "copy")
    outcome = verify_packet_path(bundle)
    results = _results(outcome.result)
    assert outcome.result.verified is True
    assert all(results[name] == "PASS" for name in INTEGRITY_CHECKS), results
    assert outcome.result.signature == "ABSENT"
    assert results["signature"] == "NOT_CHECKED"
    assert outcome.result.limits is not None
    assert "integrity" in outcome.result.limits.statement
    assert "not" in outcome.result.limits.statement


# ------------------------------------------------------------------------------ tamper matrix
@pytest.mark.case("EVIDENCE-TAMPER-001")
def test_verdict_edit_fails_the_content_digest(lab: Lab, tmp_path: Path) -> None:
    bundle = _copy(_bundle(lab, lab.seed("v18")), tmp_path / "copy")
    data, _ = _load(bundle)
    target = next(p for p in data["properties"] if p["verdict"] == "FAIL")
    target["verdict"] = "PASS"
    (bundle / "packet.json").write_bytes(canonical_json(data))
    result = verify_packet_path(bundle).result
    results = _results(result)
    assert result.verified is False
    assert results["packet.content_digest"] == "FAIL"
    assert results["packet.packet_id"] == "FAIL"
    assert results["packet.canonical_bytes"] == "PASS"  # the edit kept canonical form; the digest still catches it


@pytest.mark.case("EVIDENCE-TAMPER-001")
def test_verdict_edit_with_recomputed_digests_still_fails(lab: Lab, tmp_path: Path) -> None:
    bundle = _copy(_bundle(lab, lab.seed("v18")), tmp_path / "copy")
    data, _ = _load(bundle)
    target = next(p for p in data["properties"] if p["verdict"] == "FAIL")
    target["verdict"] = "PASS"
    data["packet_id"] = derive_content_id("evp", data, "packet_id")
    data["integrity"]["content_digest"] = integrity_digest(data)
    (bundle / "packet.json").write_bytes(canonical_json(data))
    result = verify_packet_path(bundle).result
    assert result.verified is False
    assert _results(result)["packet.schema"] == "FAIL"  # PASS with a CONFIRMED level is not a valid packet


@pytest.mark.case("EVIDENCE-TAMPER-001")
def test_whitespace_reserialization_fails_canonical_bytes(lab: Lab, tmp_path: Path) -> None:
    bundle = _copy(_bundle(lab, lab.seed("v18")), tmp_path / "copy")
    data, _ = _load(bundle)
    (bundle / "packet.json").write_text(json.dumps(data, indent=1), encoding="utf-8")
    result = verify_packet_path(bundle).result
    assert result.verified is False
    assert _results(result)["packet.canonical_bytes"] == "FAIL"


@pytest.mark.case("EVIDENCE-TAMPER-001")
def test_flipped_log_byte_fails_the_artifact_digest(lab: Lab, tmp_path: Path) -> None:
    bundle = _copy(_bundle(lab, lab.seed("v18")), tmp_path / "copy")
    _, packet = _load(bundle)
    log = _artifact_file(bundle, packet, "audit_log.jsonl")
    raw = bytearray(log.read_bytes())
    raw[0] ^= 0x01
    log.write_bytes(bytes(raw))
    result = verify_packet_path(bundle).result
    results = _results(result)
    assert result.verified is False
    assert results["artifacts.digests"] == "FAIL"
    assert "audit_log.jsonl (digest differs)" in _detail(result, "artifacts.digests")
    assert results["packet.content_digest"] == "PASS"


@pytest.mark.case("EVIDENCE-TAMPER-001")
def test_swapped_artifacts_fail_the_artifact_digests(lab: Lab, tmp_path: Path) -> None:
    bundle = _copy(_bundle(lab, lab.seed("v18")), tmp_path / "copy")
    _, packet = _load(bundle)
    first = _artifact_file(bundle, packet, "audit_log.jsonl")
    second = _artifact_file(bundle, packet, "probe_stdout.log")
    a, b = first.read_bytes(), second.read_bytes()
    first.write_bytes(b)
    second.write_bytes(a)
    result = verify_packet_path(bundle).result
    detail = _detail(result, "artifacts.digests")
    assert result.verified is False
    assert _results(result)["artifacts.digests"] == "FAIL"
    assert "audit_log.jsonl" in detail
    assert "probe_stdout.log" in detail


@pytest.mark.case("EVIDENCE-TAMPER-001")
def test_deleted_artifact_and_tampered_witness_fail(lab: Lab, tmp_path: Path) -> None:
    bundle = _copy(_bundle(lab, lab.seed("v18")), tmp_path / "copy")
    _, packet = _load(bundle)
    _artifact_file(bundle, packet, "probe_stdout.log").unlink()
    witness = bundle / "witnesses" / packet.witnesses[0].witness_id / "witness.json"
    witness.write_bytes(witness.read_bytes().replace(b'"HIGH"', b'"LOW"'))
    result = verify_packet_path(bundle).result
    results = _results(result)
    assert result.verified is False
    assert results["artifacts.digests"] == "FAIL"
    assert "probe_stdout.log (missing)" in _detail(result, "artifacts.digests")
    assert results["witnesses.digests"] == "FAIL"


@pytest.mark.case("EVIDENCE-TAMPER-001")
@pytest.mark.parametrize(
    "content",
    [b"", b"not json", b"[1, 2]", b'{"a": 1, "a": 2}', b'{"x": 1.5}', b"\xff\xfe"],
    ids=["empty", "garbage", "array", "duplicate-key", "float", "not-utf8"],
)
def test_malformed_packets_report_failure_without_raising(tmp_path: Path, content: bytes) -> None:
    (tmp_path / "packet.json").write_bytes(content)
    result = verify_packet_path(tmp_path / "packet.json").result
    assert result.verified is False
    assert any(c.result == "FAIL" for c in result.checks)
    assert not any(c.result == "PASS" for c in result.checks if c.check != "packet.readable")


@pytest.mark.case("EVIDENCE-TAMPER-001")
def test_artifact_path_escaping_the_bundle_is_refused(lab: Lab, tmp_path: Path) -> None:
    bundle = _copy(_bundle(lab, lab.seed("v18")), tmp_path / "copy")
    data, _ = _load(bundle)
    for art in data["artifacts"]:
        if art["name"] == "probe_stdout.log":
            art["path"] = "../outside"
    (bundle.parent / "outside").write_bytes(b"x")
    data["packet_id"] = derive_content_id("evp", data, "packet_id")
    data["integrity"]["content_digest"] = integrity_digest(data)
    (bundle / "packet.json").write_bytes(canonical_json(data))
    result = verify_packet_path(bundle).result
    assert result.verified is False
    assert "probe_stdout.log (unsafe path)" in _detail(result, "artifacts.digests")


@pytest.mark.case("EVIDENCE-TAMPER-001")
def test_backslash_artifact_path_is_refused_on_every_platform(lab: Lab, tmp_path: Path) -> None:
    bundle = _copy(_bundle(lab, lab.seed("v18")), tmp_path / "copy")
    data, _ = _load(bundle)
    for art in data["artifacts"]:
        if art["name"] == "probe_stdout.log" and art.get("path"):
            art["path"] = art["path"].replace("/", "\\")
    data["packet_id"] = derive_content_id("evp", data, "packet_id")
    data["integrity"]["content_digest"] = integrity_digest(data)
    (bundle / "packet.json").write_bytes(canonical_json(data))
    result = verify_packet_path(bundle).result
    assert result.verified is False
    assert "probe_stdout.log (unsafe path)" in _detail(result, "artifacts.digests")


# ------------------------------------------------------------------------------ service and environment
@pytest.mark.case("MCP-TOOL-VERIFY-001")
def test_environment_match_for_v18_and_mismatch_for_v19(lab: Lab) -> None:
    seeded = lab.seed("v18")
    bundle = _bundle(lab, seeded)
    v19 = lab.copy("v19")
    _, v19_identity = lab.inspect(v19)
    service = lab.service(environment_probe=lab.inspection())
    ctx = lab.ctx()
    # The bundle lives in the evidence directory outside the roots; verify it by packet ID.
    match = service.verify(
        packet_id=bundle.name, check_environment=True, ctx=ctx, environment_path=lab.rel(seeded.tree)
    )
    results = _results(match)
    assert all(results[name] == "PASS" for name in INTEGRITY_CHECKS), results
    assert match.environment_match == "MATCH"
    assert match.verified is True
    mismatch = service.verify(packet_id=bundle.name, check_environment=True, ctx=ctx, environment_path=lab.rel(v19))
    results = _results(mismatch)
    assert all(results[name] == "PASS" for name in INTEGRITY_CHECKS), results
    assert mismatch.environment_match == "MISMATCH"
    assert mismatch.verified is False
    detail = _detail(mismatch, "environment.match")
    before, after = seeded.identity.component_digests, v19_identity.component_digests
    expected = [c.value for c in ComponentClass if before.get(c) != after.get(c)]
    assert expected, "v18 and v19 must differ in some component class"
    for name in expected:
        assert name in detail, (name, detail)
    assert [a.tool for a in mismatch.next_actions] == ["boundary_diff"]


@pytest.mark.case("MCP-TOOL-VERIFY-001")
def test_verify_by_path_inside_root_and_witness(lab: Lab) -> None:
    seeded = lab.seed("v18")
    result = lab.service().build(seeded.audit_id, ("json",), RedactionPolicy.DEFAULT, "out", False, lab.ctx())
    bundle = Path(result.files[0].path).parent
    service = lab.service()
    by_path = service.verify(packet_path=f"out/{bundle.name}/packet.json", ctx=lab.ctx())
    assert by_path.verified is True
    witness_rel = f"out/{bundle.name}/witnesses/{seeded.witness_ids[0]}"
    witness = service.verify(witness_path=witness_rel, ctx=lab.ctx())
    assert witness.verified is True
    assert _results(witness)["witness.bundle"] == "PASS"
    assert witness.environment_match is None  # not requested


@pytest.mark.case("MCP-TOOL-VERIFY-001")
def test_check_environment_without_a_tree_is_not_checked(lab: Lab) -> None:
    seeded = lab.seed("v18")
    bundle = _bundle(lab, seeded)
    result = lab.service().verify(packet_id=bundle.name, check_environment=True, ctx=lab.ctx())
    assert result.environment_match == "NOT_CHECKED"
    assert _results(result)["environment.match"] == "NOT_CHECKED"


@pytest.mark.case("MCP-TOOL-VERIFY-001")
def test_tampered_witness_bundle_fails_witness_verification(lab: Lab, tmp_path: Path) -> None:
    seeded = lab.seed("v18")
    source = lab.witness_dir / seeded.witness_ids[0]
    copy = tmp_path / "w" / source.name
    shutil.copytree(source, copy)
    (copy / "witness.json").write_bytes((copy / "witness.json").read_bytes().replace(b'"HIGH"', b'"LOW"'))
    result = verify_witness_path(copy).result
    assert result.verified is False
    assert _results(result)["witness.bundle"] == "FAIL"


# ------------------------------------------------------------------------------ offline
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: object, **_kwargs: object) -> socket.socket:
        raise AssertionError("verification opened a socket")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


@pytest.mark.case("EVIDENCE-OFFLINE-001")
def test_offline_cli_verifies_a_copied_bundle_with_an_empty_state(
    lab: Lab, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    bundle = _bundle(lab, lab.seed("v18"))
    lab.close()  # the producer's store is gone for the verifier
    clean = tmp_path / "other-machine"
    copied = _copy(bundle, clean)
    config = clean / "config.toml"
    config.write_text('schema_version = "boundary.config.v1"\n', encoding="utf-8")
    _no_network(monkeypatch)
    code = main(["verify", str(copied / "packet.json"), "--config", str(config)])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["verified"] is True
    assert payload["signature"] == "ABSENT"
    assert payload["trusted_keys"] == []
    assert {c["check"]: c["result"] for c in payload["checks"]}["artifacts.digests"] == "PASS"


@pytest.mark.case("EVIDENCE-OFFLINE-001")
def test_offline_cli_runs_as_a_separate_process(lab: Lab, tmp_path: Path) -> None:
    bundle = _bundle(lab, lab.seed("v18"))
    lab.close()
    clean = tmp_path / "proc"
    copied = _copy(bundle, clean)
    config = clean / "empty.toml"
    config.write_text('schema_version = "boundary.config.v1"\n', encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if not k.startswith("BOUNDARY")}
    proc = subprocess.run(
        [sys.executable, "-m", "ontral_boundary.evidence", "verify", str(copied), "--config", str(config)],
        cwd=clean,
        env=env,
        capture_output=True,
        timeout=180,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")
    payload = json.loads(proc.stdout)
    assert payload["verified"] is True
    assert not (clean / ".boundary").exists()


@pytest.mark.case("EVIDENCE-OFFLINE-001")
def test_offline_cli_reports_failure_for_a_tampered_copy(
    lab: Lab, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bundle = _copy(_bundle(lab, lab.seed("v18")), tmp_path / "t")
    _, packet = _load(bundle)
    path = _artifact_file(bundle, packet, "audit_log.jsonl")
    path.write_bytes(path.read_bytes() + b"x")
    code = main(["verify", str(bundle), "--config", str(tmp_path / "missing.toml")])
    payload = json.loads(capsys.readouterr().out)
    assert code == 1
    assert payload["verified"] is False


def test_artifact_files_are_named_by_their_digest(lab: Lab) -> None:
    bundle = _bundle(lab, lab.seed("v18"))
    _, packet = _load(bundle)
    for art in packet.artifacts:
        if art.path is not None:
            assert art.path == f"artifacts/sha256/{digest_hex(art.sha256)}"


@pytest.mark.case("MCP-TOOL-VERIFY-001")
def test_missing_packet_path_is_a_failed_check_not_an_exception(lab: Lab) -> None:
    result = lab.service().verify(packet_path="nowhere/packet.json", ctx=lab.ctx())
    assert result.verified is False
    assert _results(result)["packet.readable"] == "FAIL"
    witness = lab.service().verify(witness_path="nowhere", ctx=lab.ctx())
    assert witness.verified is False
    assert _results(witness)["witness.bundle"] == "FAIL"


@pytest.mark.case("MCP-TOOL-VERIFY-001")
def test_paths_outside_the_roots_are_scope_violations(lab: Lab, tmp_path: Path) -> None:
    from ontral_boundary.contracts.errors import BoundaryError, ErrorCode

    with pytest.raises(BoundaryError) as info:
        lab.service().verify(packet_path=str(tmp_path / "elsewhere" / "packet.json"), ctx=lab.ctx())
    assert info.value.code is ErrorCode.SCOPE_VIOLATION


@pytest.mark.case("EVIDENCE-OFFLINE-001")
def test_offline_cli_rejects_an_invalid_config(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    config = tmp_path / "bad.toml"
    config.write_text('schema_version = "boundary.config.v1"\nunknown_key = 1\n', encoding="utf-8")
    (tmp_path / "packet.json").write_bytes(b"{}")
    assert main(["verify", str(tmp_path / "packet.json"), "--config", str(config)]) == 2
    assert "error" in json.loads(capsys.readouterr().err)


@pytest.mark.case("MCP-TOOL-VERIFY-001")
def test_verify_by_packet_id_from_the_store_records(lab: Lab) -> None:
    seeded = lab.seed("v18")
    built = lab.service().build(seeded.audit_id, ("json",), RedactionPolicy.DEFAULT, "out", False, lab.ctx())
    service = lab.service(evidence_dir=lab.base / "no-bundles-here")
    result = service.verify(packet_id=built.packet_id, ctx=lab.ctx())
    results = _results(result)
    assert results["store.record"] == "PASS"
    assert results["artifacts.digests"] == "PASS"
    assert result.verified is True


@pytest.mark.case("EVIDENCE-OFFLINE-001")
def test_offline_trusted_key_status_follows_the_local_config(
    lab: Lab, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from ontral_boundary.evidence.sign import generate_key, key_id, write_private_key

    key = tmp_path / "keys" / "signing.pem"
    public = write_private_key(key, generate_key())
    seeded = lab.seed("v18")
    built = lab.service(signing_key=key).build(
        seeded.audit_id, ("json",), RedactionPolicy.DEFAULT, None, True, lab.ctx()
    )
    bundle = _copy(Path(built.files[0].path).parent, tmp_path / "elsewhere")
    trusting = tmp_path / "trusting.toml"
    trusting.write_text(
        f'schema_version = "boundary.config.v1"\n[evidence]\ntrusted_keys = ["{public}"]\n', encoding="utf-8"
    )
    empty = tmp_path / "empty.toml"
    empty.write_text('schema_version = "boundary.config.v1"\n', encoding="utf-8")
    assert main(["verify", str(bundle), "--config", str(trusting)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["signature"] == "VALID"
    assert payload["trusted_keys"] == [key_id(public)]
    assert main(["verify", str(bundle), "--config", str(empty)]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["signature"] == "UNTRUSTED_KEY"
    assert payload["trusted_keys"] == []
    checks = {c["check"]: c["result"] for c in payload["checks"]}
    assert checks["packet.content_digest"] == "PASS"
    assert checks["artifacts.digests"] == "PASS"


@pytest.mark.case("MCP-TOOL-VERIFY-001")
def test_build_and_verify_log_one_event_each(lab: Lab, caplog: pytest.LogCaptureFixture) -> None:
    seeded = lab.seed("v18")
    with caplog.at_level("INFO", logger="ontral_boundary.evidence"):
        built = lab.service().build(seeded.audit_id, ("json",), RedactionPolicy.DEFAULT, None, False, lab.ctx())
        lab.service().verify(packet_id=built.packet_id, ctx=lab.ctx())
    messages = [r.getMessage() for r in caplog.records if r.name == "ontral_boundary.evidence"]
    built_events = [m for m in messages if m.startswith("evidence.built ")]
    verified_events = [m for m in messages if m.startswith("evidence.verified ")]
    assert len(built_events) == 1
    assert len(verified_events) == 1
    fields = json.loads(built_events[0].removeprefix("evidence.built "))
    assert fields["packet_id"] == built.packet_id
    assert fields["completeness"] == "COMPLETE"
    assert fields["redaction_policy"] == "default"
    assert fields["artifact_bytes"] > 0
    verified = json.loads(verified_events[0].removeprefix("evidence.verified "))
    assert verified["checks"]["packet.content_digest"] == "PASS"
    assert "sk-test-777" not in "\n".join(messages)
