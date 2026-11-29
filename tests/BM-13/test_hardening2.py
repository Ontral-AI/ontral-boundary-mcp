"""Hardening correction 2 regressions (final review of ca1ef24). Each test fails on 72d107d unless marked control.

R1. The per-artifact cap is MAX_ARTIFACT_BYTES, enforced before any read; reports never read past their size.
N2. An inconsistent verification policy is an error (API ValueError, CLI exit 2).
N3. Junctions and every other reparse point count as links, in members and in any parent component.
N4. The scoped statement renders plain only when it is exactly Boundary's template.
N5. JSON nested beyond the redaction depth bound is not shippable.
N6. Credentials and hidden text are masked in every subject and finding name field.
N7. Witness verification names the witness, not a packet, in its signature wording.
"""

from __future__ import annotations

import dataclasses
import json
import os
import shutil
import stat
import types
from pathlib import Path
from typing import Any

import pytest
from bm13_lab import HIDDEN_FIXTURE, Lab, synthetic_inputs

from ontral_boundary.contracts.canonical import canonical_json, digest_bytes, digest_hex, integrity_digest
from ontral_boundary.contracts.engine import VerifyResult
from ontral_boundary.contracts.enums import RedactionPolicy
from ontral_boundary.contracts.ids import derive_content_id
from ontral_boundary.evidence import bundle as bundle_mod
from ontral_boundary.evidence import verify as verify_mod
from ontral_boundary.evidence.__main__ import main
from ontral_boundary.evidence.build import assemble
from ontral_boundary.evidence.bundle import bundle_files, write_bundle
from ontral_boundary.evidence.model import BuildOptions, HiddenMaterial
from ontral_boundary.evidence.redact import Redactor
from ontral_boundary.evidence.render_html import render_html
from ontral_boundary.evidence.render_md import render_markdown
from ontral_boundary.evidence.verify import VerifyPolicy, verify_packet_path, verify_witness_path

OPTIONS = BuildOptions(producer_version="0.1.0")


def _results(result: VerifyResult) -> dict[str, str]:
    return {c.check: c.result for c in result.checks}


def _detail(result: VerifyResult, check: str) -> str:
    return next(c.detail or "" for c in result.checks if c.check == check)


def _bundle(lab: Lab, formats: tuple[str, ...] = ("json",)) -> Path:
    seeded = lab.seed("v18")
    built = lab.service().build(seeded.audit_id, formats, RedactionPolicy.DEFAULT, None, False, lab.ctx())
    return Path(built.files[0].path).parent


def _copy(bundle: Path, dest: Path) -> Path:
    target = dest / bundle.name
    shutil.copytree(bundle, target)
    return target


def _count_reads(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    reads: list[int] = []
    real = bundle_mod._read_chunk

    def spy(handle: Any, view: memoryview) -> int:
        count = real(handle, view)
        reads.append(count)
        return count

    monkeypatch.setattr(bundle_mod, "_read_chunk", spy)
    return reads


# ============================================================================ R1
@pytest.mark.case("EVIDENCE-TAMPER-001")
def test_declared_size_above_the_cap_fails_with_zero_reads(lab: Lab, monkeypatch: pytest.MonkeyPatch) -> None:
    bundle = _bundle(lab)
    monkeypatch.setattr(verify_mod, "MAX_ARTIFACT_BYTES", 16)
    reads = _count_reads(monkeypatch)
    result = verify_packet_path(bundle).result
    assert result.verified is False
    assert "declared size exceeds the 16-byte cap" in _detail(result, "artifacts.digests")
    assert reads == []


@pytest.mark.case("EVIDENCE-TAMPER-001")
def test_oversized_artifact_with_matching_declaration_is_never_hashed(
    lab: Lab, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bundle = _copy(_bundle(lab), tmp_path / "big")
    big = bytes(range(256)) * 16  # 4096 bytes, above the monkeypatched 1 KiB cap
    sha = digest_bytes(big)
    path = f"artifacts/sha256/{digest_hex(sha)}"
    bundle.joinpath(*path.split("/")).write_bytes(big)
    data = json.loads((bundle / "packet.json").read_bytes())
    data["artifacts"].append(
        {"bytes": len(big), "media_type": "text/plain", "name": "zz_big.log", "path": path, "sha256": sha}
    )
    data["artifacts"].sort(key=lambda a: (a["name"], a["sha256"]))
    data["packet_id"] = derive_content_id("evp", data, "packet_id")
    data["integrity"]["content_digest"] = integrity_digest(data)
    (bundle / "packet.json").write_bytes(canonical_json(data))
    monkeypatch.setattr(verify_mod, "MAX_ARTIFACT_BYTES", 1024)
    reads = _count_reads(monkeypatch)
    result = verify_packet_path(bundle, policy=VerifyPolicy(bundle=False)).result
    assert result.verified is False
    assert "zz_big.log (declared size exceeds the 1024-byte cap)" in _detail(result, "artifacts.digests")
    assert sum(reads) <= sum(a["bytes"] for a in data["artifacts"] if a["name"] != "zz_big.log")


@pytest.mark.case("EVIDENCE-TAMPER-001")
def test_oversized_report_is_never_read_whole(lab: Lab, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Control on 72d107d (already bounded); the guard is proven by the size-precheck mutation."""
    bundle = _copy(_bundle(lab, ("json", "markdown")), tmp_path / "rep")
    report = bundle / "report.md"
    expected = report.read_bytes()
    report.write_bytes(expected + b"x" * (2 * 1024 * 1024))
    reads = _count_reads(monkeypatch)
    problem = verify_mod._stream_problem(report, digest_bytes(expected), len(expected))
    assert problem == "size differs"
    assert reads == []
    assert _results(verify_packet_path(bundle).result)["bundle.reports"] == "FAIL"


# ============================================================================ N2
@pytest.mark.case("MCP-TOOL-VERIFY-001")
def test_inconsistent_policy_is_an_error(lab: Lab, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(ValueError, match="needs full-bundle verification"):
        VerifyPolicy(bundle=False, require_reports=("markdown",))
    bundle = _bundle(lab, ("json", "markdown"))
    code = main(
        ["verify", str(bundle), "--packet-only", "--require-report", "markdown", "--config", str(tmp_path / "n.toml")]
    )
    assert code == 2
    assert "inconsistent verification policy" in capsys.readouterr().err


# ============================================================================ N3
def _reparse(info: os.stat_result) -> types.SimpleNamespace:
    return types.SimpleNamespace(
        st_mode=info.st_mode,
        st_size=info.st_size,
        st_ino=info.st_ino,
        st_dev=info.st_dev,
        st_mtime_ns=info.st_mtime_ns,
        st_file_attributes=bundle_mod.FILE_ATTRIBUTE_REPARSE_POINT,
    )


@pytest.mark.case("EVIDENCE-TAMPER-001")
def test_reparse_point_directory_is_a_link_on_every_os(
    lab: Lab, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bundle = _copy(_bundle(lab), tmp_path / "rp")
    marked = bundle / "artifacts"
    real = bundle_mod._lstat

    def seam(path: Any) -> Any:
        info = real(path)
        return _reparse(info) if Path(path) == marked else info

    monkeypatch.setattr(bundle_mod, "_lstat", seam)
    result = verify_packet_path(bundle).result
    assert result.verified is False
    assert "(link in path)" in _detail(result, "artifacts.digests")
    assert "artifacts (link)" in _detail(result, "bundle.members")


@pytest.mark.case("EVIDENCE-TAMPER-001")
def test_real_directory_junction_is_refused_where_the_os_can_create_one(lab: Lab, tmp_path: Path) -> None:
    bundle = _copy(_bundle(lab), tmp_path / "jn")
    outside = tmp_path / "outside-artifacts"
    shutil.copytree(bundle / "artifacts", outside)
    winapi: Any = None
    if os.name == "nt":
        import _winapi

        winapi = _winapi
    created = False
    if winapi is not None and hasattr(winapi, "CreateJunction"):
        shutil.rmtree(bundle / "artifacts")
        try:
            winapi.CreateJunction(str(outside), str(bundle / "artifacts"))
            created = True
        except OSError:
            shutil.copytree(outside, bundle / "artifacts")
    if not created:
        try:
            shutil.rmtree(bundle / "artifacts")
            os.symlink(outside, bundle / "artifacts", target_is_directory=True)
            created = True
        except OSError:
            shutil.copytree(outside, bundle / "artifacts")
    result = verify_packet_path(bundle).result
    if created:
        assert result.verified is False
        assert "(link in path)" in _detail(result, "artifacts.digests")
        assert "artifacts (link)" in _detail(result, "bundle.members")
    else:  # no junction or symlink can be made here: the seam test above proves the same behaviour
        assert result.verified is True
    assert bundle_mod.is_link_info(types.SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=0x400)) is True
    assert bundle_mod.is_link_info(types.SimpleNamespace(st_mode=stat.S_IFLNK)) is True
    assert bundle_mod.is_link_info(types.SimpleNamespace(st_mode=stat.S_IFDIR)) is False


# ============================================================================ N4
FORGED_STATEMENTS = ["- item", "1. item", "---", "_em_"]


@pytest.mark.case("EVIDENCE-MD-001")
@pytest.mark.parametrize("statement", FORGED_STATEMENTS)
def test_forged_statement_renders_inert(statement: str) -> None:
    packet = assemble(synthetic_inputs().inputs, OPTIONS).packet
    forged = packet.model_copy(update={"overall": packet.overall.model_copy(update={"statement": statement})})
    first = render_markdown(forged).split("\n")[0]
    assert first.startswith("`")
    assert first == f"` {statement} `"


@pytest.mark.case("EVIDENCE-MD-001")
def test_genuine_statements_stay_plain() -> None:
    """Control: genuine template statements render exactly (also pinned by the golden reports)."""
    for case in (synthetic_inputs(), synthetic_inputs(spec=False)):
        packet = assemble(case.inputs, OPTIONS).packet
        assert render_markdown(packet).split("\n")[0] == packet.overall.statement


# ============================================================================ N5
@pytest.mark.case("EVIDENCE-REDACT-001")
def test_json_deeper_than_the_bound_is_not_shippable() -> None:
    redactor = Redactor(RedactionPolicy.DEFAULT, HiddenMaterial(texts=(HIDDEN_FIXTURE,)))
    deep: Any = HIDDEN_FIXTURE
    for _ in range(80):
        deep = [deep]
    data = json.dumps({"x": deep}).encode()
    assert HIDDEN_FIXTURE.encode() not in data  # escaped quotes hide it from a byte search
    assert redactor.shippable_json(data) is False
    shallow = json.dumps({"x": [[HIDDEN_FIXTURE]]}).encode()
    assert redactor.shippable_json(shallow) is False  # control: detected when within the bound
    assert redactor.shippable_json(json.dumps({"x": [[["clean"]]]}).encode()) is True


# ============================================================================ N6
CRED = "CREDSENTN6q8w7e6r5t4"
CRED_TEXT = f"token={CRED}"


@pytest.mark.case("EVIDENCE-REDACT-001")
def test_credentials_and_hidden_text_are_masked_in_every_name_field(tmp_path: Path) -> None:
    case = synthetic_inputs(model=True)
    subject = case.inputs.subject
    assert subject is not None
    assert subject.model is not None
    assert subject.backend is not None
    dirty = subject.model_copy(
        update={
            "adapter": "harbor " + CRED_TEXT,
            "adapter_version": CRED_TEXT,
            "format_version": HIDDEN_FIXTURE,
            "backend": subject.backend.model_copy(
                update={"name": "docker " + CRED_TEXT, "version": CRED_TEXT, "runtime": HIDDEN_FIXTURE}
            ),
            "model": subject.model.model_copy(update={"provider": "fake " + CRED_TEXT, "model_id": HIDDEN_FIXTURE}),
        }
    )
    findings = tuple(
        f.model_copy(
            update={
                "scope": f.scope.model_copy(update={"execution_context": "docker " + CRED_TEXT}),
                "provenance": f.provenance.model_copy(update={"strategy": HIDDEN_FIXTURE}),
            }
        )
        for f in case.inputs.findings
    )
    inputs = dataclasses.replace(case.inputs, subject=dirty, findings=findings)
    assembled = assemble(inputs, OPTIONS)
    reports = {
        "report.md": render_markdown(assembled.packet).encode("utf-8"),
        "report.html": render_html(assembled.packet).encode("utf-8"),
    }
    root = write_bundle(tmp_path, assembled.packet_id, bundle_files(assembled, reports))
    escaped = json.dumps(HIDDEN_FIXTURE)[1:-1]
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        text = path.read_bytes().decode("utf-8", "replace")
        assert CRED not in text, path.relative_to(root).as_posix()
        assert HIDDEN_FIXTURE not in text, path.relative_to(root).as_posix()
        assert escaped not in text, path.relative_to(root).as_posix()
    fields = set(assembled.packet.redaction.redacted_fields)
    for field in ("subject.adapter", "subject.backend.runtime", "subject.model.provider", "subject.model.model_id"):
        assert field in fields
    assert any(f.endswith(".scope.execution_context") for f in fields)
    assert any(f.endswith(".provenance.strategy") for f in fields)


# ============================================================================ N7
@pytest.mark.case("EVIDENCE-SIGN-002")
def test_witness_signature_wording_names_the_witness(lab: Lab) -> None:
    seeded = lab.seed("v18")
    result = verify_witness_path(
        lab.witness_dir / seeded.witness_ids[0], policy=VerifyPolicy(require_signature=True)
    ).result
    detail = _detail(result, "signature")
    assert result.verified is False
    assert _results(result)["signature"] == "FAIL"
    assert "witness" in detail
    assert "the packet is not signed" not in detail


@pytest.mark.case("EVIDENCE-SIGN-002")
def test_packet_signature_wording_is_unchanged(lab: Lab) -> None:
    """Control: an unsigned packet still says so."""
    result = verify_packet_path(_bundle(lab)).result
    assert "ABSENT: the packet is not signed" in _detail(result, "signature")
