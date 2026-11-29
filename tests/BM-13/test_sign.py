"""Ed25519 signatures: VALID with a trusted key (provenance only), UNTRUSTED_KEY, INVALID, absent key.

Cases: EVIDENCE-SIGN-001, EVIDENCE-SIGN-002.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from bm13_lab import Lab, SeededAudit

from ontral_boundary.contracts.canonical import canonical_json, integrity_digest
from ontral_boundary.contracts.engine import EvidenceBuildResult, VerifyResult
from ontral_boundary.contracts.enums import RedactionPolicy
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import derive_content_id
from ontral_boundary.evidence.__main__ import main
from ontral_boundary.evidence.model import PROVENANCE_NOTE, SignatureEnvelope
from ontral_boundary.evidence.sign import (
    check_signature,
    generate_key,
    key_id,
    public_key_text,
    sign,
    write_private_key,
)
from ontral_boundary.evidence.verify import verify_packet_path

INTEGRITY = ("packet.content_digest", "packet.packet_id", "packet.schema", "artifacts.digests", "witnesses.digests")


def _results(result: VerifyResult) -> dict[str, str]:
    return {c.check: c.result for c in result.checks}


def _keys(base: Path) -> tuple[Path, str]:
    path = base / "config" / "ontral-boundary" / "evidence-signing-key.pem"
    public = write_private_key(path, generate_key())
    return path, public


def _signed(lab: Lab, seeded: SeededAudit, key: Path, trusted: list[str]) -> tuple[EvidenceBuildResult, Path]:
    service = lab.service(signing_key=key, trusted_keys=trusted)
    result = service.build(
        seeded.audit_id, ("json", "markdown", "html"), RedactionPolicy.DEFAULT, None, True, lab.ctx()
    )
    return result, Path(result.files[0].path).parent


@pytest.mark.case("EVIDENCE-SIGN-001")
def test_trusted_signature_is_valid_and_described_as_provenance_only(lab: Lab) -> None:
    key, public = _keys(lab.base)
    result, bundle = _signed(lab, lab.seed("v18"), key, [public])
    assert result.signed is True
    assert any(f.format == "signature" for f in result.files)
    envelope = SignatureEnvelope.model_validate_json((bundle / "packet.sig.json").read_bytes())
    assert envelope.signed_digest == result.content_digest
    assert envelope.keyid == key_id(public)
    verified = verify_packet_path(bundle, trusted_keys=[public]).result
    assert verified.signature == "VALID"
    assert verified.verified is True
    assert _results(verified)["signature"] == "PASS"
    assert verified.limits is not None
    statement = verified.limits.statement
    assert "provenance" in statement
    assert "integrity" in statement
    assert "does not prove that the findings are correct" in statement
    report = (bundle / "report.md").read_text(encoding="utf-8")
    assert PROVENANCE_NOTE in report
    assert "not that its findings are correct" in report
    html = (bundle / "report.html").read_text(encoding="utf-8")
    assert "does not prove that the findings are correct" in html


@pytest.mark.case("EVIDENCE-SIGN-001")
def test_service_verify_uses_configured_trusted_keys(lab: Lab) -> None:
    key, public = _keys(lab.base)
    _, bundle = _signed(lab, lab.seed("v18"), key, [public])
    trusted = lab.service(trusted_keys=[public]).verify(packet_id=bundle.name, ctx=lab.ctx())
    assert trusted.signature == "VALID"
    assert trusted.verified is True
    untrusted = lab.service().verify(packet_id=bundle.name, ctx=lab.ctx())
    assert untrusted.signature == "UNTRUSTED_KEY"
    assert untrusted.verified is False


@pytest.mark.case("EVIDENCE-SIGN-001")
def test_signing_is_deterministic_and_rebuild_is_idempotent(lab: Lab) -> None:
    key, public = _keys(lab.base)
    seeded = lab.seed("v18")
    first, bundle = _signed(lab, seeded, key, [public])
    signature = (bundle / "packet.sig.json").read_bytes()
    again, _ = _signed(lab, seeded, key, [public])
    assert again.packet_id == first.packet_id
    assert (bundle / "packet.sig.json").read_bytes() == signature


@pytest.mark.case("EVIDENCE-SIGN-002")
def test_signature_by_an_unknown_key_is_untrusted_and_integrity_still_checked(lab: Lab, tmp_path: Path) -> None:
    key, _public = _keys(lab.base)
    other = public_key_text(generate_key().public_key())
    _, bundle = _signed(lab, lab.seed("v18"), key, [])
    result = verify_packet_path(bundle, trusted_keys=[other]).result
    results = _results(result)
    assert result.signature == "UNTRUSTED_KEY"
    assert result.verified is False
    assert all(results[c] == "PASS" for c in INTEGRITY), results
    assert results["signature"] == "NOT_CHECKED"
    assert [a.tool for a in result.next_actions] == ["cli"]
    # No configured keys at all: still untrusted, never VALID.
    assert verify_packet_path(bundle).result.signature == "UNTRUSTED_KEY"


@pytest.mark.case("EVIDENCE-SIGN-002")
def test_corrupted_signature_is_invalid_and_integrity_still_checked(lab: Lab, tmp_path: Path) -> None:
    key, public = _keys(lab.base)
    _, bundle = _signed(lab, lab.seed("v18"), key, [public])
    copy = tmp_path / "c" / bundle.name
    shutil.copytree(bundle, copy)
    data = json.loads((copy / "packet.sig.json").read_bytes())
    sig = data["signature"]
    data["signature"] = ("B" if sig[0] != "B" else "C") + sig[1:]
    (copy / "packet.sig.json").write_bytes(canonical_json(data))
    result = verify_packet_path(copy, trusted_keys=[public]).result
    results = _results(result)
    assert result.signature == "INVALID"
    assert result.verified is False
    assert results["signature"] == "FAIL"
    assert all(results[c] == "PASS" for c in INTEGRITY), results


@pytest.mark.case("EVIDENCE-SIGN-002")
def test_signature_over_another_digest_or_malformed_envelope_is_invalid(lab: Lab, tmp_path: Path) -> None:
    key, public = _keys(lab.base)
    _, bundle = _signed(lab, lab.seed("v18"), key, [public])
    copy = tmp_path / "d" / bundle.name
    shutil.copytree(bundle, copy)
    forged = sign("sha256:" + "0" * 64, generate_key())
    (copy / "packet.sig.json").write_bytes(canonical_json(forged))
    assert verify_packet_path(copy, trusted_keys=[public]).result.signature == "INVALID"
    (copy / "packet.sig.json").write_bytes(b'{"algorithm": "rsa"}')
    malformed = verify_packet_path(copy, trusted_keys=[public]).result
    assert malformed.signature == "INVALID"
    assert _results(malformed)["signature"] == "FAIL"


@pytest.mark.case("EVIDENCE-SIGN-002")
def test_tampered_packet_with_original_signature_is_invalid(lab: Lab, tmp_path: Path) -> None:
    key, public = _keys(lab.base)
    _, bundle = _signed(lab, lab.seed("v18"), key, [public])
    copy = tmp_path / "e" / bundle.name
    shutil.copytree(bundle, copy)
    data = json.loads((copy / "packet.json").read_bytes())
    data["limitations"] = [*data["limitations"], "edited after signing"]
    data["packet_id"] = derive_content_id("evp", data, "packet_id")
    data["integrity"]["content_digest"] = integrity_digest(data)
    (copy / "packet.json").write_bytes(canonical_json(data))
    result = verify_packet_path(copy, trusted_keys=[public]).result
    assert _results(result)["packet.content_digest"] == "PASS"  # the forger recomputed every digest
    assert result.signature == "INVALID"  # but cannot re-sign without the key
    assert result.verified is False


@pytest.mark.case("EVIDENCE-SIGN-002")
def test_check_signature_statuses() -> None:
    key = generate_key()
    public = public_key_text(key.public_key())
    digest = "sha256:" + "ab" * 32
    envelope = sign(digest, key)
    assert check_signature(None, [public], digest) == "ABSENT"
    assert check_signature(envelope, [public], digest) == "VALID"
    assert check_signature(envelope, [], digest) == "UNTRUSTED_KEY"
    assert check_signature(envelope, ["not-a-key", "ed25519:zz"], digest) == "UNTRUSTED_KEY"
    assert check_signature(envelope, [public], "sha256:" + "cd" * 32) == "INVALID"


@pytest.mark.case("EVIDENCE-SIGN-002")
def test_sign_without_a_configured_key_requires_authorization_and_writes_nothing(lab: Lab) -> None:
    seeded = lab.seed("v18")
    service = lab.service(signing_key=lab.base / "no-such-key.pem")
    with pytest.raises(BoundaryError) as info:
        service.build(seeded.audit_id, ("json",), RedactionPolicy.DEFAULT, None, True, lab.ctx())
    assert info.value.code is ErrorCode.AUTHORIZATION_REQUIRED
    assert "keygen" in info.value.detail
    assert not (lab.base / "evidence").exists() or not any((lab.base / "evidence").iterdir())
    with pytest.raises(BoundaryError) as none:
        lab.service().build(seeded.audit_id, ("json",), RedactionPolicy.DEFAULT, None, True, lab.ctx())
    assert none.value.code is ErrorCode.AUTHORIZATION_REQUIRED
    unsigned = service.build(seeded.audit_id, ("json",), RedactionPolicy.DEFAULT, None, False, lab.ctx())
    assert unsigned.signed is False


@pytest.mark.case("EVIDENCE-SIGN-001")
def test_keygen_creates_a_key_once_and_never_overwrites(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "k" / "key.pem"
    assert main(["keygen", "--out", str(out)]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["public_key"].startswith("ed25519:")
    assert printed["keyid"] == key_id(printed["public_key"])
    before = out.read_bytes()
    assert main(["keygen", "--out", str(out)]) == 2
    assert out.read_bytes() == before
    assert b"PRIVATE KEY" not in capsys.readouterr().out.encode()
