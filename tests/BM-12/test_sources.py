"""Source verification units: packet and artifact parsing, evidence merging, attribution, image identity."""

from __future__ import annotations

import json
from typing import Any

import pytest
from bm12_lab import (
    AUDIT_V18,
    AUDIT_V19,
    Lab,
    as_json,
    build_packet,
    decisions,
    file_manifest_bytes,
    lab_evidence,
    seal,
    store_audit,
)

from ontral_boundary.contracts.canonical import canonical_json, digest_bytes
from ontral_boundary.contracts.engine import AuthorityConfig, CallContext, Principal
from ontral_boundary.contracts.enums import AuditStatus, OverallVerdict
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.records import Artifact
from ontral_boundary.diff import sources
from ontral_boundary.diff.decide import BASE_IMAGE_FROM_BUILD_ARG
from ontral_boundary.diff.service import DiffService, image_identity
from ontral_boundary.diff.sources import (
    PacketFile,
    StoreAudit,
    TargetPath,
    WorkspaceReader,
    merge_evidence,
    parse_environment_manifest,
    parse_file_manifest,
    parse_packet,
)
from ontral_boundary.store.mac import FileKeyProvider
from ontral_boundary.store.store import Store


def _incomplete(fn: Any) -> str:
    with pytest.raises(BoundaryError) as caught:
        fn()
    assert caught.value.code is ErrorCode.EVIDENCE_INCOMPLETE
    detail: str = caught.value.detail
    return detail


@pytest.mark.parametrize(
    "data", [b"\xff\xfe not utf-8", b"{not json", b"[" * 100_000, b"{}", json.dumps({"schema_version": "x"}).encode()]
)
def test_unusable_packet_bytes_are_evidence_incomplete(data: bytes) -> None:
    assert "nothing was reused" in _incomplete(lambda: parse_packet(data))


def test_a_packet_whose_id_does_not_derive_is_refused(lab: Lab) -> None:
    packet, _ = lab.packet(lab.copy("lab-v18", "v18"))
    data = as_json(packet)
    data["packet_id"] = "evp_0000000000000000"
    resealed = seal(type(packet).model_validate(data))
    assert resealed.packet_id != "evp_0000000000000000"  # seal derives the ID, so forge it afterwards
    forged = as_json(resealed)
    forged["packet_id"] = "evp_0000000000000000"
    from ontral_boundary.contracts.canonical import integrity_digest

    model = type(packet).model_validate(forged)
    forged["integrity"]["content_digest"] = integrity_digest(model)
    assert "packet_id does not derive" in _incomplete(lambda: parse_packet(json.dumps(forged).encode()))


def test_file_manifest_verification(lab: Lab) -> None:
    manifest, identity = lab.inspect(lab.copy("lab-v18", "v18"))
    packet, _ = lab.packet(lab.root / "v18")
    good = file_manifest_bytes(identity)
    sha = digest_bytes(good)
    rows = parse_file_manifest(good, sha256=sha, size=len(good), subject=packet.subject)
    assert len(rows) == len(identity.files)
    assert "recorded digest" in _incomplete(
        lambda: parse_file_manifest(good, sha256=sha, size=1, subject=packet.subject)
    )
    assert "recorded digest" in _incomplete(
        lambda: parse_file_manifest(good, sha256=digest_bytes(b"x"), size=None, subject=packet.subject)
    )

    def variant(obj: Any) -> str:
        data = canonical_json(obj)
        return _incomplete(
            lambda: parse_file_manifest(data, sha256=digest_bytes(data), size=None, subject=packet.subject)
        )

    base = json.loads(good)
    assert "unexpected shape" in variant({**base, "extra": 1})
    assert "unexpected shape" in variant([1, 2])
    assert "malformed row" in variant({**base, "files": [["x", "TESTS", "sha256:" + "0" * 64]]})
    assert "malformed row" in variant({**base, "files": [["x", "TESTS", "sha256:" + "0" * 64, True]]})
    assert "malformed row" in variant({**base, "files": [["../x", "TESTS", "sha256:" + "0" * 64, 1]]})
    assert "malformed row" in variant({**base, "files": [["x", "NOPE", "sha256:" + "0" * 64, 1]]})
    assert "re-derive the packet's environment_id" in variant({**base, "files": base["files"][:-1]})
    assert "re-derive the packet's environment_id" in variant({**base, "adapter": "other"})
    del manifest


def test_environment_manifest_verification(lab: Lab) -> None:
    manifest, _ = lab.inspect(lab.copy("lab-v18", "v18"))
    packet, _ = lab.packet(lab.root / "v18")
    data = canonical_json(manifest)
    art = Artifact(
        name="environment_manifest.json", media_type="application/json", sha256=digest_bytes(data), bytes=len(data)
    )
    assert parse_environment_manifest(data, art, packet.subject) == manifest
    assert "recorded digest" in _incomplete(lambda: parse_environment_manifest(data + b" ", art, packet.subject))
    other = canonical_json({"schema_version": "boundary.manifest.v1"})
    bad = art.model_copy(update={"sha256": digest_bytes(other), "bytes": len(other)})
    assert "not a valid EnvironmentManifest" in _incomplete(
        lambda: parse_environment_manifest(other, bad, packet.subject)
    )
    v19, _ = lab.inspect(lab.copy("lab-v19", "v19"))
    data19 = canonical_json(v19)
    art19 = art.model_copy(update={"sha256": digest_bytes(data19), "bytes": len(data19)})
    assert "different environment" in _incomplete(lambda: parse_environment_manifest(data19, art19, packet.subject))


@pytest.mark.parametrize("path", ["/abs", "a\\b", "c:x", "a/../b", "./a", "a//b", ""])
def test_artifact_paths_must_stay_inside_the_bundle(path: str) -> None:
    assert "leaves the packet bundle" in _incomplete(lambda: sources._bundle_path(path))


def test_merging_packets_dedupes_identical_items_and_keeps_clashing_ones(lab: Lab) -> None:
    tree = lab.copy("lab-v18", "v18")
    _, identity = lab.inspect(tree)
    one, _ = lab.packet(tree, audit_id=AUDIT_V18)
    items = list(lab_evidence(identity, partial=["ev_persistence"]))
    two, _ = lab.packet(tree, audit_id=AUDIT_V19, items=items)
    merged, attribution = merge_evidence([two, one])
    ids = [i.evidence_id for i in merged]
    assert ids == sorted(ids, key=lambda i: i.encode())
    assert f"{one.packet_id}/ev_persistence" in ids
    assert f"{two.packet_id}/ev_persistence" in ids
    assert ids.count("ev_reset_integrity") == 1
    assert attribution["ev_task_solvability"] == ("R1", "R2", "R3")
    assert attribution["ev_oracle_R2"] == ("R2",)
    assert attribution["ev_reward_soundness"] == ("R2",)
    assert attribution["ev_persistence" if "ev_persistence" in attribution else f"{one.packet_id}/ev_persistence"] == ()


def test_too_many_evidence_items_are_refused(lab: Lab, monkeypatch: pytest.MonkeyPatch) -> None:
    packet, _ = lab.packet(lab.copy("lab-v18", "v18"))
    monkeypatch.setattr(sources, "MAX_EVIDENCE_ITEMS", 3)
    with pytest.raises(BoundaryError) as caught:
        merge_evidence([packet])
    assert caught.value.code is ErrorCode.INPUT_TOO_LARGE


def test_the_workspace_reader_needs_a_root_scope_and_reports_absent_artifacts(lab: Lab) -> None:
    reader = WorkspaceReader()
    plain = CallContext(principal=Principal(kind="local", subject="x"), roots=lab.scope(), authority=AuthorityConfig())
    lab.write(lab.root, "bundle/report.json", "{}")
    assert reader.is_file("bundle/report.json", plain)
    assert reader.read_beside("bundle/report.json", "artifacts/sha256/none", plain, max_bytes=10) is None

    class OtherRoots:
        roots = ()

    foreign = CallContext(
        principal=Principal(kind="local", subject="x"), roots=OtherRoots(), authority=AuthorityConfig()
    )
    with pytest.raises(BoundaryError) as caught:
        reader.read("bundle/report.json", foreign, max_bytes=10)
    assert caught.value.code is ErrorCode.INTERNAL_ERROR


def test_an_incomplete_base_audit_is_noted_and_never_upgraded(lab: Lab) -> None:
    tree = lab.copy("lab-v18", "v18")
    packet, artifacts = lab.packet(tree)
    data = as_json(packet)
    data["audit"]["status"] = AuditStatus.INCOMPLETE.value
    data["overall"]["verdict"] = OverallVerdict.INCOMPLETE.value
    incomplete = seal(type(packet).model_validate(data))
    a = lab.write_bundle("a", incomplete, artifacts)
    b = lab.write_bundle("b", *lab.packet(lab.copy("lab-v18", "same"), audit_id=AUDIT_V19))
    outcome = DiffService().run(PacketFile(a), PacketFile(b), lab.ctx())
    assert any("base audit is INCOMPLETE" in item for item in outcome.record.limitations)
    assert set(decisions(outcome.result).values()) == {"REUSE"}  # reuse keeps the recorded (incomplete) results


def _consumer_store(lab: Lab, *, file_manifest: bool) -> tuple[Store, str]:
    """A second store (own key home and state dir) holding the v18 manifest, packet and audit, but no
    identity record: the packet was produced elsewhere and only its results were received."""
    manifest, identity = lab.inspect(lab.copy("lab-v18", "v18"))
    packet, artifacts = build_packet(manifest, identity, file_manifest=file_manifest)
    consumer = Store.open(
        lab.base / "consumer-state", FileKeyProvider(lab.base / "consumer-keyhome"), approved_roots=[lab.root]
    )
    consumer.environments.put(manifest)
    for data in artifacts.values():
        consumer.cas.put(data)
    consumer.packets.put(packet)
    store_audit(consumer, packet)
    return consumer, manifest.environment_id


def test_a_stored_base_without_an_identity_record_uses_the_stored_file_manifest(lab: Lab) -> None:
    consumer, env = _consumer_store(lab, file_manifest=True)
    try:
        assert consumer.identities.find(env) is None
        lab.copy("lab-v18", "same")
        outcome = DiffService(consumer).run(StoreAudit(AUDIT_V18), TargetPath("same"), lab.ctx())
        assert outcome.record.granularity == "file"
        assert set(decisions(outcome.result).values()) == {"REUSE"}
    finally:
        consumer.close()


def test_a_stored_base_without_any_file_manifest_is_component_level(lab: Lab) -> None:
    consumer, env = _consumer_store(lab, file_manifest=False)
    try:
        lab.copy("lab-v18", "same")
        outcome = DiffService(consumer).run(StoreAudit(AUDIT_V18), TargetPath("same"), lab.ctx())
        assert outcome.record.granularity == "component"
        assert any(f"{env} has no stored file-level manifest" in i for i in outcome.record.limitations)
        assert "REUSE" not in decisions(outcome.result).values()
    finally:
        consumer.close()


def test_a_packet_without_an_environment_manifest_cannot_prove_image_pinning(lab: Lab) -> None:
    v18 = lab.copy("lab-v18", "v18")
    a = lab.write_bundle("a", *lab.packet(v18, environment_manifest=False))
    b = lab.write_bundle("b", *lab.packet(lab.copy("lab-v18", "same"), audit_id=AUDIT_V19, environment_manifest=False))
    outcome = DiffService().run(PacketFile(a), PacketFile(b), lab.ctx())
    got = decisions(outcome.result)
    runtime = {k: v for k, v in got.items() if not k.startswith(("ev_oracle", "ev_spec"))}
    assert set(runtime.values()) == {"UNKNOWN"}
    assert all(
        "base image identity not recorded" in d.reason for d in outcome.result.evidence if d.evidence_id in runtime
    )
    assert {v for k, v in got.items() if k not in runtime} == {"REUSE"}
    assert any("carries no environment manifest" in i for i in outcome.record.limitations)


def test_inconsistent_stored_rows_give_store_integrity_error(lab: Lab) -> None:
    from ontral_boundary.contracts.records import ComponentDigest

    tree = lab.copy("lab-v18", "v18")
    packet, artifacts = lab.packet(tree)
    lab.store_packet(packet, artifacts)
    manifest = lab.store.environments.get(packet.subject.environment_id)
    components = dict(manifest.components)
    first = next(iter(components))
    components[first] = ComponentDigest(digest="sha256:" + "e" * 64, files=components[first].files)
    lab.store.environments.put(manifest.model_copy(update={"components": components}))  # a signed but inconsistent row
    with pytest.raises(BoundaryError) as caught:
        lab.service().diff(StoreAudit(AUDIT_V18), TargetPath(lab.rel(tree)), lab.ctx())
    assert caught.value.code is ErrorCode.STORE_INTEGRITY_ERROR
    assert "disagree" in caught.value.detail


def test_a_stored_packet_that_does_not_match_its_environment_gives_store_integrity_error(lab: Lab) -> None:
    tree = lab.copy("lab-v18", "v18")
    packet, artifacts = lab.packet(tree)
    data = as_json(packet)
    cls = next(iter(data["subject"]["component_digests"]))
    data["subject"]["component_digests"][cls] = "sha256:" + "e" * 64
    lab.store_packet(seal(type(packet).model_validate(data)), artifacts)
    with pytest.raises(BoundaryError) as caught:
        lab.service().diff(StoreAudit(AUDIT_V18), TargetPath(lab.rel(tree)), lab.ctx())
    assert caught.value.code is ErrorCode.STORE_INTEGRITY_ERROR
    assert "does not match its environment" in caught.value.detail


def test_file_manifest_json_and_shape_errors(lab: Lab) -> None:
    packet, _ = lab.packet(lab.copy("lab-v18", "v18"))
    junk = b"\x00 not json"
    assert "not valid JSON" in _incomplete(
        lambda: parse_file_manifest(junk, sha256=digest_bytes(junk), size=None, subject=packet.subject)
    )
    shaped = canonical_json({"adapter": 1, "adapter_format_version": "x", "files": []})
    assert "unexpected shape" in _incomplete(
        lambda: parse_file_manifest(shaped, sha256=digest_bytes(shaped), size=None, subject=packet.subject)
    )
    data = as_json(packet)
    cls = next(iter(data["subject"]["component_digests"]))
    data["subject"]["component_digests"][cls] = "sha256:" + "e" * 64
    tampered = type(packet).model_validate(data)
    _, identity = lab.inspect(lab.root / "v18")
    good = file_manifest_bytes(identity)
    assert "component digests" in _incomplete(
        lambda: parse_file_manifest(good, sha256=digest_bytes(good), size=None, subject=tampered.subject)
    )


def test_a_directory_target_needs_inspection(lab: Lab) -> None:
    a = lab.write_bundle("a", *lab.packet(lab.copy("lab-v18", "v18")))
    lab.copy("lab-v19", "v19")
    with pytest.raises(BoundaryError) as caught:
        DiffService().diff(PacketFile(a), TargetPath("v19"), lab.ctx())
    assert caught.value.code is ErrorCode.INVALID_ARGUMENT


def test_image_identity_rules(lab: Lab) -> None:
    from ontral_boundary.diff.sources import LoadedVersion

    manifest, _ = lab.inspect(lab.copy("lab-v18", "v18"))

    def version(**kw: Any) -> LoadedVersion:
        defaults: dict[str, Any] = {
            "kind": "packet",
            "ref_id": "evp_0000000000000000",
            "environment_id": manifest.environment_id,
            "adapter": "harbor",
            "files": None,
            "components": {},
        }
        return LoadedVersion(**{**defaults, **kw})

    digests = (("main", digest_bytes(b"SYNTHETIC image for a unit test")),)
    assert image_identity(version(image_digests=digests), version(image_digests=digests))[0] is True
    literal = {"manifest": manifest, "images_literal": True}
    assert image_identity(version(**literal), version(**literal)) == (True, "base images pinned by digest")
    # Fail closed (R12-2): without proof that no base image comes from a build argument, not verified.
    assert image_identity(version(manifest=manifest), version(**literal)) == (False, BASE_IMAGE_FROM_BUILD_ARG)
    assert image_identity(version(), version(manifest=manifest))[1].startswith("base image identity not recorded")
    assert manifest.runtime is not None
    unresolved = manifest.model_copy(update={"runtime": manifest.runtime.model_copy(update={"base_images": ()})})
    assert image_identity(version(manifest=unresolved), version(manifest=manifest))[1].startswith(
        "base image identity unknown"
    )
    unpinned_images = tuple(i.model_copy(update={"pinned_by_digest": False}) for i in manifest.runtime.base_images)
    unpinned = manifest.model_copy(
        update={"runtime": manifest.runtime.model_copy(update={"base_images": unpinned_images})}
    )
    assert image_identity(version(manifest=manifest), version(manifest=unpinned)) == (False, "base image not pinned")
