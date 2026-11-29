"""Review findings R12-2 (base images from build arguments) and R12-3 (duplicate JSON keys).

R12-2: ``ARG BASE=<pinned>`` + ``FROM ${BASE}`` with a compose overlay that sets
``main.build.args.BASE: python:3.12-slim`` (unpinned). BM-12 must not treat that image identity as
verified, whatever the producer reports: BM-06 before OCR-BM12-9 records the pinned literal default
and states the possible override only as a known unknown; BM-06 after it reports the effective base
as not pinned. Any base image derived from a build argument is not verified for runtime evidence
(I's ruling A10), so runtime items are UNKNOWN, never REUSE, with either image reason. The fixtures
(``fixtures/arg-override``, ``fixtures/arg-default``) are R's scenario over the v19 lab.

The tests are producer-agnostic (OCR-E-BM12-1, brief E-A5): which of the two image reasons comes
first depends on how precise the producer is. The ``BASE_IMAGE_FROM_BUILD_ARG`` branch itself is
covered, independently of any producer, by ``test_sources.py::test_image_identity_rules``.

R12-3: packets come from other people, so a packet or artifact whose JSON repeats an object key is
refused before any digest or decision (two parsers could otherwise read two different packets).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from bm12_lab import AUDIT_V19, RUNTIME_PROPERTIES, STATIC_IDS, Lab, as_json, decisions, packet_bytes, reasons

from ontral_boundary.contracts.canonical import digest_bytes
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.diff.decide import BASE_IMAGE_FROM_BUILD_ARG, BASE_IMAGE_NOT_PINNED
from ontral_boundary.diff.service import DiffService
from ontral_boundary.diff.sources import (
    PacketFile,
    StoreAudit,
    TargetPath,
    base_images_literal,
    parse_environment_manifest,
    parse_file_manifest,
    parse_packet,
    strict_json,
)
from ontral_boundary.inspection.dockerfile import DockerfileFacts

RUNTIME_IDS = {f"ev_{p.lower()}" for p in RUNTIME_PROPERTIES}
IMAGE_NOT_VERIFIED = (BASE_IMAGE_NOT_PINNED, BASE_IMAGE_FROM_BUILD_ARG)
"""The two reasons that runtime image identity is not verified for a build-argument base; both mean no REUSE."""


def _image_not_verified(reason: str) -> bool:
    return any(expected in reason for expected in IMAGE_NOT_VERIFIED)


def _tree(lab: Lab, name: str, overlay: str) -> Path:
    tree = lab.copy("lab-v19", name)
    lab.overlay(tree, overlay)
    return tree


@pytest.mark.case("DIFF-UNPINNED-001")
def test_r12_2_a_build_argument_override_of_a_pinned_default_is_never_reused(lab: Lab, evidence: object) -> None:
    base = _tree(lab, "b", "arg-override")
    target = _tree(lab, "t", "arg-override")
    manifest, _ = lab.inspect(target)
    # Premise, producer-agnostic (OCR-E-BM12-1): BM-06 never claims a pinned base that comes from a build
    # argument without flagging it. R's observation at f576efb9: the pinned literal default, with the
    # override noted only as text; after OCR-BM12-9: the effective base, not pinned.
    assert manifest.runtime is not None
    assert (not all(image.pinned_by_digest for image in manifest.runtime.base_images)) or any(
        "build argument" in item for item in manifest.known_unknowns
    )
    assert any("build argument" in item for item in manifest.known_unknowns)
    packet, artifacts = lab.packet(base, audit_id=AUDIT_V19)
    lab.store_packet(packet, artifacts)
    result = lab.service().diff(StoreAudit(AUDIT_V19), TargetPath(lab.rel(target)), lab.ctx())
    got = decisions(result)
    if callable(evidence):
        evidence("R12-2.arg_override.diff_result.json", as_json(result))
    assert result.changed == ()
    for eid in RUNTIME_IDS:
        assert got[eid] == "UNKNOWN", eid
        assert _image_not_verified(reasons(result)[eid]), reasons(result)[eid]
    assert {got[e] for e in STATIC_IDS} == {"REUSE"}  # no runtime dependency, so unaffected


@pytest.mark.case("DIFF-UNPINNED-001")
def test_a_build_argument_base_without_an_override_is_not_verified_either(lab: Lab) -> None:
    """``docker build --build-arg BASE=...`` can override any ARG default, compose or not."""
    base = _tree(lab, "b", "arg-default")
    target = _tree(lab, "t", "arg-default")
    packet, artifacts = lab.packet(base, audit_id=AUDIT_V19)
    lab.store_packet(packet, artifacts)
    got = decisions(lab.service().diff(StoreAudit(AUDIT_V19), TargetPath(lab.rel(target)), lab.ctx()))
    assert {got[e] for e in RUNTIME_IDS} == {"UNKNOWN"}


def test_packet_only_diffs_use_the_manifest_note_for_build_argument_bases(lab: Lab) -> None:
    a = lab.write_bundle("a", *lab.packet(_tree(lab, "b", "arg-override")))
    b = lab.write_bundle("bb", *lab.packet(_tree(lab, "t", "arg-override"), audit_id=AUDIT_V19))
    result = DiffService().diff(PacketFile(a), PacketFile(b), lab.ctx())
    assert {decisions(result)[e] for e in RUNTIME_IDS} == {"UNKNOWN"}
    assert all(_image_not_verified(reasons(result)[e]) for e in RUNTIME_IDS)


def test_control_a_literal_pinned_base_is_still_reused(lab: Lab) -> None:
    base = lab.copy("lab-v19", "b")
    target = lab.copy("lab-v19", "t")
    packet, artifacts = lab.packet(base, audit_id=AUDIT_V19)
    lab.store_packet(packet, artifacts)
    got = decisions(lab.service().diff(StoreAudit(AUDIT_V19), TargetPath(lab.rel(target)), lab.ctx()))
    assert set(got.values()) == {"REUSE"}


def test_base_images_literal_fails_closed(lab: Lab) -> None:
    manifest, _ = lab.inspect(lab.copy("lab-v19", "v19"))
    assert base_images_literal(manifest) is True
    assert base_images_literal(None) is False
    noted = manifest.model_copy(
        update={"known_unknowns": (*manifest.known_unknowns, "3 more known unknowns were omitted (limit 200)")}
    )
    assert base_images_literal(noted) is False

    def facts(**ref: object) -> DockerfileFacts:
        base = {"line": 1, "ref": "python:3.12-slim@sha256:" + "0" * 64, "resolved": True, "pinned_by_digest": True}
        return DockerfileFacts.model_validate(
            {"path": "environment/Dockerfile", "parsed": True, "base_images": [{**base, **ref}]}
        )

    assert base_images_literal(manifest, [facts()]) is True
    assert base_images_literal(manifest, [facts(from_build_arg=True)]) is False
    assert base_images_literal(manifest, [facts(resolved=False)]) is False
    assert base_images_literal(manifest, [facts(stage_ref=True, from_build_arg=True)]) is True  # a stage, not a base
    unparsed = facts().model_copy(update={"parsed": False})
    assert base_images_literal(manifest, [unparsed]) is False


# ------------------------------------------------------------------------------ R12-3
def _with_leading_duplicate(data: bytes, key: str, value: object) -> bytes:
    text = data.decode("utf-8")
    assert text.startswith("{")
    return ("{" + json.dumps(key) + ": " + json.dumps(value) + "," + text[1:]).encode("utf-8")


def test_strict_json_refuses_repeated_keys_at_any_depth() -> None:
    assert strict_json(b'{"a": {"b": 1, "c": 2}}') == {"a": {"b": 1, "c": 2}}
    for raw in (b'{"a": 1, "a": 1}', b'{"a": {"b": 1, "b": 2}}', b'[{"x": 1, "x": 2}]'):
        with pytest.raises(ValueError, match="duplicate"):
            strict_json(raw)


def test_r12_3_a_packet_with_a_repeated_key_is_refused_before_any_decision(lab: Lab) -> None:
    v19 = lab.copy("lab-v19", "v19")
    packet, artifacts = lab.packet(v19)
    # The first copy of the key would hide the real limitations from a first-wins parser.
    forged = _with_leading_duplicate(packet_bytes(packet), "limitations", [])
    assert json.loads(forged) == as_json(packet)  # Python's last-wins reading is the genuine packet
    with pytest.raises(BoundaryError) as caught:
        parse_packet(forged)
    assert caught.value.code is ErrorCode.EVIDENCE_INCOMPLETE
    assert "repeats a JSON object key" in caught.value.detail
    a = lab.write_bundle("a", packet, artifacts)
    (lab.root / a).write_bytes(forged)
    b = lab.write_bundle("b", *lab.packet(lab.copy("lab-v19", "same"), audit_id=AUDIT_V19))
    service = lab.service()
    with pytest.raises(BoundaryError) as through_service:
        service.run(PacketFile(a), PacketFile(b), lab.ctx())
    assert through_service.value.code is ErrorCode.EVIDENCE_INCOMPLETE
    assert lab.store.diffs.count() == 0


def test_r12_3_artifacts_with_repeated_keys_are_refused(lab: Lab) -> None:
    from bm12_lab import file_manifest_bytes

    from ontral_boundary.contracts.canonical import canonical_json
    from ontral_boundary.contracts.records import Artifact

    manifest, identity = lab.inspect(lab.copy("lab-v19", "v19"))
    packet, _ = lab.packet(lab.root / "v19")
    files = _with_leading_duplicate(file_manifest_bytes(identity), "adapter", "harbor")
    with pytest.raises(BoundaryError) as caught:
        parse_file_manifest(files, sha256=digest_bytes(files), size=None, subject=packet.subject)
    assert "repeats a JSON object key" in caught.value.detail
    env = _with_leading_duplicate(canonical_json(manifest), "adapter", "harbor")
    art = Artifact(
        name="environment_manifest.json", media_type="application/json", sha256=digest_bytes(env), bytes=len(env)
    )
    with pytest.raises(BoundaryError) as env_caught:
        parse_environment_manifest(env, art, packet.subject)
    assert "repeats a JSON object key" in env_caught.value.detail
