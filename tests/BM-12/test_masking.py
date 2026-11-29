"""No raw credential-shaped path leaves BM-12 (Phase D condition 6, P4 §2/§5).

The planted names are **synthetic** credential shapes that BM-00 ``mask_credentials`` recognises: a
GitHub-token shape (``ghp_`` + 36 characters) and an AWS-access-key shape (``AKIA`` + 16). They hold
the word SYNTHETIC and no real secret. Internal identity uses the exact paths (the environment IDs
and change detection), while every output surface shows them masked in full before any clipping:
``DiffResult`` (tool JSON), the persisted ``BoundaryDiff`` (and its stored row), reasons,
limitations, next actions, BM-12 log records (DEBUG and up) and error details.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from typing import Any

import pytest
from bm12_lab import AUDIT_V18, Lab, as_json, lab_evidence, seal

from ontral_boundary.contracts.engine import to_tool_payload
from ontral_boundary.contracts.enums import ChangeKind, ComponentClass
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.redaction import REDACTED
from ontral_boundary.diff._display import Shown, clip, shown
from ontral_boundary.diff.changes import ChangeSet, PathChange
from ontral_boundary.diff.decide import decide
from ontral_boundary.diff.service import DiffService
from ontral_boundary.diff.sources import PacketFile, StoreAudit, TargetPath

GITHUB_SHAPED = "ghp_SYNTHETIC000000000000000000000000001"  # synthetic: ghp_ + 36 characters
AWS_SHAPED = "AKIASYNTHETIC0000000"  # synthetic: AKIA + 16 characters
PLANTED = (f"environment/{AWS_SHAPED}.json", f"environment/data/{GITHUB_SHAPED}.txt")
SECRETS = (GITHUB_SHAPED, AWS_SHAPED)


def _no_secret(text: str) -> None:
    for secret in SECRETS:
        assert secret not in text


def test_the_planted_names_are_credential_shaped_for_bm00() -> None:
    for name in PLANTED:
        assert shown(name, 1024) != name
        assert REDACTED in shown(name, 1024)


def test_no_raw_credential_shaped_path_in_any_output(lab: Lab, caplog: pytest.LogCaptureFixture, evidence: Any) -> None:
    base = lab.copy("lab-v18", "v18")
    packet, artifacts = lab.packet(base)
    lab.store_packet(packet, artifacts)
    target = lab.copy("lab-v18", "v18-planted")
    for rel in PLANTED:
        lab.write(target, rel, "SYNTHETIC fixture data, not a credential\n")
    caplog.set_level(logging.DEBUG, logger="ontral_boundary.diff")
    outcome = lab.service().run(StoreAudit(AUDIT_V18), TargetPath(lab.rel(target)), lab.ctx())
    result_json = json.dumps(to_tool_payload(outcome.result))
    record_json = json.dumps(as_json(lab.store.lookup(outcome.record.diff_id).record))
    evidence("masking.diff_result.json", to_tool_payload(outcome.result))

    for surface in (result_json, record_json):
        _no_secret(surface)
        assert REDACTED in surface
    # Internal identity used the exact names: two changes, both unclassified build-context inputs.
    assert len(outcome.record.changed) == 2
    assert len(outcome.record.unclassified_changes) == 2
    assert all(REDACTED in c.path for c in outcome.record.changed)
    # Reasons name the first unclassified input, masked.
    reasons = [d.reason for d in outcome.result.evidence if "unclassified runtime input" in d.reason]
    assert reasons
    for reason in reasons:
        _no_secret(reason)
        assert REDACTED in reason
    # Limitations count the masked paths, never their values.
    assert "2 changed path(s) contain credential-shaped text and are shown masked" in outcome.record.limitations
    # The persisted row holds the masked record only (identity rows legitimately keep exact paths).
    db_path = lab.store.layout.db_path
    lab.close()
    connection = sqlite3.connect(db_path)
    try:
        stored = [row[0] for row in connection.execute("SELECT record_json FROM diffs")]
    finally:
        connection.close()
    assert len(stored) == 1
    _no_secret(stored[0])
    # BM-12's log records (DEBUG and up) never carry paths, raw or masked.
    records = [r for r in caplog.records if r.name.startswith("ontral_boundary.diff")]
    assert any(getattr(r, "boundary_event", "") == "diff.computed" for r in records)
    for record in records:
        _no_secret(record.getMessage())
        _no_secret(json.dumps(getattr(record, "boundary_fields", {}), default=str))


@pytest.mark.parametrize("requested", [f"../{GITHUB_SHAPED}/x", f"missing/{AWS_SHAPED}"])
def test_error_details_mask_credential_shaped_paths(lab: Lab, requested: str, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG, logger="ontral_boundary.diff")
    with pytest.raises(BoundaryError) as caught:
        DiffService().diff(PacketFile(requested), PacketFile("b.json"), lab.ctx())
    assert caught.value.code in (ErrorCode.SCOPE_VIOLATION, ErrorCode.NOT_FOUND)
    payload = json.dumps(caught.value.to_payload())
    _no_secret(payload)
    _no_secret(str(caught.value))
    for record in caplog.records:
        if record.name.startswith("ontral_boundary.diff"):
            _no_secret(record.getMessage())


def test_masking_happens_on_the_full_path_before_clipping() -> None:
    long_path = "environment/" + "d" * 150 + "/" + GITHUB_SHAPED + ".bin"
    # Clipping first would keep a partial token that no detector recognises afterwards.
    assert GITHUB_SHAPED[:8] in clip(long_path, 180)
    display = Shown()
    assert REDACTED in display.path(long_path)
    assert GITHUB_SHAPED[:8] not in display.path(long_path, 180)
    assert display.masked_paths == {long_path}
    change = PathChange(
        long_path,
        ComponentClass.RUNTIME_IMAGE,
        ChangeKind.ADDED,
        frozenset({ComponentClass.RUNTIME_IMAGE}),
        "runtime_input",
    )
    cs = ChangeSet(
        granularity="file",
        changes=(change,),
        changed_classes=frozenset(),
        base_components={},
        target_components={},
        changed_paths=frozenset({long_path}),
        unclassified_runtime=(long_path,),
        unclassified_runtime_classes=frozenset({ComponentClass.RUNTIME_IMAGE}),
        unclassified=(long_path,),
    )
    from ontral_boundary.contracts.records import EvidenceItem

    item = EvidenceItem.model_validate(
        {
            "evidence_id": "ev",
            "kind": "property_result",
            "property": "RESET_INTEGRITY",
            "depends_on": [],
            "tracking": "COMPLETE",
        }
    )
    _decision, reason = decide(item, cs, True)
    # The reason shows the masked path clipped to 160 characters: no partial token survives.
    assert "ghp_" not in reason
    assert clip(shown(long_path, 1024), 160) in reason


def test_credential_shaped_evidence_ids_and_requirement_ids_are_masked_or_counted(lab: Lab) -> None:
    tree = lab.copy("lab-v18", "v18")
    manifest, identity = lab.inspect(tree)
    packet, artifacts = lab.packet(tree)
    items = list(lab_evidence(identity))
    # A non-word separator: BM-00's detectors need a word boundary before the token (see BM-12.md).
    items[0] = items[0].model_copy(update={"evidence_id": f"ev-{GITHUB_SHAPED}"})
    requirements = tuple(
        r.model_copy(update={"id": GITHUB_SHAPED}) if r.id == "R2" else r for r in packet.spec.requirements
    )
    properties = tuple(
        p.model_copy(update={"requirement_ids": tuple(GITHUB_SHAPED if i == "R2" else i for i in p.requirement_ids)})
        for p in packet.properties
    )
    forged = seal(
        packet.model_copy(
            update={
                "evidence_items": tuple(items),
                "spec": packet.spec.model_copy(update={"requirements": requirements}),
                "properties": properties,
            }
        )
    )
    a = lab.write_bundle("a", forged, artifacts)
    target = lab.copy("lab-v19", "v19")
    outcome = DiffService(lab.store).run(PacketFile(a), TargetPath(lab.rel(target)), lab.ctx())
    text = json.dumps(to_tool_payload(outcome.result)) + json.dumps(as_json(outcome.record))
    _no_secret(text)
    assert GITHUB_SHAPED not in outcome.result.rerun_plan.requirements
    assert "R1" in outcome.result.rerun_plan.requirements
    assert any("requirement ID(s) are credential-shaped" in item for item in outcome.record.limitations)
    assert any("other value(s) from the inputs contain credential-shaped text" in i for i in outcome.record.limitations)
    del manifest


def _foreign_target_with_long_path(lab: Lab, long_path: str) -> str:
    """A target packet (someone else's) whose verified file manifest lists one path longer than 1,024 characters.

    Nothing bounds a packet file-manifest path, so such a row reaches BM-12's display clip at 1,024.
    The row is added to the inspected v19 rows, and the packet's subject re-derives from them.
    """
    from bm12_lab import AUDIT_V19, build_packet

    from ontral_boundary.contracts import ids
    from ontral_boundary.contracts.canonical import digest_bytes
    from ontral_boundary.contracts.records import ComponentDigest
    from ontral_boundary.store.models import IdentityRecord

    manifest, identity = lab.inspect(lab.copy("lab-v19", "v19-target"))
    content = b"SYNTHETIC blob\n"
    rows = [*identity.files, (long_path, ComponentClass.RUNTIME_IMAGE, digest_bytes(content), len(content))]
    files = [ids.IdentityFile(p, c, s, n) for p, c, s, n in rows]
    env_id = ids.derive_environment_id(files, identity.adapter, identity.adapter_format_version)
    digests = ids.derive_component_digests(files)
    # IdentityRecord bounds paths at 1,024 characters; a foreign producer's manifest need not, so the
    # record is constructed without validation, only to feed the packet builder.
    forged = IdentityRecord.model_construct(
        environment_id=env_id,
        adapter=identity.adapter,
        adapter_format_version=identity.adapter_format_version,
        files=tuple(sorted(rows, key=lambda r: r[0].encode())),
        component_digests=digests,
        exclusions=(),
    )
    counts = {cls: sum(1 for f in files if f.component_class is cls) for cls in digests}
    components = {cls: ComponentDigest(digest=d, files=counts[cls]) for cls, d in digests.items()}
    target_manifest = manifest.model_copy(update={"environment_id": env_id, "components": components})
    packet, artifacts = build_packet(target_manifest, forged, audit_id=AUDIT_V19)
    return lab.write_bundle("report-b", packet, artifacts)


def test_r12_4_a_token_straddling_the_display_clip_of_a_long_packet_path_never_leaks(
    lab: Lab, caplog: pytest.LogCaptureFixture
) -> None:
    """R12-4: clip after mask. ``clip(text, 1024)`` keeps 1,021 characters plus ``...``, so the
    synthetic token starts at character 1,012 and straddles that cut. Clipping first would keep
    ``ghp_SYNTH``, which no detector recognises; masking the full path first leaves only the marker."""
    prefix = "environment/data/" + "d" * (1012 - len("environment/data/") - 1) + "/"
    long_path = prefix + GITHUB_SHAPED + ".binary"
    start = long_path.index(GITHUB_SHAPED)
    assert start == 1012
    assert start < 1021 < start + len(GITHUB_SHAPED)  # the token straddles the cut
    assert len(long_path) > 1024
    base = lab.copy("lab-v19", "v19-base")
    report_a = lab.write_bundle("report-a", *lab.packet(base))
    report_b = _foreign_target_with_long_path(lab, long_path)
    caplog.set_level(logging.DEBUG, logger="ontral_boundary.diff")
    outcome = lab.service().run(PacketFile(report_a), PacketFile(report_b), lab.ctx())
    partial = GITHUB_SHAPED[:9]  # "ghp_SYNTH": what a clip-before-mask would leave behind
    texts = [
        json.dumps(to_tool_payload(outcome.result)),
        json.dumps(as_json(outcome.record)),
        json.dumps(as_json(lab.store.lookup(outcome.record.diff_id).record)),
        *(d.reason for d in outcome.result.evidence),
        *outcome.record.limitations,
        *(r.getMessage() for r in caplog.records if r.name.startswith("ontral_boundary.diff")),
    ]
    for text in texts:
        assert partial not in text
        _no_secret(text)
    changed = [c.path for c in outcome.record.changed]
    assert len(changed) == 1
    assert len(changed[0]) == 1024  # masked in full, then clipped
    assert changed[0].startswith(prefix)
    assert changed[0].endswith("[REDACTED...")
    assert outcome.record.unclassified_changes == tuple(changed)
    assert "1 changed path(s) contain credential-shaped text and are shown masked" in outcome.record.limitations
