"""SPEC-IDENTITY-001 and the spec_id property: any byte change in any referenced file changes spec_id."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from ontral_boundary.contracts.enums import SpecStatus
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.spec.identity import MISSING_DIGEST, references

REFERENCED = (
    "boundary/oracles/check_reservation.py",
    "boundary/oracles/check_inventory.py",
    "boundary/oracles/check_idempotency.py",
    "boundary/probes/strip_idempotency.sh",
    "boundary/alternates/unique_constraint.sh",
    "boundary/state/inventory_probe.sh",
)


def test_every_referenced_file_is_bound(lab: Any) -> None:
    loaded = lab.service.load()
    assert sorted(item.reference.path for item in loaded.referenced) == sorted(REFERENCED)
    assert {item.reference.role for item in loaded.referenced} == {
        "oracle",
        "probe",
        "alternate_solution",
        "state_probe",
    }
    assert loaded.missing_references == ()
    assert [r.location for r in references(loaded.spec)][:3] == [
        "requirements[0].oracle.path",
        "requirements[1].oracle.path",
        "requirements[2].oracle.path",
    ]
    assert lab.service.load().spec_id == loaded.spec_id, "spec_id is stable across loads"


@pytest.mark.case("SPEC-IDENTITY-001")
def test_editing_an_oracle_file_changes_spec_id(lab: Any, write_evidence: Any) -> None:
    manifest = lab.manifest()
    before = lab.service.load()
    request = lab.service.approval_request(before.spec_id, manifest=manifest)
    lab.service.record_approval(lab.decide(request), manifest=manifest)
    assert lab.service.status(before.spec_id, manifest) is SpecStatus.APPROVED

    oracle = lab.root / "boundary" / "oracles" / "check_idempotency.py"
    lines = oracle.read_text(encoding="utf-8").splitlines(keepends=True)
    lines[-1] = lines[-1].replace("original reservation", "original reservation (edited)")
    oracle.write_text("".join(lines), encoding="utf-8", newline="\n")

    after = lab.service.load()
    assert after.spec_id != before.spec_id
    assert lab.service.status(after.spec_id, lab.manifest()) is SpecStatus.DRAFT, "the old approval does not apply"
    assert lab.service.status(before.spec_id, lab.manifest()) is SpecStatus.STALE
    write_evidence(
        "spec_identity_001.json",
        {
            "before": {"spec_id": before.spec_id, "status": "APPROVED"},
            "after": {"spec_id": after.spec_id, "status": lab.service.status(after.spec_id, lab.manifest()).value},
            "old_id_now": lab.service.status(before.spec_id, lab.manifest()).value,
        },
    )


@pytest.mark.case("SPEC-IDENTITY-001")
@settings(max_examples=30, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(
    index=st.integers(min_value=0, max_value=len(REFERENCED) - 1),
    offset=st.integers(min_value=0),
    bit=st.integers(0, 7),
)
def test_any_byte_change_in_any_referenced_file_changes_spec_id(lab: Any, index: int, offset: int, bit: int) -> None:
    baseline = lab.service.load().spec_id
    path = lab.root.joinpath(*REFERENCED[index].split("/"))
    original = path.read_bytes()
    data = bytearray(original)
    position = offset % len(data)
    data[position] ^= 1 << bit
    path.write_bytes(bytes(data))
    try:
        assert lab.service.load().spec_id != baseline
    finally:
        path.write_bytes(original)
    assert lab.service.load().spec_id == baseline


def test_spec_text_changes_change_spec_id(lab: Any) -> None:
    baseline = lab.service.load().spec_id
    lab.write("boundary.spec.toml", lab.spec_text().replace("3 units", "4 units"))
    assert lab.service.load().spec_id != baseline


def test_missing_referenced_file_is_bound_as_missing(lab: Any) -> None:
    (lab.root / "boundary" / "probes" / "strip_idempotency.sh").unlink()
    loaded = lab.service.load()
    assert [m.reference.location for m in loaded.missing_references] == ["forbidden_shortcuts[0].probe"]
    assert loaded.missing_references[0].digest == MISSING_DIGEST


def test_escaping_reference_is_a_scope_violation(lab: Any) -> None:
    outside = lab.base / "outside.py"
    outside.write_bytes(b"secret = 1\n")
    original = lab.spec_text()
    for escape in ("../outside.py", outside.as_posix()):
        lab.write("boundary.spec.toml", original.replace("boundary/oracles/check_inventory.py", escape))
        with pytest.raises(BoundaryError) as caught:
            lab.service.load()
        assert caught.value.code is ErrorCode.SCOPE_VIOLATION
    lab.write("boundary.spec.toml", original)
    assert lab.service.load().missing_references == ()


def _link_directory(target: Path, link: Path) -> None:
    """A real directory link: an NTFS junction on Windows, a symlink elsewhere."""
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        os.symlink(target, link, target_is_directory=True)


def test_reference_through_a_real_link_out_of_the_root_is_a_scope_violation(lab: Any) -> None:
    """End to end through the BM-01-backed port: the link exists inside the root, its target does not."""
    outside = lab.base / "outside-oracles"
    outside.mkdir()
    (outside / "check_inventory.py").write_bytes(b"leaked = True\n")
    _link_directory(outside, lab.root / "boundary" / "linked")
    original = lab.spec_text()
    lab.write(
        "boundary.spec.toml",
        original.replace("boundary/oracles/check_inventory.py", "boundary/linked/check_inventory.py"),
    )
    with pytest.raises(BoundaryError) as caught:
        lab.service.load()
    assert caught.value.code is ErrorCode.SCOPE_VIOLATION
    assert lab.store.table("specs").count() == 0, "nothing escaping is ever bound or stored"
    lab.write(
        "boundary.spec.toml", original.replace('"tests/", "solution/"', '"tests/", "solution/", "boundary/linked/"')
    )
    result = lab.service.validate(lab.service.load(), lab.manifest())
    assert [i.location for i in result.issues if i.code == "SCOPE_VIOLATION"] == ["isolation.hidden_paths[3]"]


def test_status_of_an_id_never_loaded_is_not_found(lab: Any) -> None:
    lab.service.load()
    with pytest.raises(BoundaryError) as caught:
        lab.service.status("spec_" + "0" * 16, lab.manifest())
    assert caught.value.code is ErrorCode.NOT_FOUND
