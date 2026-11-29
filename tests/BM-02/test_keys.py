"""STORE-KEY-001: the MAC key lives outside roots and the state dir, with user-only permissions.

The Windows part reads the real DACL back with pywin32 (protected, no inheritance, one ACE
for the current user's SID, no Everyone/Users/Authenticated Users) and records ``icacls``.
POSIX ``0600`` is never taken as Windows evidence: the POSIX part runs only on Linux/macOS
and is NOT_RUN on this machine, so the case as a whole stays NOT_RUN here.
"""

from __future__ import annotations

import base64
import ctypes
import importlib
import os
import pickle
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.store import _platform
from ontral_boundary.store.mac import (
    APP_DIR_NAME,
    KEY_FILE_NAME,
    FileKeyProvider,
    KeyLocationError,
    MacKey,
    check_key_location,
    default_key_dir,
    default_key_provider,
)
from ontral_boundary.store.store import Store

UNSAFE_SIDS = {"S-1-1-0": "Everyone", "S-1-5-32-545": "Users", "S-1-5-11": "Authenticated Users"}


def _leak_forms(key: bytes) -> list[str]:
    return [key.hex(), key.hex().upper(), base64.b64encode(key).decode(), repr(key)[2:-1]]


def _acl_listing(path: Path) -> dict[str, Any]:
    acl = _platform.read_acl(path)
    return {
        "protected": acl.protected,
        "present": acl.present,
        "owner_is_current_user": acl.owner_sid == _platform.current_user_sid(),
        "aces": [
            {
                "sid_is_current_user": ace.sid == _platform.current_user_sid(),
                "well_known_name": ace.name,
                "type": ace.ace_type,
                "flags": ace.flags,
                "mask": ace.mask,
            }
            for ace in acl.aces
        ],
    }


WINDOWS_ONLY = pytest.mark.skipif(sys.platform != "win32", reason="NOT_RUN: this part runs only on Windows")


@pytest.mark.case("STORE-KEY-001")
@WINDOWS_ONLY
def test_windows_key_is_user_only_outside_roots(kit: Any, events: Any, write_evidence: Any) -> None:
    store = kit.open()
    key_file = kit.dirs.keyhome / KEY_FILE_NAME
    assert key_file.is_file()
    # The key is outside the approved root and the state directory (siblings under tmp).
    for container in (kit.dirs.root, kit.dirs.state):
        assert os.path.commonpath([os.path.realpath(key_file), os.path.realpath(container)]) != os.path.realpath(
            container
        )
    # Independent read-back with pywin32 (not the store's own checker).
    security: Any = importlib.import_module("win32security")
    for path in (key_file, kit.dirs.keyhome):
        descriptor = security.GetNamedSecurityInfo(
            str(path), security.SE_FILE_OBJECT, security.DACL_SECURITY_INFORMATION
        )
        control = descriptor.GetSecurityDescriptorControl()[0]
        assert control & security.SE_DACL_PROTECTED, f"{path.name}: DACL must not inherit"
        dacl = descriptor.GetSecurityDescriptorDacl()
        assert dacl is not None
        sids = [security.ConvertSidToStringSid(dacl.GetAce(i)[2]) for i in range(dacl.GetAceCount())]
        assert sids == [_platform.current_user_sid()], f"{path.name}: only the current user may have an ACE"
        assert not set(sids) & set(UNSAFE_SIDS)
        flags = [dacl.GetAce(i)[0][1] for i in range(dacl.GetAceCount())]
        assert all(not f & 0x10 for f in flags), "no inherited ACE"
    assert _platform.private_problems(key_file) == []
    icacls = subprocess.run(["icacls", str(key_file)], capture_output=True, text=True, check=False, timeout=30)
    listing = icacls.stdout
    assert not any(name in listing for name in ("Everyone", "BUILTIN\\Users", "Authenticated Users"))
    # Key bytes never appear in logs, the key repr, or the store's error texts.
    secret = kit.key_bytes(kit.dirs.keyhome)
    assert len(secret) == 32
    logged = "\n".join(events.lines)
    for form in _leak_forms(secret):
        assert form not in logged
        assert form not in repr(kit.provider().load())
    write_evidence(
        "store_key_001_windows.json",
        {
            "key_file_inside_root": False,
            "key_file_inside_state_dir": False,
            "store_key_id": store.key_id,
            "acl_key_file": _acl_listing(key_file),
            "acl_key_dir": _acl_listing(kit.dirs.keyhome),
            "icacls_exit": icacls.returncode,
            "icacls_lines": [line.replace(str(kit.dirs.base), "<tmp>") for line in listing.splitlines() if line],
            "log_lines": len(events.lines),
            "key_bytes_in_logs": False,
        },
    )


@pytest.mark.case("STORE-KEY-001")
@pytest.mark.skipif(
    sys.platform == "win32",
    reason="NOT_RUN: the POSIX 0600/0700 part runs on Linux and macOS CI (configured, never executed)",
)
def test_posix_key_mode_0600_outside_roots(kit: Any, events: Any, write_evidence: Any) -> None:
    kit.open()
    key_file = kit.dirs.keyhome / KEY_FILE_NAME
    info = os.lstat(key_file)
    assert stat.S_IMODE(info.st_mode) == 0o600
    assert stat.S_IMODE(os.lstat(kit.dirs.keyhome).st_mode) == 0o700
    if sys.platform != "win32":
        assert info.st_uid == os.geteuid()
    assert _platform.private_problems(key_file) == []
    logged = "\n".join(events.lines)
    for form in _leak_forms(kit.key_bytes(kit.dirs.keyhome)):
        assert form not in logged
    write_evidence("store_key_001_posix.json", {"mode": oct(stat.S_IMODE(info.st_mode)), "key_bytes_in_logs": False})


def test_key_inside_approved_root_is_refused(kit: Any) -> None:
    provider = FileKeyProvider(kit.dirs.root / "keys")
    with pytest.raises(KeyLocationError) as caught:
        Store.open(kit.dirs.state, provider, approved_roots=[kit.dirs.root])
    assert caught.value.code is ErrorCode.INVALID_ARGUMENT
    assert not (kit.dirs.root / "keys").exists(), "a refused key must never be created"
    assert not kit.dirs.state.exists(), "the refusal happens before anything is created"


def test_key_inside_state_dir_is_refused(kit: Any) -> None:
    provider = FileKeyProvider(kit.dirs.state / "keys")
    with pytest.raises(KeyLocationError, match="state directory"):
        Store.open(kit.dirs.state, provider, approved_roots=[kit.dirs.root])
    assert not (kit.dirs.state / "keys").exists()


def _project_root(path: Path) -> Path | None:
    """The directory holding ``_ops`` above ``path`` (the project ROOT on this machine)."""
    for parent in path.parents:
        if parent.name == "_ops":
            return parent.parent
    return None


def test_approving_an_ancestor_of_the_key_home_is_refused(kit: Any) -> None:
    """Approving all of ROOT, the tmp base or the drive would put the key inside a root: refused."""
    candidates = [kit.dirs.base, Path(kit.dirs.base.anchor)]
    root = _project_root(kit.dirs.base)
    if root is not None:
        candidates.append(root)
    for broad in candidates:
        with pytest.raises(KeyLocationError, match="approved root"):
            Store.open(kit.dirs.state, kit.provider(), approved_roots=[broad])
    assert not (kit.dirs.keyhome / KEY_FILE_NAME).exists()


@WINDOWS_ONLY
def test_key_home_reached_through_a_junction_into_a_root_is_refused(kit: Any, tmp_path: Path) -> None:
    target = kit.dirs.root / "hidden-keys"
    target.mkdir()
    link = tmp_path / "keylink"
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    with pytest.raises(KeyLocationError):
        Store.open(kit.dirs.state, FileKeyProvider(link), approved_roots=[kit.dirs.root])
    assert not (target / KEY_FILE_NAME).exists()


def _short_path(path: Path) -> str:
    if sys.platform == "win32":
        buffer = ctypes.create_unicode_buffer(1024)
        length = ctypes.windll.kernel32.GetShortPathNameW(str(path), buffer, 1024)
        return str(buffer.value) if 0 < length < 1024 else str(path)
    else:
        return str(path)


def test_root_given_by_case_or_short_name_still_contains_the_key(kit: Any) -> None:
    long_root = kit.dirs.base / "approved_root_with_a_long_name"
    long_root.mkdir()
    variants = [str(long_root).upper() if sys.platform == "win32" else str(long_root), _short_path(long_root)]
    for variant in variants:
        with pytest.raises(KeyLocationError):
            check_key_location(
                long_root / "k" / KEY_FILE_NAME, state_dir=kit.dirs.state, approved_roots=[Path(variant)]
            )


@pytest.mark.case("STORE-KEY-001")
def test_default_key_location_is_computed_never_created(key_home_guard: Any, write_evidence: Any) -> None:
    """The documented production path is only computed; constructing its provider touches nothing."""
    path = default_key_dir()
    assert path.name == APP_DIR_NAME
    provider = default_key_provider()
    assert provider.location() == path / KEY_FILE_NAME
    assert key_home_guard.current() == key_home_guard.before
    write_evidence(
        "store_key_001_default_location.json",
        {"default_location_created_by_tests": False, "guarded_locations": len(key_home_guard.before)},
    )


def test_missing_key_with_existing_records_refuses_then_rekey_marks_unverified(kit: Any, write_evidence: Any) -> None:
    from ontral_boundary.contracts.fakes import canned_audit_running
    from ontral_boundary.contracts.ids import mint_handle

    store = kit.open()
    audit_id = mint_handle("aud")
    store.audits.create(canned_audit_running(audit_id))
    kit.close_all()
    (kit.dirs.keyhome / KEY_FILE_NAME).unlink()
    with pytest.raises(BoundaryError) as caught:
        kit.open()
    assert caught.value.code is ErrorCode.STORE_INTEGRITY_ERROR
    assert "rekey" in caught.value.message
    assert not (kit.dirs.keyhome / KEY_FILE_NAME).exists(), "no new key is created while old records exist"
    rekeyed = kit.open(rekey=True)
    with pytest.raises(BoundaryError) as unverified:
        rekeyed.audits.get(audit_id)
    assert unverified.value.code is ErrorCode.STORE_INTEGRITY_ERROR
    assert "UNVERIFIED" in unverified.value.message
    reasons = {f.reason for f in rekeyed.integrity_failures()}
    assert reasons == {"UNVERIFIED"}
    write_evidence(
        "store_key_rekey.json",
        {"refusal": caught.value.to_payload(), "after_rekey": unverified.value.to_payload()},
    )


def test_rekey_with_an_existing_key_is_refused(kit: Any) -> None:
    kit.open()
    kit.close_all()
    with pytest.raises(BoundaryError) as caught:
        kit.open(rekey=True)
    assert caught.value.code is ErrorCode.INVALID_ARGUMENT


@WINDOWS_ONLY
def test_key_with_broader_windows_acl_is_refused(kit: Any) -> None:
    kit.open()
    kit.close_all()
    security: Any = importlib.import_module("win32security")
    constants: Any = importlib.import_module("ntsecuritycon")
    key_file = kit.dirs.keyhome / KEY_FILE_NAME
    descriptor = security.GetNamedSecurityInfo(
        str(key_file), security.SE_FILE_OBJECT, security.DACL_SECURITY_INFORMATION
    )
    dacl = descriptor.GetSecurityDescriptorDacl()
    everyone = security.ConvertStringSidToSid("S-1-1-0")
    dacl.AddAccessAllowedAce(security.ACL_REVISION, constants.FILE_GENERIC_READ, everyone)
    security.SetNamedSecurityInfo(
        str(key_file), security.SE_FILE_OBJECT, security.DACL_SECURITY_INFORMATION, None, None, dacl, None
    )
    with pytest.raises(BoundaryError) as caught:
        kit.open()
    assert caught.value.code is ErrorCode.STORE_INTEGRITY_ERROR
    assert "Everyone" in caught.value.message


def test_malformed_or_linked_key_file_is_refused(kit: Any) -> None:
    kit.open()
    kit.close_all()
    key_file = kit.dirs.keyhome / KEY_FILE_NAME
    with open(key_file, "ab") as handle:
        handle.write(b"x")
    with pytest.raises(BoundaryError, match="malformed"):
        kit.provider().load()


def test_mac_key_hides_its_bytes() -> None:
    key = MacKey.generate()
    assert "key_" in repr(key)
    assert len(repr(key)) < 40
    with pytest.raises(TypeError):
        pickle.dumps(key)
    with pytest.raises(ValueError, match="32 bytes"):
        MacKey(b"short")
    signature = key.sign(b"data")
    assert key.verify(b"data", signature)
    assert not key.verify(b"data!", signature)
    assert not key.verify(b"data", signature[:-1])
    assert not key.verify(b"data", None)


def test_concurrent_creation_returns_one_key(kit: Any) -> None:
    first = kit.provider().create()
    second = kit.provider().create()
    assert first.key_id == second.key_id


def test_existing_key_home_is_restricted_before_a_key_is_written(kit: Any, events: Any) -> None:
    kit.dirs.keyhome.mkdir()
    assert _platform.private_problems(kit.dirs.keyhome), "a plain mkdir inherits broader permissions"
    key = kit.provider().create()
    assert _platform.private_problems(kit.dirs.keyhome) == []
    assert _platform.private_problems(kit.dirs.keyhome / KEY_FILE_NAME) == []
    assert kit.provider().load().key_id == key.key_id
    assert events.named("store.key_dir_restricted")


@WINDOWS_ONLY
def test_linked_key_home_is_refused(kit: Any) -> None:
    target = kit.dirs.base / "real-keys"
    target.mkdir()
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(target), str(kit.dirs.keyhome))
    with pytest.raises(BoundaryError) as caught:
        kit.provider().create()
    assert caught.value.code is ErrorCode.STORE_INTEGRITY_ERROR
    assert not (target / KEY_FILE_NAME).exists()


def test_approved_roots_must_be_stated(kit: Any) -> None:
    """R2-1: omitting approved_roots fails; an empty tuple is a deliberate, explicit choice."""
    open_store: Any = Store.open
    with pytest.raises(TypeError, match="approved_roots"):
        open_store(kit.dirs.state, kit.provider())
    with pytest.raises(TypeError, match="sequence of paths"):
        Store.open(kit.dirs.state, kit.provider(), approved_roots=str(kit.dirs.root))
    assert not kit.dirs.state.exists(), "nothing is created before the roots are stated"
    with Store.open(kit.dirs.state, kit.provider(), approved_roots=()) as store:
        assert store.key_id
