"""Platform helpers: user-only files and directories, link checks and owner-process identity.

User-only means mode ``0600``/``0700`` owned by the effective user on POSIX, and on Windows a
*protected* DACL (no inheritance from the parent) holding exactly one ACCESS_ALLOWED entry,
for the current user's SID. POSIX modes are never taken as evidence of Windows isolation:
:func:`private_problems` reads the real DACL back with ``win32security`` (pywin32).

Owner identity is ``(pid, start token, host)``. The start token is the process creation time
(a FILETIME on Windows, boot ID plus start ticks on Linux), so a reused PID is never mistaken
for the original owner. Where no start time can be read the token is ``None`` and a running
PID can only be reported as ``unknown``.
"""

from __future__ import annotations

import importlib
import os
import platform
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Literal

from ._display import masked

_REPARSE_POINT: Final = 0x400
_INHERITED_ACE: Final = 0x10
_ACCESS_ALLOWED_ACE_TYPE: Final = 0
_WELL_KNOWN: Final = {
    "S-1-1-0": "Everyone",
    "S-1-5-11": "Authenticated Users",
    "S-1-5-32-545": "Users",
    "S-1-5-32-544": "Administrators",
    "S-1-5-18": "SYSTEM",
    "S-1-3-0": "CREATOR OWNER",
}
OwnerState = Literal["alive", "exited", "unknown"]


def is_link(info: os.stat_result) -> bool:
    """True for a symlink or any Windows reparse point (junctions included)."""
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & _REPARSE_POINT)


def _win(name: str) -> Any:
    """A pywin32 module, imported lazily (it ships without type stubs)."""
    return importlib.import_module(name)


def _current_sid() -> Any:
    security = _win("win32security")
    token = security.OpenProcessToken(_win("win32api").GetCurrentProcess(), security.TOKEN_QUERY)
    return security.GetTokenInformation(token, security.TokenUser)[0]


def current_user_sid() -> str:
    """The current user's SID string (Windows only)."""
    return str(_win("win32security").ConvertSidToStringSid(_current_sid()))


def _security_attributes(*, inherit: bool) -> Any:
    security = _win("win32security")
    constants = _win("ntsecuritycon")
    dacl = security.ACL()
    flags = (constants.CONTAINER_INHERIT_ACE | constants.OBJECT_INHERIT_ACE) if inherit else 0
    dacl.AddAccessAllowedAceEx(security.ACL_REVISION, flags, constants.FILE_ALL_ACCESS, _current_sid())
    descriptor = security.SECURITY_DESCRIPTOR()
    descriptor.SetSecurityDescriptorDacl(True, dacl, False)
    descriptor.SetSecurityDescriptorControl(security.SE_DACL_PROTECTED, security.SE_DACL_PROTECTED)
    attributes = security.SECURITY_ATTRIBUTES()
    attributes.SECURITY_DESCRIPTOR = descriptor
    attributes.bInheritHandle = False
    return attributes


def make_private_dir(path: Path) -> None:
    """Create the directory ``path`` (parent must exist) readable only by the current user.

    Raises ``FileExistsError`` when it exists and ``OSError`` for other failures. On Windows
    the DACL entry is inheritable, so files created inside later are user-only as well.
    """
    if sys.platform == "win32":
        pywintypes = _win("pywintypes")
        try:
            _win("win32file").CreateDirectory(str(path), _security_attributes(inherit=True))
        except pywintypes.error as exc:
            raise _os_error(exc, path) from None
    else:
        os.mkdir(path, 0o700)
        os.chmod(path, 0o700)


def write_private_file(path: Path, data: bytes) -> None:
    """Create ``path`` exclusively (never through a link), write ``data`` and flush it to disk.

    The file is user-only from its creation: there is no window in which it exists with a
    broader DACL or mode. Raises ``FileExistsError`` if anything already exists at ``path``.
    """
    if sys.platform == "win32":
        files = _win("win32file")
        pywintypes = _win("pywintypes")
        try:
            handle = files.CreateFile(
                str(path),
                files.GENERIC_WRITE,
                0,
                _security_attributes(inherit=False),
                files.CREATE_NEW,
                files.FILE_ATTRIBUTE_NORMAL,
                None,
            )
        except pywintypes.error as exc:
            raise _os_error(exc, path) from None
        try:
            files.WriteFile(handle, data)
            files.FlushFileBuffers(handle)
        finally:
            handle.Close()
    else:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            os.fchmod(descriptor, 0o600)
            view = memoryview(data)
            while view:
                view = view[os.write(descriptor, view) :]
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def restrict_to_user(path: Path) -> None:
    """Replace the permissions of an existing file or directory with user-only ones.

    Refuses (``OSError``) a symlink or reparse point instead of changing its target.
    """
    info = os.lstat(path)
    if is_link(info):
        raise OSError(40, "refusing to change permissions through a link", str(path))
    is_dir = stat.S_ISDIR(info.st_mode)
    if sys.platform == "win32":
        security = _win("win32security")
        dacl = _security_attributes(inherit=is_dir).SECURITY_DESCRIPTOR.GetSecurityDescriptorDacl()
        security.SetNamedSecurityInfo(
            str(path),
            security.SE_FILE_OBJECT,
            security.DACL_SECURITY_INFORMATION | security.PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            dacl,
            None,
        )
    else:
        os.chmod(path, 0o700 if is_dir else 0o600)


def _os_error(exc: Any, path: Path) -> OSError:
    code = int(getattr(exc, "winerror", 0) or 0)
    if code in (80, 183):  # ERROR_FILE_EXISTS, ERROR_ALREADY_EXISTS
        return FileExistsError(17, "file exists", masked(str(path)))
    if code in (2, 3):  # ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND
        return FileNotFoundError(2, "no such file or directory", masked(str(path)))
    return OSError(code, "Windows API call failed", masked(str(path)))


@dataclass(frozen=True, slots=True)
class AceInfo:
    """One DACL entry as read back from the filesystem."""

    sid: str
    name: str | None
    ace_type: int
    flags: int
    mask: int


@dataclass(frozen=True, slots=True)
class AclInfo:
    """A Windows DACL as read back: whether it is protected, its entries and the owner SID."""

    protected: bool
    present: bool
    aces: tuple[AceInfo, ...]
    owner_sid: str


def read_acl(path: Path) -> AclInfo:
    """Read the DACL and owner of ``path`` (Windows only)."""
    security = _win("win32security")
    descriptor = security.GetNamedSecurityInfo(
        str(path), security.SE_FILE_OBJECT, security.DACL_SECURITY_INFORMATION | security.OWNER_SECURITY_INFORMATION
    )
    control = int(descriptor.GetSecurityDescriptorControl()[0])
    dacl = descriptor.GetSecurityDescriptorDacl()
    aces: list[AceInfo] = []
    if dacl is not None:
        for index in range(int(dacl.GetAceCount())):
            (ace_type, flags), mask, sid = dacl.GetAce(index)
            sid_text = str(security.ConvertSidToStringSid(sid))
            aces.append(AceInfo(sid_text, _WELL_KNOWN.get(sid_text), int(ace_type), int(flags), int(mask)))
    owner = str(security.ConvertSidToStringSid(descriptor.GetSecurityDescriptorOwner()))
    return AclInfo(bool(control & security.SE_DACL_PROTECTED), dacl is not None, tuple(aces), owner)


def private_problems(path: Path) -> list[str]:
    """Why ``path`` is not user-only (an empty list when it is).

    Windows: the DACL must be present and protected and hold only non-inherited ACCESS_ALLOWED
    entries for the current user's SID. POSIX: no link, owned by the effective user, no group
    or other permission bits. A missing path raises ``FileNotFoundError``.
    """
    info = os.lstat(path)
    problems: list[str] = []
    if is_link(info):
        problems.append("the path is a symlink or reparse point")
        return problems
    if sys.platform == "win32":
        acl = read_acl(path)
        user = current_user_sid()
        if not acl.present:
            problems.append("NULL DACL: every user has full access")
        if not acl.protected:
            problems.append("DACL is not protected: entries are inherited from the parent")
        if not acl.aces and acl.present:
            problems.append("empty DACL: not even the owner has an explicit grant")
        for ace in acl.aces:
            label = ace.name or ("current user" if ace.sid == user else "another account")
            if ace.ace_type != _ACCESS_ALLOWED_ACE_TYPE:
                problems.append(f"unexpected ACE type {ace.ace_type} for {label}")
            if ace.flags & _INHERITED_ACE:
                problems.append(f"inherited ACE for {label}")
            if ace.sid != user:
                problems.append(f"ACE grants access to {label} ({ace.sid})")
    else:
        if info.st_uid != os.geteuid():
            problems.append("owned by another user")
        if stat.S_IMODE(info.st_mode) & 0o077:
            problems.append(f"mode {stat.S_IMODE(info.st_mode):04o} grants group or other access")
    return problems


# --------------------------------------------------------------------------------------------
# Owner-process identity
# --------------------------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class ProcessIdentity:
    """Who owns a running audit: PID, creation-time token and host name."""

    pid: int
    start_token: str | None
    host: str


def host_name() -> str:
    """This machine's network name (an owner on another host is never judged from here)."""
    return platform.node()[:255]


def current_process() -> ProcessIdentity:
    """Identity of the calling process."""
    pid = os.getpid()
    return ProcessIdentity(pid, start_token(pid), host_name())


_STILL_ACTIVE: Final = 259
_ERROR_INVALID_PARAMETER: Final = 87
_PROCESS_QUERY_LIMITED_INFORMATION: Final = 0x1000


def _linux_token(pid: int) -> tuple[str | None, bool]:
    """``(token, zombie)`` from ``/proc``; ``(None, False)`` when it cannot be read."""
    try:
        text = Path(f"/proc/{pid}/stat").read_text(encoding="ascii", errors="replace")
        boot = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    except OSError:
        return None, False
    fields = text[text.rfind(")") + 2 :].split()
    if len(fields) < 20:
        return None, False
    return f"linux:{boot}:{fields[19]}", fields[0] == "Z"


def start_token(pid: int) -> str | None:
    """Creation-time token of process ``pid``, or ``None`` when it cannot be read."""
    if sys.platform == "win32":
        state, token = _windows_probe(pid)
        return token if state == "alive" else None
    else:
        return _linux_token(pid)[0]


if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    def _windows_probe(pid: int) -> tuple[OwnerState, str | None]:
        """``(state, creation token)`` of ``pid`` via OpenProcess/GetExitCodeProcess/GetProcessTimes."""
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        handle = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            error = ctypes.get_last_error()
            return ("exited" if error == _ERROR_INVALID_PARAMETER else "unknown"), None
        try:
            code = wintypes.DWORD()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return "unknown", None
            if code.value != _STILL_ACTIVE:
                return "exited", None
            times = [ctypes.c_ulonglong() for _ in range(4)]
            if not kernel32.GetProcessTimes(handle, *(ctypes.byref(t) for t in times)):
                return "unknown", None
            return "alive", f"win:{times[0].value}"
        finally:
            kernel32.CloseHandle(handle)


def owner_state(owner: ProcessIdentity) -> OwnerState:
    """Whether the recorded owner process still runs.

    ``exited`` when the PID is gone or now belongs to a process started at another time;
    ``alive`` when the PID runs with the recorded start token; ``unknown`` when the owner ran
    on another host, the process cannot be queried, or no start token was recorded or can be
    read for a running PID. Callers never mark an ``unknown`` owner's audit as exited.
    """
    if owner.host != host_name() or owner.pid <= 0:
        return "unknown"
    if sys.platform == "win32":
        state, token = _windows_probe(owner.pid)
        if state != "alive":
            return state
        if owner.start_token is None:
            return "unknown"
        return "alive" if token == owner.start_token else "exited"
    else:
        return _posix_owner_state(owner)


def _posix_owner_state(owner: ProcessIdentity) -> OwnerState:
    try:
        os.kill(owner.pid, 0)
    except ProcessLookupError:
        return "exited"
    except PermissionError:
        pass
    token, zombie = _linux_token(owner.pid)
    if zombie:
        return "exited"
    if token is None or owner.start_token is None:
        return "unknown"
    return "alive" if token == owner.start_token else "exited"
