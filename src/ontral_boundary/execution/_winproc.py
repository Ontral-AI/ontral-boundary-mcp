"""Windows process-tree containment with the standard library only (``ctypes``, no helper process).

A docker CLI child is started **suspended**, placed in a fresh job object whose limit is
``JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE``, and only then resumed, so nothing it starts (for example
the ``docker compose`` plugin) can run outside the job. Terminating or closing the job kills the
whole tree. No ``taskkill`` or other host program is ever started (EXEC-NOHOSTCODE-001).

Every function returns a plain result and never raises for a Win32 failure; the caller fails
closed (it refuses to run a call it could not contain).
"""

from __future__ import annotations

import sys
from typing import Final

CREATE_SUSPENDED: Final = 0x00000004
CREATE_NO_WINDOW: Final = 0x08000000
CREATE_NEW_PROCESS_GROUP: Final = 0x00000200

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _KERNEL32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: Final = 9
    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: Final = 0x00002000
    _PROCESS_SET_QUOTA: Final = 0x0100
    _PROCESS_TERMINATE: Final = 0x0001
    _THREAD_SUSPEND_RESUME: Final = 0x0002
    _TH32CS_SNAPTHREAD: Final = 0x00000004
    _INVALID_HANDLE: Final = wintypes.HANDLE(-1).value

    class _BasicLimits(ctypes.Structure):
        _fields_ = (
            ("PerProcessUserTimeLimit", wintypes.LARGE_INTEGER),
            ("PerJobUserTimeLimit", wintypes.LARGE_INTEGER),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        )

    class _IoCounters(ctypes.Structure):
        _fields_ = tuple(
            (name, ctypes.c_ulonglong)
            for name in (
                "ReadOperationCount",
                "WriteOperationCount",
                "OtherOperationCount",
                "ReadTransferCount",
                "WriteTransferCount",
                "OtherTransferCount",
            )
        )

    class _ExtendedLimits(ctypes.Structure):
        _fields_ = (
            ("BasicLimitInformation", _BasicLimits),
            ("IoInfo", _IoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        )

    class _ThreadEntry(ctypes.Structure):
        _fields_ = (
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ThreadID", wintypes.DWORD),
            ("th32OwnerProcessID", wintypes.DWORD),
            ("tpBasePri", wintypes.LONG),
            ("tpDeltaPri", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
        )

    _KERNEL32.CreateJobObjectW.restype = wintypes.HANDLE
    _KERNEL32.CreateJobObjectW.argtypes = (wintypes.LPVOID, wintypes.LPCWSTR)
    _KERNEL32.SetInformationJobObject.restype = wintypes.BOOL
    _KERNEL32.SetInformationJobObject.argtypes = (wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD)
    _KERNEL32.OpenProcess.restype = wintypes.HANDLE
    _KERNEL32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    _KERNEL32.AssignProcessToJobObject.restype = wintypes.BOOL
    _KERNEL32.AssignProcessToJobObject.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
    _KERNEL32.TerminateJobObject.restype = wintypes.BOOL
    _KERNEL32.TerminateJobObject.argtypes = (wintypes.HANDLE, wintypes.UINT)
    _KERNEL32.CloseHandle.restype = wintypes.BOOL
    _KERNEL32.CloseHandle.argtypes = (wintypes.HANDLE,)
    _KERNEL32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    _KERNEL32.CreateToolhelp32Snapshot.argtypes = (wintypes.DWORD, wintypes.DWORD)
    _KERNEL32.Thread32First.restype = wintypes.BOOL
    _KERNEL32.Thread32First.argtypes = (wintypes.HANDLE, ctypes.POINTER(_ThreadEntry))
    _KERNEL32.Thread32Next.restype = wintypes.BOOL
    _KERNEL32.Thread32Next.argtypes = (wintypes.HANDLE, ctypes.POINTER(_ThreadEntry))
    _KERNEL32.OpenThread.restype = wintypes.HANDLE
    _KERNEL32.OpenThread.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    _KERNEL32.ResumeThread.restype = wintypes.DWORD
    _KERNEL32.ResumeThread.argtypes = (wintypes.HANDLE,)

    def create_kill_on_close_job() -> int | None:
        """A new job object that kills its processes when its last handle closes, or ``None``."""
        job = _KERNEL32.CreateJobObjectW(None, None)
        if not job:
            return None
        limits = _ExtendedLimits()
        limits.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not _KERNEL32.SetInformationJobObject(
            job, _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION, ctypes.byref(limits), ctypes.sizeof(limits)
        ):
            _KERNEL32.CloseHandle(job)
            return None
        return int(job)

    def assign_to_job(job: int, pid: int) -> bool:
        """Put process ``pid`` into ``job``; False on any failure."""
        process = _KERNEL32.OpenProcess(_PROCESS_SET_QUOTA | _PROCESS_TERMINATE, False, pid)
        if not process:
            return False
        try:
            return bool(_KERNEL32.AssignProcessToJobObject(job, process))
        finally:
            _KERNEL32.CloseHandle(process)

    def resume_process(pid: int) -> bool:
        """Resume every thread of the suspended process ``pid``; True when at least one resumed."""
        snapshot = _KERNEL32.CreateToolhelp32Snapshot(_TH32CS_SNAPTHREAD, 0)
        if not snapshot or snapshot == _INVALID_HANDLE:
            return False
        resumed = 0
        try:
            entry = _ThreadEntry()
            entry.dwSize = ctypes.sizeof(_ThreadEntry)
            more = _KERNEL32.Thread32First(snapshot, ctypes.byref(entry))
            while more:
                if entry.th32OwnerProcessID == pid:
                    thread = _KERNEL32.OpenThread(_THREAD_SUSPEND_RESUME, False, entry.th32ThreadID)
                    if thread:
                        if _KERNEL32.ResumeThread(thread) != 0xFFFFFFFF:
                            resumed += 1
                        _KERNEL32.CloseHandle(thread)
                more = _KERNEL32.Thread32Next(snapshot, ctypes.byref(entry))
        finally:
            _KERNEL32.CloseHandle(snapshot)
        return resumed > 0

    def terminate_job(job: int) -> None:
        """Kill every process in ``job`` (exit code 1)."""
        _KERNEL32.TerminateJobObject(job, 1)

    def close_handle(handle: int) -> None:
        _KERNEL32.CloseHandle(handle)

else:  # pragma: no cover - POSIX uses a new session and killpg instead

    def create_kill_on_close_job() -> int | None:
        return None

    def assign_to_job(job: int, pid: int) -> bool:
        return False

    def resume_process(pid: int) -> bool:
        return False

    def terminate_job(job: int) -> None:
        return None

    def close_handle(handle: int) -> None:
        return None
