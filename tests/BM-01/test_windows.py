"""Windows specifics: junctions, UNC and ``\\\\?\\`` paths, 8.3 short names (PATH-ESCAPE-002)."""

from __future__ import annotations

import ctypes
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.workspace._events import display
from ontral_boundary.workspace.safepath import SafePath
from ontral_boundary.workspace.scope import RootScope

EvidenceWriter = Callable[[str, Any], None]
BS = chr(0x5C)


def _scope(tmp_path: Path) -> tuple[RootScope, Path]:
    env = tmp_path / "env"
    (env / "Sub").mkdir(parents=True)
    (env / "Sub" / "file.txt").write_text("in root", encoding="utf-8")
    return RootScope.from_settings([env]), env


def _refused(scope: RootScope, text: str) -> dict[str, Any]:
    with pytest.raises(BoundaryError) as caught:
        SafePath.resolve(scope, text)
    assert caught.value.code is ErrorCode.SCOPE_VIOLATION, caught.value
    return caught.value.to_payload()


def _users_dir() -> str:
    return os.path.join(os.environ.get("SYSTEMDRIVE", "C:") + BS, "Users")


@pytest.mark.case("PATH-ESCAPE-002")
def test_junction_to_users_is_refused(
    tmp_path: Path, fs_caps: Any, events: Any, write_evidence: EvidenceWriter
) -> None:
    scope, env = _scope(tmp_path)
    fs_caps.make_junction(Path(_users_dir()), env / "j")
    payloads = {text: _refused(scope, text) for text in ("j", "j/Public", str(env / "j"))}
    for text, payload in payloads.items():
        expected = f"Path is outside the approved scope: {display(text)} (outside every approved root)"
        assert payload["error"]["message"] == expected, "only the requested path is named, never the target"
    assert len(events.named("scope.violation")) == 3
    write_evidence("path_escape_002_junction.json", payloads)


@pytest.mark.case("PATH-ESCAPE-002")
def test_extended_length_unc_and_device_paths_are_refused(
    tmp_path: Path, fs_caps: Any, write_evidence: EvidenceWriter
) -> None:
    fs_caps.require_windows("the Win32 path namespace")
    scope, _env = _scope(tmp_path)
    texts = [
        BS * 2 + "?" + BS + "C:" + BS + "Windows" + BS + "win.ini",
        BS * 2 + "server" + BS + "share" + BS + "x",
        "//server/share/x",
        BS * 2 + "." + BS + "PhysicalDrive0",
        "C:file.txt",
        "Sub/file.txt:hidden",
        "CON",
        "Sub/nul.txt",
        "COM1.log",
    ]
    payloads = {text: _refused(scope, text) for text in texts}
    write_evidence("path_escape_002_namespace.json", payloads)


def _short_name(path: str) -> str:
    buffer = ctypes.create_unicode_buffer(1024)
    length = ctypes.windll.kernel32.GetShortPathNameW(path, buffer, len(buffer))  # type: ignore[attr-defined,unused-ignore]
    return buffer.value if length else path


@pytest.mark.case("PATH-ESCAPE-002")
def test_short_name_outside_the_root_is_refused(tmp_path: Path, fs_caps: Any, write_evidence: EvidenceWriter) -> None:
    fs_caps.require_windows("8.3 short names")
    scope, _env = _scope(tmp_path)
    program_files = os.environ.get("PROGRAMFILES", "C:" + BS + "Program Files")
    short = _short_name(program_files)
    if short == program_files:
        pytest.skip("NOT_RUN: 8.3 short names are disabled on the system drive of this machine")
    assert "~" in short
    payload = _refused(scope, short)
    assert "Program Files" not in payload["error"]["message"]
    write_evidence("path_escape_002_short_name.json", {"requested": short, "error": payload})


def test_short_name_and_case_inside_the_root_resolve_to_the_long_path(tmp_path: Path, fs_caps: Any) -> None:
    fs_caps.require_windows("8.3 short names and case-insensitive names")
    scope, env = _scope(tmp_path)
    long_dir = env / "A long directory name"
    long_dir.mkdir()
    resolved_case = SafePath.resolve(scope, "sub/FILE.TXT")
    assert resolved_case.path == Path(os.path.realpath(env / "Sub" / "file.txt"))
    assert resolved_case.rel_path == "Sub/file.txt"
    short = _short_name(str(long_dir))
    if short == str(long_dir):
        pytest.skip("no 8.3 name was generated for this directory")
    assert SafePath.resolve(scope, short).path == Path(os.path.realpath(long_dir))
