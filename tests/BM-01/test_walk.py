"""bounded_walk: escapes, loops, limits, ordinary trees and hostile names; the denylist."""

from __future__ import annotations

import builtins
import json
import logging
import os
import shutil
import subprocess
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.workspace._events import display, emit
from ontral_boundary.workspace.denylist import is_denylisted
from ontral_boundary.workspace.safepath import SafePath
from ontral_boundary.workspace.scope import RootScope, WalkLimits
from ontral_boundary.workspace.walk import FileEntry, bounded_walk

EvidenceWriter = Callable[[str, Any], None]
GOLDEN = Path(__file__).resolve().parent / "golden" / "path_ok_walk.json"


def _root(base: Path) -> tuple[RootScope, SafePath, Path]:
    env = base / "env"
    env.mkdir(parents=True, exist_ok=True)
    scope = RootScope.from_settings([env])
    return scope, SafePath.resolve(scope, "."), env


def _walk(path: SafePath, limits: WalkLimits | None = None) -> list[FileEntry]:
    return list(bounded_walk(path, limits))


def _by_path(entries: list[FileEntry]) -> dict[str, FileEntry]:
    return {entry.rel_path: entry for entry in entries}


# ---------------------------------------------------------------- escapes (PATH-ESCAPE-001/002)
@pytest.mark.case("PATH-ESCAPE-001")
def test_walk_lists_an_escaping_symlink_without_traversing_it(
    tmp_path: Path, fs_caps: Any, events: Any, write_evidence: EvidenceWriter
) -> None:
    fs_caps.require_symlinks()
    _scope, top, env = _root(tmp_path)
    outside = Path("/etc") if os.name != "nt" else tmp_path
    (env / "sub").mkdir()
    (env / "link").symlink_to(outside, target_is_directory=True)
    # OS separator: Windows cannot follow a relative link target that contains "/".
    (env / "ok").symlink_to(os.path.join(".", "sub"), target_is_directory=True)
    entries = _by_path(_walk(top))
    assert set(entries) == {"link", "ok", "sub"}, "nothing below the link is listed"
    link = entries["link"]
    assert (link.kind, link.escape, link.link_status, link.symlink_target_rel) == ("symlink", True, "escape", None)
    ok = entries["ok"]
    assert (ok.kind, ok.escape, ok.link_status, ok.symlink_target_rel) == ("symlink", False, "in_scope", "sub")
    assert events.named("walk.escape") == [{"rel_path": "link", "kind": "symlink"}]
    assert str(outside) not in "\n".join(events.lines)
    write_evidence("path_escape_001_walk.json", [e.to_json() for e in entries.values()])


@pytest.mark.case("PATH-ESCAPE-002")
def test_walk_reports_a_junction_to_users_as_an_escape(
    tmp_path: Path, fs_caps: Any, events: Any, write_evidence: EvidenceWriter
) -> None:
    _scope, top, env = _root(tmp_path)
    users = Path(os.environ.get("SYSTEMDRIVE", "C:") + chr(0x5C) + "Users")
    fs_caps.make_junction(users, env / "j")
    (env / "a.txt").write_text("a", encoding="utf-8")
    entries = _by_path(_walk(top))
    assert set(entries) == {"a.txt", "j"}, "the junction is not traversed"
    junction = entries["j"]
    assert (junction.kind, junction.escape, junction.link_status, junction.is_symlink) == (
        "junction",
        True,
        "escape",
        False,
    )
    assert events.named("walk.escape") == [{"rel_path": "j", "kind": "junction"}]
    write_evidence("path_escape_002_walk.json", [e.to_json() for e in entries.values()])


# ---------------------------------------------------------------- loops (PATH-LOOP-001)
@pytest.mark.case("PATH-LOOP-001")
def test_symlink_loops_terminate_and_are_reported(tmp_path: Path, fs_caps: Any, write_evidence: EvidenceWriter) -> None:
    fs_caps.require_symlinks()
    scope, top, env = _root(tmp_path)
    (env / "a").symlink_to("b")
    (env / "b").symlink_to("a")
    (env / "dir").mkdir()
    (env / "dir" / "self").symlink_to("..", target_is_directory=True)
    entries = _by_path(_walk(top))
    assert set(entries) == {"a", "b", "dir", "dir/self"}
    assert entries["a"].link_status == entries["b"].link_status == "loop"
    assert entries["dir/self"].link_status == "in_scope"
    assert entries["dir/self"].symlink_target_rel == "."
    with pytest.raises(BoundaryError) as caught:
        SafePath.resolve(scope, "a")
    assert caught.value.code in (ErrorCode.INVALID_ARGUMENT, ErrorCode.SCOPE_VIOLATION)
    assert "symlink loop" in caught.value.message
    write_evidence("path_loop_001_walk.json", [e.to_json() for e in entries.values()])


@pytest.mark.case("PATH-LOOP-001")
def test_junction_to_parent_terminates(tmp_path: Path, fs_caps: Any, write_evidence: EvidenceWriter) -> None:
    """Windows analog of ``dir/self -> ..``: a junction to the parent is listed, not entered."""
    _scope, top, env = _root(tmp_path)
    (env / "dir").mkdir()
    fs_caps.make_junction(env, env / "dir" / "self")
    entries = _by_path(_walk(top))
    assert set(entries) == {"dir", "dir/self"}
    assert (entries["dir/self"].kind, entries["dir/self"].link_status) == ("junction", "in_scope")
    assert entries["dir/self"].symlink_target_rel == "."
    write_evidence("path_loop_001_junction.json", [e.to_json() for e in entries.values()])


# ---------------------------------------------------------------- limits (PATH-LIMIT-001)
@pytest.fixture(scope="module")
def sixty_thousand_files(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Path]:
    base = tmp_path_factory.mktemp("many")
    env = base / "env"
    (env / "d").mkdir(parents=True)
    flags = os.O_CREAT | os.O_WRONLY | os.O_EXCL
    for index in range(60_000):
        os.close(os.open(env / "d" / f"{index:05d}", flags))
    yield env
    shutil.rmtree(base, ignore_errors=True)


@pytest.mark.case("PATH-LIMIT-001")
def test_sixty_thousand_files_stop_at_max_files(
    sixty_thousand_files: Path, events: Any, write_evidence: EvidenceWriter
) -> None:
    scope = RootScope.from_settings([sixty_thousand_files])
    started = time.perf_counter()
    yielded: list[FileEntry] = []
    with pytest.raises(BoundaryError) as caught:
        yielded.extend(bounded_walk(SafePath.resolve(scope, ".")))
    seen = len(yielded)
    elapsed = time.perf_counter() - started
    error = caught.value
    assert error.code is ErrorCode.INPUT_TOO_LARGE
    assert "max_files=50000" in error.message
    assert "[limits] max_files" in error.message
    assert seen <= WalkLimits().max_files
    assert events.named("walk.limit")[0]["limit"] == "max_files"
    write_evidence(
        "path_limit_001_max_files.json",
        {"files": 60_000, "entries_yielded": seen, "elapsed_s": round(elapsed, 3), "error": error.to_payload()},
    )


def _allocated_bytes(path: Path) -> int:
    """Bytes the filesystem actually allocated for ``path`` (not its apparent size)."""
    if os.name == "nt":
        import ctypes

        high = ctypes.c_ulong(0)
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined,unused-ignore]
        kernel32.GetCompressedFileSizeW.restype = ctypes.c_ulong
        low = int(kernel32.GetCompressedFileSizeW(str(path), ctypes.byref(high)))
        return (high.value << 32) + low
    return int(getattr(os.stat(path), "st_blocks", 0)) * 512


def _make_sparse(path: Path, size: int) -> dict[str, object]:
    """Make ``path`` a ``size``-byte sparse file, or fail the test loudly with diagnostics.

    ``os.truncate`` is not used: on Windows it zero-fills, allocating gigabytes even with the
    sparse flag. The file is extended (seek to the end, write one byte) only after the sparse
    flag is confirmed, so a failed flag can never allocate real data; the allocation is checked
    again afterwards. ``fsutil`` is tried up to three times and every attempt is recorded.
    """
    path.write_bytes(b"")
    attempts: list[dict[str, object]] = []
    if os.name == "nt":
        for _ in range(3):
            done = subprocess.run(
                ["fsutil", "sparse", "setflag", str(path)], capture_output=True, check=False, timeout=60
            )
            flagged = bool(getattr(os.stat(path), "st_file_attributes", 0) & 0x200)  # FILE_ATTRIBUTE_SPARSE_FILE
            attempts.append(
                {
                    "returncode": done.returncode,
                    "stdout": done.stdout.decode("utf-8", "replace").strip()[:200],
                    "stderr": done.stderr.decode("utf-8", "replace").strip()[:200],
                    "sparse_flag": flagged,
                }
            )
            if flagged:
                break
        if not attempts[-1]["sparse_flag"]:
            path.unlink()
            pytest.fail(f"the sparse flag could not be set; nothing was extended: {attempts}")
    with path.open("r+b") as handle:
        handle.seek(size - 1)
        handle.write(bytes(1))
    allocated = _allocated_bytes(path)
    diagnostics = {"attempts": attempts, "size": os.stat(path).st_size, "allocated": allocated}
    if diagnostics["size"] != size or allocated >= 64 * 1024**2:
        path.unlink()
        pytest.fail(f"the file is not sparse (deleted at once): {diagnostics}")
    return diagnostics


@pytest.mark.case("PATH-LIMIT-001")
def test_sparse_five_gib_file_trips_max_total_bytes_without_being_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, write_evidence: EvidenceWriter
) -> None:
    _scope, top, env = _root(tmp_path)
    sparse = env / "big.bin"
    sparse_diagnostics = _make_sparse(sparse, 5 * 1024**3)

    def refuse(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("the walk must not open files")

    try:
        monkeypatch.setattr(builtins, "open", refuse)
        monkeypatch.setattr(os, "open", refuse)
        started = time.perf_counter()
        with pytest.raises(BoundaryError) as caught:
            _walk(top)
        elapsed = time.perf_counter() - started
        monkeypatch.undo()
        assert caught.value.code is ErrorCode.INPUT_TOO_LARGE
        assert "max_total_bytes" in caught.value.message
        write_evidence(
            "path_limit_001_sparse.json",
            {
                "size": 5 * 1024**3,
                "sparse": sparse_diagnostics,
                "elapsed_s": round(elapsed, 3),
                "error": caught.value.to_payload(),
            },
        )
    finally:
        monkeypatch.undo()
        sparse.unlink()


def test_depth_and_file_count_limits(tmp_path: Path) -> None:
    _scope, top, env = _root(tmp_path)
    deep = env
    for index in range(5):
        deep = deep / f"d{index}"
    deep.mkdir(parents=True)
    (env / "f.txt").write_text("12345", encoding="utf-8")
    assert len(_walk(top, WalkLimits(max_depth=6))) == 6
    with pytest.raises(BoundaryError, match="max_depth"):
        _walk(top, WalkLimits(max_depth=3))
    with pytest.raises(BoundaryError, match="max_files"):
        _walk(top, WalkLimits(max_files=2))
    with pytest.raises(BoundaryError, match="max_total_bytes"):
        _walk(top, WalkLimits(max_total_bytes=4))
    assert len(_walk(top, WalkLimits(max_total_bytes=5))) == 6


def test_cancel_and_bad_roots(tmp_path: Path) -> None:
    scope, top, env = _root(tmp_path)
    for index in range(1_100):
        (env / f"{index:04d}").write_bytes(b"")
    token = CancelToken()
    token.cancel("stop")
    with pytest.raises(BoundaryError) as caught:
        list(bounded_walk(top, cancel=token))
    assert caught.value.code is ErrorCode.AUDIT_CANCELLED
    with pytest.raises(BoundaryError) as caught:
        list(bounded_walk(SafePath.resolve(scope, "0000")))
    assert caught.value.code is ErrorCode.INVALID_ARGUMENT
    gone = SafePath.resolve(scope, "later", must_exist=False)
    with pytest.raises(BoundaryError) as caught:
        list(bounded_walk(gone))
    assert caught.value.code is ErrorCode.NOT_FOUND


def test_ten_thousand_files_walk_quickly(tmp_path: Path, write_evidence: EvidenceWriter) -> None:
    _scope, top, env = _root(tmp_path)
    for directory in range(10):
        sub = env / f"dir{directory}"
        sub.mkdir()
        for index in range(1_000):
            os.close(os.open(sub / f"{index:04d}", os.O_CREAT | os.O_WRONLY))
    started = time.perf_counter()
    count = sum(1 for _ in bounded_walk(top))
    elapsed = time.perf_counter() - started
    assert count == 10_010
    assert elapsed < 5.0, f"walking 10,000 files took {elapsed:.2f}s"
    write_evidence("walk_10000_files.json", {"entries": count, "elapsed_s": round(elapsed, 3)})


# ---------------------------------------------------------------- ordinary trees (PATH-OK-001)
HARBOR_FILES = {
    "task.toml": "version = '1.0'\n",
    "instruction.md": "Fix the inventory service.\n",
    "environment/Dockerfile": "FROM python:3.12-slim\n",
    "environment/app/main.py": "print('hi')\n",
    "environment/app/données/café.csv": "a,b\n1,2\n",
    "environment/app/日本語/読む.txt": "テキスト\n",
    "tests/test.sh": "#!/bin/sh\npytest -q\n",
    "tests/fixtures/expected.json": '{"ok": true}\n',
    "solution/solve.sh": "#!/bin/sh\necho done\n",
    "empty.txt": "",
}


def _harbor(env: Path) -> None:
    for rel, text in HARBOR_FILES.items():
        target = env / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(text.encode("utf-8"))


def _listing(entries: list[FileEntry]) -> list[dict[str, object]]:
    return sorted(
        ({"rel_path": e.rel_path, "kind": e.kind, "size": e.size} for e in entries), key=lambda d: str(d["rel_path"])
    )


@pytest.mark.case("PATH-OK-001")
def test_harbor_tree_matches_the_golden_listing(tmp_path: Path, events: Any, write_evidence: EvidenceWriter) -> None:
    _scope, top, env = _root(tmp_path)
    _harbor(env)
    entries = _walk(top)
    listing = _listing(entries)
    paths = [str(item["rel_path"]) for item in listing]
    assert len(paths) == len(set(paths)), "every entry is listed once"
    golden = json.loads(GOLDEN.read_text(encoding="utf-8"))
    assert listing == golden
    for rel, text in HARBOR_FILES.items():
        assert _by_path(entries)[rel].size == len(text.encode("utf-8"))
    assert not any(e.escape or e.denylisted for e in entries)
    assert not events.named("scope.violation")
    for rel in HARBOR_FILES:
        assert SafePath.resolve(top.scope, rel).rel_path == rel
    write_evidence("path_ok_001_listing.json", listing)


@pytest.mark.case("PATH-OK-001")
def test_in_root_relative_symlinks_are_listed_as_links(tmp_path: Path, fs_caps: Any) -> None:
    fs_caps.require_symlinks()
    scope, top, env = _root(tmp_path)
    _harbor(env)
    # OS separator: Windows cannot follow a relative link target that contains "/".
    (env / "tests" / "data").symlink_to(os.path.join("..", "environment", "app"), target_is_directory=True)
    (env / "readme.md").symlink_to("instruction.md")
    entries = _by_path(_walk(top))
    golden = {str(item["rel_path"]) for item in json.loads(GOLDEN.read_text(encoding="utf-8"))}
    assert set(entries) == golden | {"tests/data", "readme.md"}
    assert entries["tests/data"].symlink_target_rel == "environment/app"
    assert entries["readme.md"].symlink_target_rel == "instruction.md"
    assert not any(e.escape for e in entries.values())
    assert SafePath.resolve(scope, "readme.md").rel_path == "instruction.md"
    assert SafePath.resolve(scope, "tests/data/main.py").rel_path == "environment/app/main.py"


@pytest.mark.case("PATH-OK-001")
def test_in_root_junction_is_listed_as_a_link(tmp_path: Path, fs_caps: Any) -> None:
    """Windows analog of an in-root directory link: listed once, never traversed."""
    scope, top, env = _root(tmp_path)
    _harbor(env)
    fs_caps.make_junction(env / "environment" / "app", env / "tests" / "data")
    entries = _by_path(_walk(top))
    assert entries["tests/data"].kind == "junction"
    assert entries["tests/data"].symlink_target_rel == "environment/app"
    assert not any(rel.startswith("tests/data/") for rel in entries)
    assert SafePath.resolve(scope, "tests/data/main.py").rel_path == "environment/app/main.py"


# ---------------------------------------------------------------- hostile names (PATH-NAME-001)
CONTROL_NAMES = ["new" + chr(10) + "line.txt", "ansi" + chr(27) + "[31mred" + chr(27) + "[0m.txt"]
SHELL_NAME = "$(rm -rf ~)"


def _no_shell(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("no shell or subprocess may be started")

    for name in ("system", "popen"):
        monkeypatch.setattr(os, name, refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)


def _assert_escaped(text: str) -> None:
    for control in (chr(10), chr(13), chr(27)):
        assert control not in text


@pytest.mark.case("PATH-NAME-001")
def test_hostile_names_are_escaped_in_logs_and_json(events: Any, write_evidence: EvidenceWriter) -> None:
    """The escaping itself, on the control-character names (runs on every OS)."""
    for name in [*CONTROL_NAMES, SHELL_NAME]:
        shown = display(name)
        _assert_escaped(shown)
        emit(logging.WARNING, "walk.test_name", rel_path=shown)
        dumped = json.dumps(FileEntry(name, "file", 0, 0, False, None, False, False).to_json())
        _assert_escaped(dumped)
        assert json.loads(dumped)["rel_path"] == name, "JSON keeps the exact name"
    assert len(events.lines) == 3
    for line in events.lines:
        _assert_escaped(line)
    assert display(CONTROL_NAMES[0]) == "new" + chr(0x5C) + "u000aline.txt"
    write_evidence("path_name_001_escaping.json", {"log_lines": events.lines})


@pytest.mark.case("PATH-NAME-001")
def test_shell_metacharacter_name_walks_without_a_shell(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, events: Any
) -> None:
    _scope, top, env = _root(tmp_path)
    (env / SHELL_NAME).write_text("x", encoding="utf-8")
    (env / "home").mkdir()
    _no_shell(monkeypatch)
    entries = _walk(top)
    assert [e.rel_path for e in entries] == [SHELL_NAME, "home"]
    assert (env / "home").exists(), "nothing was executed"


@pytest.mark.case("PATH-NAME-001")
def test_control_character_names_on_disk_walk_and_stay_escaped(
    tmp_path: Path, fs_caps: Any, monkeypatch: pytest.MonkeyPatch, events: Any, write_evidence: EvidenceWriter
) -> None:
    fs_caps.require_posix("a file name with a newline or an escape character (NTFS rejects them)")
    _scope, top, env = _root(tmp_path)
    for name in CONTROL_NAMES:
        (env / name).write_text("x", encoding="utf-8")
    os.symlink(tmp_path, env / ("link" + chr(10) + "x"))
    _no_shell(monkeypatch)
    entries = _walk(top)
    assert {e.rel_path for e in entries} >= set(CONTROL_NAMES)
    for line in events.lines:
        _assert_escaped(line)
    dumped = json.dumps([e.to_json() for e in entries])
    _assert_escaped(dumped)
    write_evidence("path_name_001_walk.json", {"json": dumped, "log_lines": events.lines})


# ---------------------------------------------------------------- denylist (PATH-DENY-001)
DENIED = [
    ".env",
    "deploy/id_rsa",
    ".aws/credentials",
    ".aws",
    "home/.ssh/config",
    ".gnupg/pubring.kbx",
    ".kube/config",
    ".docker/config.json",
    ".netrc",
    ".pypirc",
    ".git-credentials",
    "certs/server.pem",
    "tls/private.KEY",
    "id_ed25519.pub",
    ".env.local",
    "config/prod.env",
    ".boundary/store.db",
    "a\\.ssh\\id",
    ".ENV",
]
ALLOWED = ["environment/app/main.py", "docker/config.json", "keys.py", "envoy.yaml", "id.txt", ".github/ci.yml", "."]


@pytest.mark.parametrize("rel", DENIED)
def test_credential_paths_are_denylisted(rel: str) -> None:
    assert is_denylisted(rel)


@pytest.mark.parametrize("rel", ALLOWED)
def test_ordinary_paths_are_not_denylisted(rel: str) -> None:
    assert not is_denylisted(rel)


@pytest.mark.case("PATH-DENY-001")
def test_walk_marks_credential_files_denylisted(tmp_path: Path, write_evidence: EvidenceWriter) -> None:
    _scope, top, env = _root(tmp_path)
    (env / ".env").write_text("API_KEY=sk-test-123\n", encoding="utf-8")
    (env / "deploy").mkdir()
    (env / "deploy" / "id_rsa").write_text("not a real key\n", encoding="utf-8")
    (env / ".aws").mkdir()
    (env / ".aws" / "credentials").write_text("[default]\n", encoding="utf-8")
    (env / "main.py").write_text("print(1)\n", encoding="utf-8")
    entries = _by_path(_walk(top))
    assert {rel for rel, e in entries.items() if e.denylisted} == {".env", "deploy/id_rsa", ".aws", ".aws/credentials"}
    assert not entries["main.py"].denylisted
    dumped = json.dumps([e.to_json() for e in entries.values()])
    assert "sk-test-123" not in dumped
    write_evidence("path_deny_001_walk.json", [e.to_json() for e in entries.values()])


def test_port_entry_mapping() -> None:
    for kind, expected in (
        ("file", "file"),
        ("dir", "dir"),
        ("symlink", "symlink"),
        ("junction", "symlink"),
        ("other", "file"),
    ):
        entry = FileEntry("x", kind, 3, 0, False, None, False, False)  # type: ignore[arg-type]
        assert entry.as_port_entry().kind == expected


# ---------------------------------------------------------------- fix round 1 (R-B2, R-B3, R-B4)
@pytest.mark.case("PATH-DENY-001")
@pytest.mark.parametrize(
    ("directory", "files"),
    [(".aws", ["credentials", "config"]), (".ssh", ["id_rsa", "known_hosts"]), ("home/.ssh", ["id_rsa"])],
)
def test_walk_started_inside_a_credential_directory_flags_every_entry(
    directory: str, files: list[str], tmp_path: Path
) -> None:
    """R-B2: the flag is judged on the root-relative path, so the walk's start does not matter."""
    scope, _top, env = _root(tmp_path)
    (env / directory / "sub").mkdir(parents=True)
    for name in files:
        (env / directory / name).write_text("not a real secret\n", encoding="utf-8")
    entries = _walk(SafePath.resolve(scope, directory))
    assert {e.rel_path for e in entries} == {*files, "sub"}
    assert all(e.denylisted for e in entries), [e.rel_path for e in entries if not e.denylisted]


@pytest.mark.case("PATH-LOOP-001")
def test_junction_loop_terminates_and_resolves_as_a_loop(
    tmp_path: Path, fs_caps: Any, write_evidence: EvidenceWriter
) -> None:
    """R-B3, Windows analog of ``a -> b``, ``b -> a``: a junction loop built through a temporary
    directory (a junction needs an existing target)."""
    scope, top, env = _root(tmp_path)
    (env / "b").mkdir()
    fs_caps.make_junction(env / "b", env / "a")
    (env / "b").rmdir()
    fs_caps.make_junction(env / "a", env / "b")
    entries = _by_path(_walk(top))
    assert set(entries) == {"a", "b"}
    assert [(entries[n].kind, entries[n].link_status) for n in ("a", "b")] == [("junction", "loop")] * 2
    with pytest.raises(BoundaryError) as caught:
        SafePath.resolve(scope, "a")
    assert caught.value.code is ErrorCode.INVALID_ARGUMENT
    assert "(symlink loop)" in caught.value.message
    write_evidence(
        "path_loop_001_junction_loop.json",
        {"walk": [e.to_json() for e in entries.values()], "resolve_a": caught.value.to_payload()},
    )


UNICODE_NAMES = ["caf" + chr(0xE9), "line" + chr(0x2028) + "sep", "bidi" + chr(0x202E) + "txt.exe"]


@pytest.mark.case("PATH-NAME-001")
def test_event_lines_stay_ascii_for_unicode_and_bidi_names(tmp_path: Path, fs_caps: Any, events: Any) -> None:
    """R-B4: every event line is ASCII, whatever characters a hostile name carries."""
    scope, top, env = _root(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    for name in UNICODE_NAMES:
        emit(logging.WARNING, "walk.test_name", rel_path=display(name), raw=name)
        with pytest.raises(BoundaryError):
            SafePath.resolve(scope, name + "/../../outside")
        fs_caps.make_junction(outside, env / name)
    _walk(top)
    assert len(events.named("walk.escape")) == len(UNICODE_NAMES)
    assert len(events.named("scope.violation")) == len(UNICODE_NAMES)
    assert events.lines
    for line in events.lines:
        assert line.isascii(), ascii(line)
        assert json.loads(line)["module"] == "BM-01"
