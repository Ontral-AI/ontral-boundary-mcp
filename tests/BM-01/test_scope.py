"""RootScope construction, broad-root refusal (PATH-BROAD-001) and user-config loading."""

from __future__ import annotations

import os
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from bm01_children import child_python

from ontral_boundary.contracts.engine import RootScopeRef
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.records import LimitsConfig
from ontral_boundary.workspace.scope import (
    EXIT_USAGE_ERROR,
    BroadRootError,
    Mount,
    RootScope,
    WalkLimits,
    load_user_config,
    scope_from_config,
    walk_limits_from_config,
)

EvidenceWriter = Callable[[str, Any], None]
SRC = Path(__file__).resolve().parents[2] / "src"


def _filesystem_root() -> str:
    return os.path.abspath(os.sep)


BROAD = {
    "home": "~",
    "filesystem-root": os.sep,
    "drive-or-filesystem-root": _filesystem_root(),
    "parent-of-home": str(Path.home().parent),
}


@pytest.mark.case("PATH-BROAD-001")
@pytest.mark.parametrize("name", sorted(BROAD))
def test_broad_roots_are_refused_with_a_message_explaining_the_flag(name: str, events: Any) -> None:
    with pytest.raises(BroadRootError) as caught:
        RootScope.from_settings([BROAD[name]])
    error = caught.value
    assert error.code is ErrorCode.INVALID_ARGUMENT
    assert error.exit_code == EXIT_USAGE_ERROR == 2
    assert "--allow-broad-root" in error.message
    assert not events.named("scope.broad_root_allowed")


@pytest.mark.case("PATH-BROAD-001")
@pytest.mark.parametrize("name", sorted(BROAD))
def test_allow_broad_root_creates_the_scope_and_logs_a_warning(name: str, events: Any) -> None:
    scope = RootScope.from_settings([BROAD[name]], allow_broad=True)
    assert len(scope.roots) == 1
    assert scope.allow_broad
    warnings = events.named("scope.broad_root_allowed")
    assert len(warnings) == 1
    assert warnings[0]["reason"]
    assert all(r.levelname == "WARNING" for r in events.records)


@pytest.mark.case("PATH-BROAD-001")
def test_user_config_can_approve_a_broad_root(events: Any, tmp_path: Path) -> None:
    config = load_config_text("schema_version = 'boundary.config.v1'\n[scope]\nallow_broad_root = true\n", tmp_path)
    scope = scope_from_config(["~"], config)
    assert scope.allow_broad
    assert events.named("scope.broad_root_allowed")
    with pytest.raises(BroadRootError):
        scope_from_config(["~"], None)


@pytest.mark.case("PATH-BROAD-001")
@pytest.mark.parametrize(("flag", "expected_exit"), [(False, 2), (True, 0)])
def test_startup_process_exit_code_and_message(
    flag: bool, expected_exit: int, tmp_path: Path, write_evidence: EvidenceWriter
) -> None:
    """A real process start with ``--root ~``: refused with exit 2 unless the flag is given."""
    script = (
        "import logging, sys\n"
        "logging.basicConfig(level=logging.WARNING, stream=sys.stderr, format='%(levelname)s %(message)s')\n"
        "from ontral_boundary.workspace.scope import BroadRootError, RootScope\n"
        "try:\n"
        "    RootScope.from_settings(['~'], allow_broad=sys.argv[1] == '--allow-broad-root')\n"
        "except BroadRootError as error:\n"
        "    print(error.message, file=sys.stderr)\n"
        "    sys.exit(error.exit_code)\n"
    )
    argv = [*child_python("-I"), "-c", script, "--allow-broad-root" if flag else "--no-flag"]
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    env["PYTHONPATH"] = str(SRC)
    done = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False, env=env, cwd=tmp_path)
    assert done.returncode == expected_exit, done.stderr
    if flag:
        assert "WARNING" in done.stderr
        assert "scope.broad_root_allowed" in done.stderr
    else:
        assert "--allow-broad-root" in done.stderr
    write_evidence(
        f"path_broad_001_startup_{'with' if flag else 'without'}_flag.json",
        {"argv_root": "~", "allow_broad_root": flag, "exit_code": done.returncode, "stderr": done.stderr},
    )


def load_config_text(text: str, directory: Path) -> Any:
    path = directory / "config.toml"
    path.write_text(text, encoding="utf-8")
    return load_user_config(path)


def test_ordinary_root_is_accepted_and_resolved(tmp_path: Path, events: Any) -> None:
    env = tmp_path / "env"
    env.mkdir()
    scope = RootScope.from_settings([str(env), env / "." / "..", str(env)], allow_broad=False)
    assert scope.roots == (Path(os.path.realpath(env)), Path(os.path.realpath(tmp_path)))
    assert scope.state_dir == scope.roots[0] / ".boundary"
    assert scope.state_tmp == scope.state_dir / "tmp"
    assert isinstance(scope, RootScopeRef)
    assert not events.records
    assert scope.contains(os.path.realpath(env / "x"))
    assert scope.root_for(os.path.realpath(env / "x")) == scope.roots[0]
    assert scope.describe()["roots"] == [str(r) for r in scope.roots]


def test_roots_are_frozen(tmp_path: Path) -> None:
    scope = RootScope.from_settings([tmp_path])
    with pytest.raises(AttributeError):
        scope.roots = (Path("/"),)  # type: ignore[misc]


@pytest.mark.parametrize(
    ("roots", "fragment"),
    [
        ([], "at least one"),
        (["missing-dir-for-bm01"], "does not exist"),
        (["a\x00b"], "NUL"),
    ],
)
def test_invalid_roots_are_rejected(
    roots: list[str], fragment: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    with pytest.raises(BoundaryError) as caught:
        RootScope.from_settings(roots)
    assert caught.value.code is ErrorCode.INVALID_ARGUMENT
    assert fragment in caught.value.message


def test_a_file_or_too_many_roots_are_rejected(tmp_path: Path) -> None:
    file = tmp_path / "file"
    file.write_text("x", encoding="utf-8")
    with pytest.raises(BoundaryError, match="not a directory"):
        RootScope.from_settings([file])
    with pytest.raises(BoundaryError, match="at most 64"):
        RootScope.from_settings([tmp_path] * 65)


def test_mounts_are_resolved_and_validated(tmp_path: Path) -> None:
    data = tmp_path / "data"
    data.mkdir()
    scope = RootScope.from_settings([tmp_path], [Mount(data, "/data/./in")])
    assert scope.mounts == (Mount(Path(os.path.realpath(data)), "/data/in", True),)
    with pytest.raises(BoundaryError, match="must be absolute"):
        RootScope.from_settings([tmp_path], [Mount(data, "relative")])
    with pytest.raises(BoundaryError, match="must be absolute"):
        RootScope.from_settings([tmp_path], [Mount(data, "/a/../etc")])
    with pytest.raises(BroadRootError):
        RootScope.from_settings([tmp_path], [Mount(Path("~"), "/home")])


def test_state_dir_can_be_set(tmp_path: Path) -> None:
    scope = RootScope.from_settings([tmp_path], state_dir=tmp_path / "state")
    assert scope.state_dir == Path(os.path.realpath(tmp_path / "state"))


def test_user_config_roots_and_limits(tmp_path: Path) -> None:
    extra = tmp_path / "extra"
    extra.mkdir()
    main = tmp_path / "main"
    main.mkdir()
    text = (
        "schema_version = 'boundary.config.v1'\n"
        f"[scope]\nextra_roots = [{str(extra)!r}]\n"
        "[limits]\nmax_files = 10\nmax_depth = 3\n"
    )
    config = load_config_text(text, tmp_path)
    scope = scope_from_config([main], config)
    assert scope.roots == (Path(os.path.realpath(main)), Path(os.path.realpath(extra)))
    limits = walk_limits_from_config(config)
    assert limits == WalkLimits(max_files=10, max_depth=3)
    assert walk_limits_from_config(None) == WalkLimits()
    assert WalkLimits.from_config(LimitsConfig(max_total_bytes=5, max_file_bytes_parsed=7)) == WalkLimits(
        max_total_bytes=5, max_file_bytes_parsed=7
    )
    with pytest.raises(ValueError, match="max_files"):
        WalkLimits(max_files=0)


@pytest.mark.parametrize(
    ("text", "code"),
    [
        (
            "schema_version = 'boundary.config.v1'\n[scope]\nextra_roots = 'x'\nunknown = 1\n",
            ErrorCode.INVALID_ARGUMENT,
        ),
        ("not toml = = =", ErrorCode.INVALID_ARGUMENT),
        ("x = '" + "a" * (1024 * 1024) + "'\n", ErrorCode.INPUT_TOO_LARGE),
    ],
    ids=["unknown-key", "bad-toml", "too-large"],
)
def test_bad_user_config_is_rejected(text: str, code: ErrorCode, tmp_path: Path) -> None:
    with pytest.raises(BoundaryError) as caught:
        load_config_text(text, tmp_path)
    assert caught.value.code is code


def test_missing_user_config_is_none(tmp_path: Path) -> None:
    assert load_user_config(tmp_path / "absent.toml") is None
