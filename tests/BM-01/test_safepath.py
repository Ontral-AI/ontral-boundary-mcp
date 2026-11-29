"""SafePath.resolve: ``..``, absolute-path and symlink escapes (PATH-ESCAPE-001) and properties."""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import SafePathRef
from ontral_boundary.workspace.safepath import MAX_PATH_CHARS, SafePath
from ontral_boundary.workspace.scope import RootScope

EvidenceWriter = Callable[[str, Any], None]
NUL = chr(0)


def _tree(base: Path) -> tuple[RootScope, Path]:
    """``base/work/env`` (approved) with ``sub/``, ``nested/`` and files; ``base/work/other`` outside."""
    env = base / "work" / "env"
    (env / "sub").mkdir(parents=True)
    (env / "nested").mkdir()
    (env / "sub" / "inner.txt").write_text("inner", encoding="utf-8")
    (env / "task.toml").write_text("x = 1\n", encoding="utf-8")
    other = base / "work" / "other"
    other.mkdir()
    (other / "file").write_text("outside", encoding="utf-8")
    (base / "work" / "secret.txt").write_text("outside secret", encoding="utf-8")
    return RootScope.from_settings([env]), env


def _violation(scope: RootScope, path: str, events: Any) -> BoundaryError:
    with pytest.raises(BoundaryError) as caught:
        SafePath.resolve(scope, path)
    error = caught.value
    assert error.code is ErrorCode.SCOPE_VIOLATION, error
    assert events.named("scope.violation"), "every violation logs a scope.violation event"
    return error


@pytest.mark.case("PATH-ESCAPE-001")
def test_dotdot_path_cannot_escape(tmp_path: Path, events: Any, write_evidence: EvidenceWriter) -> None:
    scope, _env = _tree(tmp_path)
    error = _violation(scope, "nested/../../secret.txt", events)
    assert "nested/../../secret.txt" in error.message
    assert "secret.txt" not in error.message.replace("nested/../../secret.txt", "")
    assert str(tmp_path) not in error.message, "the resolved target is never named"
    event = events.named("scope.violation")[0]
    assert event == {"requested": "nested/../../secret.txt", "root_count": 1, "reason": "outside every approved root"}
    write_evidence("path_escape_001_dotdot.json", {"requested": "nested/../../secret.txt", "error": error.to_payload()})


@pytest.mark.case("PATH-ESCAPE-001")
def test_absolute_path_outside_the_root_is_refused(tmp_path: Path, events: Any) -> None:
    scope, _env = _tree(tmp_path)
    outside = str(tmp_path / "work" / "other" / "file")
    error = _violation(scope, outside, events)
    assert error.code is ErrorCode.SCOPE_VIOLATION
    missing_outside = str(tmp_path / "work" / "other" / "absent")
    _violation(scope, missing_outside, events)  # refused before existence is checked


@pytest.mark.case("PATH-ESCAPE-001")
def test_escaping_symlink_is_refused_and_in_root_link_resolves(
    tmp_path: Path, fs_caps: Any, events: Any, write_evidence: EvidenceWriter
) -> None:
    fs_caps.require_symlinks()
    scope, env = _tree(tmp_path)
    etc = Path("/etc") if os.name != "nt" else tmp_path / "work" / "other"
    (env / "link").symlink_to(etc, target_is_directory=True)
    # OS separator: Windows cannot follow a relative link target that contains "/".
    (env / "ok").symlink_to(os.path.join(".", "sub"), target_is_directory=True)
    error = _violation(scope, "link", events)
    assert str(etc) not in error.message
    _violation(scope, "link/passwd", events)
    ok = SafePath.resolve(scope, "ok")
    assert ok.path == (env / "sub").resolve()
    assert SafePath.resolve(scope, "ok/inner.txt").rel_path == "sub/inner.txt"
    write_evidence(
        "path_escape_001_symlinks.json",
        {"link": error.to_payload(), "ok": {"requested": "ok", "rel_path": ok.rel_path}},
    )


def test_inside_paths_resolve_relative_and_absolute(tmp_path: Path) -> None:
    scope, env = _tree(tmp_path)
    # POSIX resolves "x/.." through x, so x must exist (Windows drops "x/.." lexically).
    (env / "sub" / "x").mkdir()
    by_relative = SafePath.resolve(scope, "sub/inner.txt")
    by_absolute = SafePath.resolve(scope, str(env / "sub" / "x" / ".." / "inner.txt"))
    assert by_relative == by_absolute
    assert by_relative.path == Path(os.path.realpath(env / "sub" / "inner.txt"))
    assert by_relative.root == scope.roots[0]
    assert by_relative.rel_path == "sub/inner.txt"
    assert SafePath.resolve(scope, ".").rel_path == "."
    assert isinstance(by_relative, SafePathRef)
    assert by_relative.requested == "sub/inner.txt"


def test_join_keeps_every_check(tmp_path: Path, events: Any) -> None:
    scope, _env = _tree(tmp_path)
    sub = SafePath.resolve(scope, "sub")
    assert sub.join("inner.txt").rel_path == "sub/inner.txt"
    with pytest.raises(BoundaryError) as caught:
        sub.join("../../secret.txt")
    assert caught.value.code is ErrorCode.SCOPE_VIOLATION
    assert "../../secret.txt" in caught.value.message
    with pytest.raises(BoundaryError) as caught:
        sub.join("")
    assert caught.value.code is ErrorCode.INVALID_ARGUMENT


def test_missing_paths(tmp_path: Path) -> None:
    scope, env = _tree(tmp_path)
    with pytest.raises(BoundaryError) as caught:
        SafePath.resolve(scope, "sub/absent.txt")
    assert caught.value.code is ErrorCode.NOT_FOUND
    planned = SafePath.resolve(scope, "sub/absent.txt", must_exist=False)
    assert planned.path == Path(os.path.realpath(env / "sub")) / "absent.txt"


@pytest.mark.parametrize(
    ("text", "fragment"),
    [("", "non-empty"), ("a" + NUL + "b", "NUL"), ("a" * (MAX_PATH_CHARS + 1), "at most")],
    ids=["empty", "nul", "too-long"],
)
def test_malformed_strings_are_invalid_arguments(text: str, fragment: str, tmp_path: Path) -> None:
    scope, _env = _tree(tmp_path)
    with pytest.raises(BoundaryError) as caught:
        SafePath.resolve(scope, text)
    assert caught.value.code is ErrorCode.INVALID_ARGUMENT
    assert fragment in caught.value.message


def test_non_string_is_an_invalid_argument(tmp_path: Path) -> None:
    scope, _env = _tree(tmp_path)
    with pytest.raises(BoundaryError) as caught:
        SafePath.resolve(scope, b"sub")  # type: ignore[arg-type]
    assert caught.value.code is ErrorCode.INVALID_ARGUMENT


def test_second_root_is_honored(tmp_path: Path) -> None:
    scope, _env = _tree(tmp_path)
    two = RootScope.from_settings([*scope.roots, tmp_path / "work" / "other"])
    resolved = SafePath.resolve(two, str(tmp_path / "work" / "other" / "file"))
    assert resolved.root == two.roots[1]
    assert resolved.rel_path == "file"


SEGMENTS = st.sampled_from(["sub", "nested", "inner.txt", "task.toml", "..", ".", "", "absent", "other", "work"])


@settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(parts=st.lists(SEGMENTS, min_size=1, max_size=8), absolute=st.booleans(), must_exist=st.booleans())
def test_resolution_never_leaves_the_root(parts: list[str], absolute: bool, must_exist: bool, tmp_path: Path) -> None:
    """Property: on a tree without links, the result is the lexical path when it is inside the
    root and exists, SCOPE_VIOLATION whenever the lexical path is outside, never anything else."""
    base = tmp_path / "prop"
    if not base.exists():
        _tree(base)
    scope = RootScope.from_settings([base / "work" / "env"])
    root = str(scope.roots[0])
    text = "/".join(parts) or "."
    if absolute:
        text = os.path.join(root, text)
    model = os.path.normpath(text if os.path.isabs(text) else os.path.join(root, text))
    inside = model == root or model.startswith(root + os.sep)
    outcome = _attempt(scope, text, must_exist)
    if isinstance(outcome, BoundaryError):
        expected = ErrorCode.NOT_FOUND if inside else ErrorCode.SCOPE_VIOLATION
        assert outcome.code is expected, (text, outcome)
        assert inside is False or must_exist
    else:
        assert inside, f"{text!r} resolved outside the root"
        assert str(outcome.path) == model
        assert scope.contains(str(outcome.path))


def _attempt(scope: RootScope, text: str, must_exist: bool) -> SafePath | BoundaryError:
    try:
        return SafePath.resolve(scope, text, must_exist=must_exist)
    except BoundaryError as error:
        return error
