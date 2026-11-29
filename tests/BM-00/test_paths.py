"""``contracts.paths`` pins the container path identity BM-10 defined first (OCR-BM11-11).

The expected values are a fixed table, BM-10's semantics as of the move. The test does not import
BM-10: BM-00 tests depend on no downstream module, and the table stays meaningful after BM-10 adopts
``contracts.paths`` (OCR-BM00-18).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from ontral_boundary.contracts.paths import MAX_PATH_CHARS, clean_path, within

CLEAN_PATH_TABLE: list[tuple[str, str | None]] = [
    ("", None),
    ("/", "/"),
    ("//", "/"),
    ("///x", "/x"),
    ("//x/y", "/x/y"),
    ("/a/b/", "/a/b"),
    ("/a/./b", "/a/b"),
    ("/a//b", "/a/b"),
    ("/a/../b", None),
    ("/..", None),
    ("/a/..", None),
    ("relative/path", None),
    ("relative", None),
    ("./x", None),
    ("~/x", None),
    ("/a\\b", None),
    ("/a\nb", None),
    ("/a\tb", None),
    ("/a\x00b", None),
    ("/a\x7fb", None),
    ("/srv", "/srv"),
    ("/var/spool/", "/var/spool"),
    ("/logs/verifier/reward.txt", "/logs/verifier/reward.txt"),
    ("/a b/c", "/a b/c"),
    ("/é/ü", "/é/ü"),
    ("/" + "a" * (MAX_PATH_CHARS - 1), "/" + "a" * (MAX_PATH_CHARS - 1)),
    ("/" + "a" * MAX_PATH_CHARS, None),
]

WITHIN_PREFIXES = ["/", "/a", "/a/", "/srv", "/a/b", ""]
WITHIN_PATHS = ["/", "/a", "/a/b", "/ab", "/srv/x", "/srvx", "", "a"]
WITHIN_TRUE = {
    ("/", "/"),
    ("/", ""),
    ("/a", "/"),
    ("/a", "/a"),
    ("/a", ""),
    ("/a/b", "/"),
    ("/a/b", "/a"),
    ("/a/b", "/a/"),
    ("/a/b", "/a/b"),
    ("/a/b", ""),
    ("/ab", "/"),
    ("/ab", ""),
    ("/srv/x", "/"),
    ("/srv/x", "/srv"),
    ("/srv/x", ""),
    ("/srvx", "/"),
    ("/srvx", ""),
    ("", "/"),
    ("", ""),
    ("a", "/"),
}
"""Every ``(path, prefix)`` pair of the grid above for which ``within`` is True; all others are False."""


def test_the_bound_is_fixed() -> None:
    assert MAX_PATH_CHARS == 1024


@pytest.mark.parametrize(("path", "expected"), CLEAN_PATH_TABLE)
def test_clean_path(path: str, expected: str | None) -> None:
    assert clean_path(path) == expected


@pytest.mark.parametrize("prefix", WITHIN_PREFIXES)
@pytest.mark.parametrize("path", WITHIN_PATHS)
def test_within(path: str, prefix: str) -> None:
    assert within(path, prefix) is ((path, prefix) in WITHIN_TRUE)


def test_the_module_depends_on_no_downstream_module() -> None:
    source = (Path(__file__).resolve().parents[2] / "src" / "ontral_boundary" / "contracts" / "paths.py").read_text(
        encoding="utf-8"
    )
    assert "from ontral_boundary" not in source
    assert "import ontral_boundary" not in source
