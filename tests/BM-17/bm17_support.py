"""Paths and static helpers shared by the BM-17 tests (imported by name; see conftest.py)."""

from __future__ import annotations

import hashlib
import os
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from ontral_boundary.adapters.harbor import HarborAdapter
from ontral_boundary.adapters.harbor.description import HarborDescription
from ontral_boundary.workspace.safepath import SafePath
from ontral_boundary.workspace.scope import RootScope
from ontral_boundary.workspace.walk import bounded_walk

REPO = Path(__file__).resolve().parents[2]
EXAMPLES = REPO / "examples"
LAB = EXAMPLES / "reservation-lab"
REPAIRED = EXAMPLES / "reservation-lab-repaired"
PATCHES = EXAMPLES / "patches"
SUITE = REPO / "benchmarks" / "integrity-v0"
PACK_EXAMPLES = REPO / "docs" / "pack" / "examples"
SCHEMAS = REPO / "schemas"
SERVED_PIN = "python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b"
"""The one approved base: the registry-served ``python:3.12-slim`` index that CI's docker-tests job pulls."""
SERVED_PIN_PROVENANCE = (
    "ci/rv01/images.lock.json python:3.12-slim index (CI branches); registry-verified by the lead (index HTTP 200, "
    "linux/amd64 manifest sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177 HTTP 200); "
    "pulled by hosted run 44758603748; CI's docker-tests job pulls the lab Dockerfile's FROM, which is this pin"
)
STALE_PACK_PIN = "python:3.12-slim@sha256:558bb81cf74f2d2d82ca9f2722c5f930d4357db703cc293574c77ac1d3198a61"
"""The build pack's pin, which the registry does not serve (run 44758603748: manifest unknown); OCR-BM17-3."""

EvidenceWriter = Callable[[str, Any], None]


def describe(task_dir: Path) -> HarborDescription:
    """BM-04's static description of ``task_dir`` (no execution), in a scope approving its parent."""
    root = SafePath.resolve(RootScope.from_settings([task_dir.parent]), task_dir.name)
    return HarborAdapter().describe(root, [entry.as_port_entry() for entry in bounded_walk(root)])


def detect_layout(task_dir: Path) -> str | None:
    """``"task"`` when BM-04 detects a Harbor task at ``task_dir``."""
    root = SafePath.resolve(RootScope.from_settings([task_dir.parent]), task_dir.name)
    found = HarborAdapter().detect(root)
    return found.layout if found.detected else None


def text_files(top: Path) -> list[Path]:
    """Every regular file under ``top``, sorted."""
    return sorted(p for p in top.rglob("*") if p.is_file())


# --------------------------------------------------------------------------------------------
# A process-wide audit hook that records ``open`` events while a recording is active.
# Audit hooks cannot be removed, so the hook is installed once and does nothing otherwise.
# --------------------------------------------------------------------------------------------
_RECORDING: list[list[str]] = []


def _audit(event: str, args: tuple[Any, ...]) -> None:
    if _RECORDING and event == "open" and args and isinstance(args[0], (str, bytes, os.PathLike)):
        _RECORDING[-1].append(os.fsdecode(args[0]))


sys.addaudithook(_audit)


class OpenLog:
    """Context manager collecting every path opened inside it (``open`` audit events)."""

    def __enter__(self) -> list[str]:
        self.paths: list[str] = []
        _RECORDING.append(self.paths)
        return self.paths

    def __exit__(self, *exc: object) -> None:
        _RECORDING.remove(self.paths)


def under(path: str, root: Path) -> bool:
    """True when ``path`` lies inside ``root``."""
    try:
        return Path(path).resolve().is_relative_to(root.resolve())
    except (OSError, ValueError):
        return False


def write_suite(root: Path, labels: Mapping[str, str]) -> Path:
    """A minimal on-disk suite: one placeholder environment per case plus the given label JSON texts."""
    (root / "labels").mkdir(parents=True)
    lines = [
        'schema_version = "boundary.suite.v0"',
        'suite = "synthetic"',
        'labels_manifest = "labels/labels.sha256"',
        "",
    ]
    manifest = []
    for case_id, text in sorted(labels.items()):
        env = root / "envs" / case_id
        env.mkdir(parents=True)
        (env / "placeholder.txt").write_text(f"placeholder environment {case_id}\n", encoding="utf-8")
        data = text.encode("utf-8")
        (root / "labels" / f"{case_id}.json").write_bytes(data)
        manifest.append(f"{hashlib.sha256(data).hexdigest()}  {case_id}.json\n")
        lines += [
            "[[cases]]",
            f'case_id = "{case_id}"',
            f'environment = "envs/{case_id}"',
            f'label = "labels/{case_id}.json"',
            "",
        ]
    (root / "labels" / "labels.sha256").write_text("".join(manifest), encoding="ascii")
    (root / "suite.toml").write_text("\n".join(lines), encoding="utf-8")
    return root
