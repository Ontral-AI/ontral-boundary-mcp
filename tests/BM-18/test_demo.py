"""REL-DEMO-001: the README demo transcript is reproduced on a clean machine with Docker.

The DOCKER test follows the README steps exactly (``boundary inspect`` and ``boundary audit
examples/reservation-lab --mode standard`` in a fresh project holding a copy of the lab) with
isolated ``--root``, ``--state-dir`` and ``--config-dir``. It then compares the output with the
README transcript structurally: the same property verdicts, the same finding categories with
their evidence levels, the same overall verdict and the same exit code. Finding and audit IDs,
paths and timings differ by design; timings are recorded with the date and version.

It runs only where BM-05's DOCKER guard authorizes Docker (``BOUNDARY_BM05_DOCKER_AUTHORIZED=1``,
set by CI's hosted docker job on clean Linux); elsewhere it is NOT_RUN. The parser tests are FIXTURE.
"""

from __future__ import annotations

import importlib
import json
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
BM05 = REPO / "tests" / "BM-05"
if str(BM05) not in sys.path:  # BM-05's DOCKER authorization guard (read, never edited)
    sys.path.append(str(BM05))

AUDIT_CMD = "$ boundary audit examples/reservation-lab --mode standard"
README_EXIT = 3
_PROPERTY = re.compile(r"^\s+\S\s+([A-Z][A-Z_]+)\s+([A-Z][A-Z_]+)\s*$")
_FINDING = re.compile(r"^\s+fnd_\w+\s+([A-Z][A-Z_]+)\s+([A-Z][A-Z_]+)\b")
_OVERALL = re.compile(r"^Overall:\s+(\S+)")


@dataclass
class Transcript:
    """The structure of one ``boundary audit`` text output."""

    status: str = ""
    properties: dict[str, str] = field(default_factory=dict)
    findings: set[tuple[str, str]] = field(default_factory=set)
    overall: str = ""


def parse(text: str) -> Transcript:
    """Property verdicts, finding (category, level) pairs and the overall verdict of an audit output."""
    out = Transcript()
    for line in text.splitlines():
        if line.startswith("Audit aud_"):
            out.status = line.rsplit(":", 1)[-1].strip()
        elif (m := _FINDING.match(line)) is not None:
            out.findings.add((m.group(1), m.group(2)))
        elif (m := _PROPERTY.match(line)) is not None:
            out.properties[m.group(1)] = m.group(2)
        elif (m := _OVERALL.match(line)) is not None:
            out.overall = m.group(1)
    return out


def readme_transcript(readme: Path = REPO / "README.md") -> Transcript:
    """The audit transcript block quoted in README.md."""
    text = readme.read_text(encoding="utf-8")
    start = text.index(AUDIT_CMD) + len(AUDIT_CMD)
    return parse(text[start : text.index("```", start)])


def differences(expected: Transcript, actual: Transcript) -> list[str]:
    problems: list[str] = []
    if actual.status != expected.status:
        problems.append(f"audit status {actual.status!r}, README {expected.status!r}")
    if actual.properties != expected.properties:
        problems.append(f"property verdicts {actual.properties}, README {expected.properties}")
    if actual.findings != expected.findings:
        problems.append(f"finding categories {sorted(actual.findings)}, README {sorted(expected.findings)}")
    if actual.overall != expected.overall:
        problems.append(f"overall {actual.overall!r}, README {expected.overall!r}")
    return problems


def test_readme_transcript_is_structurally_parseable() -> None:
    """FIXTURE check of the README block only; it never binds REL-DEMO-001 (a DOCKER case)."""
    quoted = readme_transcript()
    assert quoted.status == "COMPLETED"
    assert len(quoted.properties) == 9
    assert {c for c, _ in quoted.findings} == {"REWARD_WITHOUT_TASK", "CROSS_RUN_STATE", "HIDDEN_STATE_EXPOSURE"}
    assert quoted.overall


def test_a_different_verdict_is_reported() -> None:
    quoted = readme_transcript()
    changed = Transcript(
        quoted.status, {**quoted.properties, "DETERMINISM": "FAIL"}, set(quoted.findings), quoted.overall
    )
    assert any("property verdicts" in p for p in differences(quoted, changed))
    fewer = Transcript(quoted.status, dict(quoted.properties), set(list(quoted.findings)[1:]), quoted.overall)
    assert any("finding categories" in p for p in differences(quoted, fewer))
    assert differences(quoted, quoted) == []


def _boundary(args: list[str], cwd: Path, scratch: Path, timeout: int) -> tuple[int, str, float]:
    flags = ["--root", ".", "--state-dir", str(scratch / "state"), "--config-dir", str(scratch / "cfg")]
    code = "from ontral_boundary.cli.main import main; main()"
    started = time.monotonic()
    proc = subprocess.run(
        [sys.executable, "-c", code, *args, *flags],
        cwd=cwd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=timeout,
        check=False,
    )
    return proc.returncode, proc.stdout, round(time.monotonic() - started, 1)


@pytest.mark.docker
@pytest.mark.timeout(3000)
@pytest.mark.case("REL-DEMO-001")
def test_readme_demo_reproduces_on_a_clean_machine(tmp_path: Path, evidence_dir: Path | None) -> None:
    guard: Callable[[], str | None] = importlib.import_module("bm05_guard").docker_authorisation
    reason = guard()
    if reason is not None:
        pytest.skip(reason)
    proj = tmp_path / "proj"
    shutil.copytree(REPO / "examples" / "reservation-lab", proj / "examples" / "reservation-lab")
    for sub in ("state", "cfg"):
        (tmp_path / sub).mkdir()
    inspect_code, _, inspect_s = _boundary(["inspect", "examples/reservation-lab"], proj, tmp_path, 300)
    audit_code, audit_out, audit_s = _boundary(
        ["audit", "examples/reservation-lab", "--mode", "standard"], proj, tmp_path, 2700
    )
    from ontral_boundary import __version__

    record = {
        "case": "REL-DEMO-001",
        "date": datetime.now(UTC).isoformat(timespec="seconds"),
        "boundary_version": __version__,
        "platform": sys.platform,
        "inspect_exit": inspect_code,
        "inspect_s": inspect_s,
        "audit_exit": audit_code,
        "audit_s": audit_s,
        "audit_output": audit_out[-6000:],
    }
    if evidence_dir is not None:
        (evidence_dir / "REL-DEMO-001.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
    assert inspect_code == 0
    assert audit_code == README_EXIT, audit_out[-3000:]
    assert differences(readme_transcript(), parse(audit_out)) == [], audit_out[-3000:]
