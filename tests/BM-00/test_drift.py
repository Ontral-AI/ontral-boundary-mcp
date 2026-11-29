"""CONTRACT-DRIFT-001: changing a model without regenerating schemas fails the drift check."""

from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from bm00_children import child_python
from pydantic import BaseModel, create_model

from ontral_boundary.contracts._base import ShortStr
from ontral_boundary.contracts.records import Finding
from ontral_boundary.contracts.schemagen import PUBLIC_SCHEMAS, generate_all

REPO = Path(__file__).resolve().parents[2]
TOOL = REPO / "tools" / "check_schema_drift.py"


def _load_tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_schema_drift_under_test", TOOL)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _scratch_copy(tmp_path: Path) -> Path:
    root = tmp_path / "scratch"
    for part in ("src", "schemas", "tools"):
        shutil.copytree(REPO / part, root / part, ignore=shutil.ignore_patterns("__pycache__"))
    return root


def _run_tool(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME")}
    env["PYTHONPATH"] = str(root / "src")
    return subprocess.run(
        [*child_python(), str(root / "tools" / "check_schema_drift.py"), *args],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
        check=False,
    )


@pytest.mark.case("CONTRACT-DRIFT-001")
def test_added_optional_field_on_finding_is_reported_in_process() -> None:
    tool = _load_tool()
    scratch_finding = create_model(
        "Finding", __base__=Finding, scratch_note=(ShortStr | None, None), __module__=Finding.__module__
    )
    registry: dict[str, type[BaseModel]] = {**PUBLIC_SCHEMAS, "finding.schema.json": scratch_finding}
    findings = tool.check(REPO / "schemas", generate_all(public=registry))
    assert findings, "drift was not detected"
    assert all(f.startswith("schemas/finding.schema.json") for f in findings)
    assert any("field 'scratch_note'" in f for f in findings)


@pytest.mark.case("CONTRACT-DRIFT-001")
def test_scratch_branch_edit_to_finding_fails_the_cli(tmp_path: Path, write_evidence: Any) -> None:
    root = _scratch_copy(tmp_path)
    control = _run_tool(root)
    assert control.returncode == 0, control.stderr

    records_py = root / "src" / "ontral_boundary" / "contracts" / "records.py"
    text = records_py.read_text(encoding="utf-8")
    anchor = "    related_findings: tuple[FindingId, ...] = Field(default=(), max_length=100)\n"
    assert text.count(anchor) == 1
    records_py.write_text(
        text.replace(anchor, anchor + "    scratch_note: ShortStr | None = None\n"), encoding="utf-8", newline="\n"
    )
    result = _run_tool(root)
    write_evidence(
        "drift_scratch_branch.txt",
        f"control exit={control.returncode}\n{control.stdout}\nmutated exit={result.returncode}\n{result.stderr}",
    )
    assert result.returncode == 1
    assert "schemas/finding.schema.json" in result.stderr
    assert "field 'scratch_note'" in result.stderr


def test_detects_removed_fields_changed_constraints_and_stray_files(tmp_path: Path) -> None:
    tool = _load_tool()
    schemas = tmp_path / "schemas"
    shutil.copytree(REPO / "schemas", schemas)
    finding = schemas / "finding.schema.json"
    text = finding.read_text(encoding="utf-8")
    finding.write_text(text.replace('"maxLength": 280', '"maxLength": 281', 1), encoding="utf-8", newline="\n")
    (schemas / "stray.schema.json").write_text("{}\n", encoding="utf-8")
    (schemas / "boundary_diff.schema.json").unlink()
    receipt = schemas / "execution_receipt.schema.json"
    receipt.write_bytes(receipt.read_bytes().replace(b"\n", b"\r\n"))
    findings = tool.check(schemas, generate_all())
    joined = "\n".join(findings)
    assert "schemas/finding.schema.json: value at" in joined
    assert "schemas/stray.schema.json: committed but no pydantic model generates it" in joined
    assert "schemas/boundary_diff.schema.json: missing" in joined
    assert "schemas/execution_receipt.schema.json: formatting or line endings differ" in joined


def test_write_mode_regenerates_into_a_target_directory(tmp_path: Path) -> None:
    tool = _load_tool()
    target = tmp_path / "schemas"
    target.mkdir()
    changed = tool.write(target, generate_all())
    assert changed
    assert tool.check(target, generate_all()) == []
