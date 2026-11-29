"""The Python API mirrors the engine with typed BM-00 records and catalogued errors (API-001)."""

from __future__ import annotations

import inspect as pyinspect
from pathlib import Path
from typing import get_type_hints

import pytest
from bm15_env import Layout, write_evidence

from ontral_boundary.api import Boundary
from ontral_boundary.contracts import engine as contracts_engine
from ontral_boundary.contracts import records as contracts_records
from ontral_boundary.contracts.engine import (
    CancelResult,
    ConfirmResult,
    EvidenceBuildResult,
    GetResult,
    InspectResult,
    SpecDraftResult,
    SpecValidateResult,
    VerifyResult,
)
from ontral_boundary.contracts.enums import AuditStatus
from ontral_boundary.contracts.errors import ERROR_CODE_NAMES, BoundaryError
from ontral_boundary.contracts.fakes import FAKE_FINDING_ID
from ontral_boundary.contracts.records import AuditResult, DiffResult

PUBLIC = (
    "inspect",
    "spec_draft",
    "spec_validate",
    "audit",
    "status",
    "cancel",
    "confirm",
    "diff",
    "evidence",
    "verify",
    "get",
)


def _boundary(layout: Layout) -> Boundary:
    return Boundary(
        root=str(layout.root), state_dir=str(layout.state), config=str(layout.config), docker_search_path=""
    )


@pytest.mark.case("API-001")
def test_every_method_returns_bm00_records_and_raises_boundary_error(layout: Layout, evidence_dir: Path | None) -> None:
    lab = str(layout.env_dir())
    outcomes: dict[str, str] = {}
    with _boundary(layout) as boundary:
        inspected = boundary.inspect(lab)
        assert isinstance(inspected, InspectResult)
        draft = boundary.spec_draft(lab)
        assert isinstance(draft, SpecDraftResult)
        assert draft.status.value == "DRAFT"
        validated = boundary.spec_validate(inspected.environment_id)
        assert isinstance(validated, SpecValidateResult)
        audited = boundary.audit(lab, mode="quick")
        assert isinstance(audited, AuditResult)
        assert audited.status is AuditStatus.COMPLETED
        assert isinstance(boundary.status(audited.audit_id), AuditResult)
        cancelled = boundary.cancel(audited.audit_id)
        assert isinstance(cancelled, CancelResult)
        assert cancelled.status == "ALREADY_TERMINAL"
        assert isinstance(boundary.diff(inspected.environment_id, lab), DiffResult)
        built = boundary.evidence(audited.audit_id)
        assert isinstance(built, EvidenceBuildResult)
        verified = boundary.verify(packet_id=built.packet_id)
        assert isinstance(verified, VerifyResult)
        assert verified.verified is True
        got = boundary.get(audited.audit_id)
        assert isinstance(got, GetResult)
        assert got.kind == "audit"

        with pytest.raises(BoundaryError) as missing:
            boundary.confirm(FAKE_FINDING_ID)
        outcomes["confirm unknown finding"] = missing.value.code.value
        with pytest.raises(BoundaryError) as invalid:
            boundary.audit(lab, mode="thorough")  # type: ignore[arg-type]
        outcomes["invalid mode"] = invalid.value.code.value
        assert "thorough" not in invalid.value.message, "values are never echoed"
        with pytest.raises(BoundaryError) as outside:
            boundary.inspect(str(layout.base))
        outcomes["outside the roots"] = outside.value.code.value
        with pytest.raises(BoundaryError) as unknown:
            boundary.status("aud_01JABCDEFGHJKMNPQRSTVWXYZ9")
        outcomes["unknown audit"] = unknown.value.code.value
    assert outcomes == {
        "confirm unknown finding": "NOT_FOUND",
        "invalid mode": "INVALID_ARGUMENT",
        "outside the roots": "SCOPE_VIOLATION",
        "unknown audit": "NOT_FOUND",
    }
    assert set(outcomes.values()) <= set(ERROR_CODE_NAMES)
    write_evidence(evidence_dir, "API-001.json", {"errors": outcomes, "audit": audited.model_dump(mode="json")})


@pytest.mark.case("API-001")
def test_the_api_has_no_approval_method_and_typed_returns() -> None:
    names = {n for n, _ in pyinspect.getmembers(Boundary, pyinspect.isfunction) if not n.startswith("_")}
    assert not any("approv" in n for n in names), names
    assert set(PUBLIC) <= names
    records = {
        v for module in (contracts_engine, contracts_records) for v in vars(module).values() if isinstance(v, type)
    }
    for name in PUBLIC:
        returned = get_type_hints(getattr(Boundary, name))["return"]
        assert returned in records, (name, returned)
    assert get_type_hints(Boundary.confirm)["return"] is ConfirmResult


_API_INTERNAL_ERROR = (
    "import sys\n"
    "from ontral_boundary.audit import lifecycle\n"
    "def _boom(*args, **kwargs):\n"
    "    raise RuntimeError('secret-detail-never-shown')\n"
    "lifecycle.AuditEngine.start = _boom\n"
    "from ontral_boundary.api import Boundary\n"
    "from ontral_boundary.contracts.errors import BoundaryError\n"
    "root, state, config, lab = sys.argv[1:5]\n"
    "with Boundary(root=root, state_dir=state, config=config, docker_search_path='') as boundary:\n"
    "    try:\n"
    "        boundary.audit(lab)\n"
    "    except BoundaryError as exc:\n"
    "        print(exc.code.value, exc.correlation_id)\n"
)


def test_an_api_script_without_logging_config_prints_no_traceback(layout: Layout) -> None:
    """Review round 2: a script that configures no logging gets no traceback via logging's lastResort."""
    import subprocess
    import sys

    from bm15_env import child_env, python_flags

    argv = [str(layout.root), str(layout.state), str(layout.config), str(layout.env_dir())]
    done = subprocess.run(
        [sys.executable, *python_flags(), "-c", _API_INTERNAL_ERROR, *argv],
        capture_output=True,
        cwd=layout.base,
        env=child_env(layout),
        timeout=300,
        check=False,
    )
    stdout, stderr = done.stdout.decode("utf-8", "replace"), done.stderr.decode("utf-8", "replace")
    assert done.returncode == 0, stderr[-2000:]
    assert stdout.startswith("INTERNAL_ERROR cor_"), stdout
    assert "Traceback" not in stderr
    assert "secret-detail-never-shown" not in stderr
