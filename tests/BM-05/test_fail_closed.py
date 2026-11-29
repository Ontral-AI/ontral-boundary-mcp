"""R5-2 and R5-3: a run never reports DONE unless it completed, and every CLI child runs in a Boundary directory.

The recorded fake CLI and the fake CLI script prove control flow and process arguments only.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from bm05_children import fake_executable
from bm05_fakes import RecordedCli, backend_cli, recorded_resolution, result
from bm05_spy import spying
from jsonschema import Draft202012Validator

from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.enums import CleanupState, ReceiptStatus, RunKind
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import BuildSpec, CopySpec, PlannedPhase, RunContext, RunOptions, RunPlan
from ontral_boundary.contracts.records import ExecutionReceipt, ResourceLimits
from ontral_boundary.execution import cleanup as cleanup_module
from ontral_boundary.execution.config import BackendConfig
from ontral_boundary.execution.docker_cli import CliStartError, DockerCli, Resolution, sanitized_environment
from ontral_boundary.execution.lifecycle import RunState
from ontral_boundary.execution.run import DockerBackend

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = json.loads((ROOT / "schemas" / "execution_receipt.schema.json").read_text(encoding="utf-8"))
AUDIT = "aud_01JCDE3FGHJKMNPQRSTVWXYZ01"
RUN = "run_fail_closed_1"
LIMITS = ResourceLimits(memory_mb=256, pids=64, timeout_s=60)
OPTIONS = RunOptions(limits=LIMITS)


@dataclass(frozen=True)
class Snap:
    path: Path
    environment_id: str = "env_0123456789abcdef"


def _snapshot(tmp_path: Path) -> Snap:
    root = tmp_path / "snapshot"
    (root / "environment").mkdir(parents=True)
    (root / "environment" / "Dockerfile").write_text("FROM alpine:3.20\n", encoding="utf-8")
    return Snap(root)


def _plan() -> RunPlan:
    return RunPlan(
        kind=RunKind.REFERENCE,
        services=("main",),
        build=BuildSpec(context="environment", dockerfile="environment/Dockerfile"),
        phases=(
            PlannedPhase(name="agent", service="main", argv=("true",), timeout_s=30),
            PlannedPhase(
                name="verify",
                service="main",
                argv=("true",),
                timeout_s=30,
                copy_in=(CopySpec(src="environment/Dockerfile", dest="/opt/inputs/Dockerfile"),),
                copy_out=("/logs/r.txt",),
            ),
        ),
        resources=LIMITS,
        network_mode="none",
    )


def _backend(tmp_path: Path, cli: RecordedCli | None = None) -> tuple[DockerBackend, RecordedCli]:
    recorded = cli if cli is not None else backend_cli()
    config = BackendConfig(work_dir=tmp_path / "work", owner="bnd-test")
    return DockerBackend(config, cli=recorded, resolution=recorded_resolution()), recorded


def _ctx(run_id: str = RUN) -> RunContext:
    return RunContext(audit_id=AUDIT, run_id=run_id, cancel=CancelToken())


def _schema_errors(receipt: ExecutionReceipt) -> list[str]:
    return [e.message for e in Draft202012Validator(SCHEMA).iter_errors(receipt.model_dump(mode="json"))]


class InjectedDefect(Exception):  # noqa: N818 - named for what it is: not a BoundaryError
    pass


def _raise(*_: Any, **__: Any) -> Any:
    raise InjectedDefect("injected")


# --------------------------------------------------------------------------------------------
# R5-2: fail closed
# --------------------------------------------------------------------------------------------
@pytest.mark.parametrize("step", ["build", "run", "_exec", "_copy_in", "_copy_out", "_running"])
def test_an_unexpected_exception_at_any_step_ends_the_run_failed_with_teardown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, step: str
) -> None:
    cli = backend_cli()
    if step == "_running":  # reached only when a phase exits non-zero
        cli.on(["exec"], result(exit_code=1))
    backend, _ = _backend(tmp_path, cli)
    monkeypatch.setattr(backend, step, _raise)
    outcome = backend.execute(_plan(), _snapshot(tmp_path), OPTIONS, _ctx())

    assert outcome.state is RunState.FAILED, outcome.notes
    assert outcome.receipt.status is ReceiptStatus.FAILED
    assert outcome.history[-2:] == (RunState.TEARING_DOWN, RunState.FAILED)
    assert any("InjectedDefect" in note for note in outcome.notes), outcome.notes
    assert not any("injected" in note for note in outcome.notes), "the exception text is never echoed"
    assert any(c[:1] == ("ps",) for c in cli.commands()), "teardown ran"
    assert _schema_errors(outcome.receipt) == []
    assert backend.outcome(RUN).state is RunState.FAILED


def test_an_unexpected_teardown_failure_is_residual_and_never_hides_the_outcome(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend, _ = _backend(tmp_path)
    monkeypatch.setattr(cleanup_module, "remove_verified", _raise)
    outcome = backend.execute(_plan(), _snapshot(tmp_path), OPTIONS, _ctx())
    assert outcome.state is RunState.DONE, "the run completed; only its cleanup is unverified"
    assert outcome.receipt.cleanup.status is CleanupState.RESIDUAL
    assert outcome.receipt.cleanup.residual
    assert _schema_errors(outcome.receipt) == []


def test_a_run_that_never_completed_is_never_done(tmp_path: Path) -> None:
    """Step by step: started, then abandoned (no teardown by the driver): FAILED, with teardown run."""
    backend, cli = _backend(tmp_path)
    snapshot, ctx = _snapshot(tmp_path), _ctx()
    image = backend.build(_plan(), snapshot, ctx)
    backend.run(_plan(), image, OPTIONS, ctx)
    outcome = backend.outcome(RUN)
    assert outcome.state is RunState.FAILED
    assert any("did not complete" in note for note in outcome.notes), outcome.notes
    assert any(c[:1] == ("ps",) for c in cli.commands()), "teardown still ran"

    built_only, _ = _backend(tmp_path / "second")
    built_only.build(_plan(), _snapshot(tmp_path / "second"), _ctx("run_fail_closed_2"))
    assert built_only.outcome("run_fail_closed_2").state is RunState.FAILED


def test_a_step_by_step_run_torn_down_by_its_driver_is_done(tmp_path: Path) -> None:
    backend, _ = _backend(tmp_path)
    snapshot, ctx = _snapshot(tmp_path), _ctx()
    handle = backend.run(_plan(), backend.build(_plan(), snapshot, ctx), OPTIONS, ctx)
    backend.exec_in(handle, "main", ("true",), 10)
    backend.teardown(handle)
    assert backend.receipt(handle).status is ReceiptStatus.DONE


def test_done_is_never_a_default_terminal_state(tmp_path: Path) -> None:
    """A registered run whose drive stopped without recording anything is FAILED, not DONE."""
    backend, _ = _backend(tmp_path)
    ctx = _ctx()
    with pytest.raises(BoundaryError):
        backend.build(_plan().model_copy(update={"build": BuildSpec(context="missing")}), _snapshot(tmp_path), ctx)
    outcome = backend.outcome(RUN)
    assert outcome.state is RunState.FAILED


# --------------------------------------------------------------------------------------------
# R5-3: every CLI child runs in a Boundary-owned working directory
# --------------------------------------------------------------------------------------------
def test_every_cli_child_runs_in_the_configured_boundary_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    untrusted = tmp_path / "untrusted-environment"
    untrusted.mkdir()
    monkeypatch.chdir(untrusted)
    work = tmp_path / "work"
    work.mkdir()
    executable = fake_executable()
    environment = sanitized_environment(os.environ, docker_config_dir=work / "docker-config", executable=executable)
    cli = DockerCli(executable, environment, cwd=work)
    result = cli.run(["cwd-json"], timeout_s=60)
    assert result.ok, result.stderr_text()
    assert Path(json.loads(result.stdout_text())["cwd"]).resolve() == work.resolve()
    with pytest.raises(ValueError, match="absolute"):
        DockerCli(executable, environment, cwd=Path("relative"))
    missing = DockerCli(executable, environment, cwd=tmp_path / "gone")
    with pytest.raises(CliStartError) as caught:
        missing.run(["version"], timeout_s=10)
    assert caught.value.code is ErrorCode.EXECUTION_BACKEND_UNAVAILABLE


def test_the_backend_runs_every_child_in_its_work_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    untrusted = tmp_path / "untrusted-environment"
    untrusted.mkdir()
    monkeypatch.chdir(untrusted)
    config = BackendConfig(work_dir=tmp_path / "work", owner="bnd-test")
    backend = DockerBackend(
        config,
        resolution=Resolution(
            fake_executable("--scenario", "backend", "--state", str(tmp_path / "engine.json")), None, "test fake CLI"
        ),
        host_env=os.environ,
    )
    with spying(monkeypatch) as spy:
        outcome = backend.execute(_plan(), _snapshot(tmp_path), OPTIONS, _ctx())
    assert outcome.state is RunState.DONE, outcome.notes
    assert spy.popen
    assert {Path(str(call["cwd"])).resolve() for call in spy.popen} == {config.work_dir.resolve()}
