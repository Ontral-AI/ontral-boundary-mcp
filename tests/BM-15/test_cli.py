"""``boundary inspect`` without Docker (CLI-INSPECT-001) and the exit-code contract (CLI-EXIT-001)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from bm15_env import SCHEMAS, Layout, run_cli, run_inproc, write_evidence

from ontral_boundary.cli import main as cli_main
from ontral_boundary.contracts.engine import CallContext, Principal
from ontral_boundary.contracts.enums import AuditStatus, OverallVerdict, Property, Verdict
from ontral_boundary.contracts.fakes import FAKE_ENVIRONMENT_ID, FakeEngine, canned_audit_completed
from ontral_boundary.contracts.records import FindingCounts, Overall, PropertyResult
from ontral_boundary.workspace.scope import RootScope


@pytest.mark.case("CLI-INSPECT-001")
def test_inspect_works_without_docker_human_and_json(layout: Layout, evidence_dir: Path | None) -> None:
    env = str(layout.env_dir())
    human = run_cli(layout, "inspect", env, *layout.flags())
    assert human.returncode == 0, human.stderr.decode()
    text = human.stdout.decode("utf-8")
    for label in ("Environment env_", "task:", "grader:", "reward:", "solution:", "runtime:", "network:"):
        assert label in text, label
    assert "observations:" in text
    assert "OBS-EXTVOL" in text
    assert "known unknowns:" in text
    assert "tests/test.sh" in text
    assert "solution/solve.sh" in text
    assert "/logs/verifier" in text

    machine = run_cli(layout, "inspect", env, "--json", *layout.flags())
    assert machine.returncode == 0, machine.stderr.decode()
    document = json.loads(machine.stdout.decode("utf-8"))  # exactly one JSON document
    schema = json.loads((SCHEMAS / "tools" / "boundary_inspect.output.schema.json").read_text(encoding="utf-8"))
    jsonschema.validate(document, schema)
    assert document["environment_id"].startswith("env_")
    assert document["spec"]["found"] is True
    assert document["spec"]["status"] == "DRAFT"
    write_evidence(evidence_dir, "CLI-INSPECT-001.human.txt", text)
    write_evidence(evidence_dir, "CLI-INSPECT-001.json", document)


def test_inspect_outside_the_roots_is_a_scope_violation(layout: Layout, tmp_path: Path) -> None:
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    done = run_inproc(["inspect", str(outside), "--json", *layout.flags()])
    assert done.code == 2
    assert done.json()["error"]["code"] == "SCOPE_VIOLATION"


class _ScriptedSession:
    """Test-only stand-in for ``cli.main.Session``: a scripted BM-00 ``FakeEngine`` (never composed)."""

    engine: Any

    def __init__(self, args: Any, **_kw: Any) -> None:
        self.engine = SCRIPT["engine"]
        self.ctx = CallContext(
            principal=Principal(kind="local", subject="exit-test"),
            roots=RootScope.from_settings([SCRIPT["root"]]),
            authority=SCRIPT["authority"],
        )
        self.composition = None

    def close(self) -> None:
        """Nothing to release."""


SCRIPT: dict[str, Any] = {}


def _with(verdict: OverallVerdict | None, status: AuditStatus = AuditStatus.COMPLETED, confirmed: int = 0) -> Any:
    base = canned_audit_completed()
    properties = tuple(PropertyResult(property=p, verdict=Verdict.PASS, reason="tested") for p in Property)
    update: dict[str, Any] = {
        "status": status,
        "properties": properties if confirmed == 0 else base.properties,
        "findings": () if confirmed == 0 else base.findings,
        "counts": FindingCounts(confirmed=confirmed, suspected=0, unknown_properties=0),
        "overall": None if verdict is None else Overall(verdict=verdict, statement=base.overall.statement),  # type: ignore[union-attr]
    }
    return base.model_copy(update=update)


@pytest.mark.case("CLI-EXIT-001")
def test_exit_codes_follow_the_documented_contract(
    layout: Layout, monkeypatch: pytest.MonkeyPatch, evidence_dir: Path | None
) -> None:
    from ontral_boundary.contracts.engine import AuthorityConfig

    SCRIPT.update(root=layout.root, authority=AuthorityConfig())
    monkeypatch.setattr(cli_main, "Session", _ScriptedSession)
    outcomes = {
        "no findings": (_with(OverallVerdict.NO_CONFIRMED_FAILURES_IN_TESTED_SCOPE), 0),
        "confirmed failures": (_with(OverallVerdict.CONFIRMED_FAILURES, confirmed=1), 1),
        "incomplete": (_with(OverallVerdict.INCOMPLETE, status=AuditStatus.INCOMPLETE), 3),
    }
    table: dict[str, int] = {}
    for name, (result, expected) in outcomes.items():
        engine = FakeEngine()
        engine.script("audit_result", result.model_copy(update={"status": AuditStatus.RUNNING, "poll_after_ms": 2000}))
        engine.script("audit_result", result)
        SCRIPT["engine"] = engine
        done = run_inproc(["audit", FAKE_ENVIRONMENT_ID, "--json", *layout.flags()])
        assert done.code == expected, (name, done.code, done.stderr)
        assert done.json()["audit_id"] == result.audit_id
        table[name] = done.code

    usage = run_inproc(["audit", ".", "--mode", "thorough"])
    assert usage.code == 2
    table["usage error"] = usage.code

    class _Broken(FakeEngine):
        def audit_start(self, req: Any, ctx: CallContext) -> Any:
            raise RuntimeError("secret-detail-never-shown")

    SCRIPT["engine"] = _Broken()
    internal = run_inproc(["audit", FAKE_ENVIRONMENT_ID, "--json", *layout.flags()])
    assert internal.code == 4
    payload = internal.json()["error"]
    assert payload["code"] == "INTERNAL_ERROR"
    assert payload["correlation_id"].startswith("cor_")
    # The logging handler writes to the command's stderr stream (captured here), so these checks see
    # what a terminal would: the error record arrived, without its traceback or exception text.
    assert payload["correlation_id"] in internal.stderr, "the CLI's log handler wrote to the captured stderr"
    assert "secret-detail-never-shown" not in internal.stdout + internal.stderr
    assert "Traceback" not in internal.stdout + internal.stderr
    log = (layout.state / "logs" / "boundary-cli.log").read_text(encoding="utf-8")
    assert payload["correlation_id"] in log, "the payload names a local log entry that exists"
    assert "Traceback" in log
    assert "secret-detail-never-shown" in log
    table["internal error"] = internal.code
    assert table == {"no findings": 0, "confirmed failures": 1, "incomplete": 3, "usage error": 2, "internal error": 4}
    write_evidence(evidence_dir, "CLI-EXIT-001.json", table)


def test_unsupported_runtime_exits_3_with_a_doctor_hint(layout: Layout) -> None:
    done = run_cli(layout, "audit", str(layout.env_dir()), *layout.flags())
    assert done.returncode == 3, done.stderr.decode()
    text = done.stdout.decode("utf-8")
    assert "UNSUPPORTED" in text
    assert "PASS" not in text.replace("NOT_RUN", "")
    assert "execution backend unavailable" in text
    assert "hint: run 'boundary doctor'" in done.stderr.decode("utf-8")
    machine = run_cli(layout, "audit", str(layout.env_dir()), "--json", *layout.flags())
    assert machine.returncode == 3
    assert "hint: run 'boundary doctor'" in machine.stderr.decode("utf-8"), "the hint is on stderr in --json mode"
    json.loads(machine.stdout.decode("utf-8"))  # stdout stays exactly one JSON document


_BROKEN_START = (
    "from ontral_boundary.audit import lifecycle\n"
    "def _boom(*args, **kwargs):\n"
    "    raise RuntimeError('secret-detail-never-shown')\n"
    "lifecycle.AuditEngine.start = _boom\n"
    "from ontral_boundary.cli.main import main\n"
    "main()\n"
)


def test_an_internal_error_in_a_real_process_shows_no_traceback(layout: Layout) -> None:
    """A real CLI process: stderr has the correlation ID only; the traceback is in the named local log."""
    import subprocess
    import sys

    from bm15_env import child_env, python_flags

    done = subprocess.run(
        [
            sys.executable,
            *python_flags(),
            "-c",
            _BROKEN_START,
            "audit",
            str(layout.env_dir()),
            "--json",
            *layout.flags(),
        ],
        capture_output=True,
        cwd=layout.base,
        env=child_env(layout),
        timeout=300,
        check=False,
    )
    stderr = done.stderr.decode("utf-8", "replace")
    assert done.returncode == 4, stderr
    payload = json.loads(done.stdout.decode("utf-8"))["error"]
    assert payload["code"] == "INTERNAL_ERROR"
    assert "Traceback" not in stderr
    assert "secret-detail-never-shown" not in stderr
    assert payload["correlation_id"] in stderr
    log = layout.state / "logs" / "boundary-cli.log"
    assert str(log) in stderr, "stderr names the local log"
    text = log.read_text(encoding="utf-8")
    assert payload["correlation_id"] in text
    assert "Traceback" in text
    assert "secret-detail-never-shown" in text


def test_json_mode_prints_exactly_one_document(layout: Layout) -> None:
    done = run_cli(layout, "audit", str(layout.env_dir()), "--json", *layout.flags())
    assert done.returncode == 3
    document = json.loads(done.stdout.decode("utf-8"))
    assert document["status"] == "COMPLETED"
    assert {p["verdict"] for p in document["properties"]} == {"UNSUPPORTED"}


def test_help_does_not_import_the_engine(layout: Layout) -> None:
    code = (
        "import sys; from ontral_boundary.cli.main import build_parser; build_parser().format_help(); "
        "heavy=[m for m in ('ontral_boundary.execution.run','ontral_boundary.audit','ontral_boundary.evidence.service',"
        "'ontral_boundary.model_providers.registry','ontral_boundary.app.compose') if m in sys.modules]; print(heavy)"
    )
    import subprocess
    import sys

    from bm15_env import child_env, python_flags

    done = subprocess.run(
        [sys.executable, *python_flags(), "-c", code],
        capture_output=True,
        env=child_env(layout),
        timeout=120,
        check=False,
    )
    assert done.returncode == 0, done.stderr.decode()
    assert done.stdout.decode().strip() == "[]"


def test_the_local_log_refuses_a_linked_state_directory(tmp_path: Path) -> None:
    """Review round 2: a link at any component from the state dir down redirects nothing (checked before mkdir)."""
    import logging
    import os
    import sys

    from ontral_boundary.cli.main import _LocalLog

    target = tmp_path / "elsewhere"
    target.mkdir()
    state = tmp_path / "state-link"
    try:
        os.symlink(target, state, target_is_directory=True)
    except (OSError, NotImplementedError):
        if sys.platform == "win32":  # a junction needs no privilege (a reparse point, refused the same way)
            import _winapi

            _winapi.CreateJunction(str(target), str(state))
        else:
            pytest.skip("NOT_RUN: symlinks unavailable on this platform")
    handler = _LocalLog()
    handler.path = state / "logs" / "boundary-cli.log"
    record = logging.LogRecord("ontral_boundary.cli", logging.ERROR, __file__, 1, "boom (cor_x)", None, None)
    handler.emit(record)
    assert not (target / "logs").exists(), "nothing is created through the linked state directory"
    real = tmp_path / "state"
    handler.path = real / "logs" / "boundary-cli.log"
    handler.emit(record)
    assert "boom (cor_x)" in handler.path.read_text(encoding="utf-8")
