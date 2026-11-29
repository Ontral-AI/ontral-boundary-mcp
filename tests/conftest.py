"""Repository-wide pytest configuration: evidence profiles, NOT_RUN reporting and the network guard.

Evidence profiles (see ``docs/pack/validation/gate_catalog.json``):

* Unmarked tests are ``UNIT``/``FIXTURE`` tests. They must pass with no Docker, network or
  credentials, so a guard refuses every non-loopback socket connection while they run.
* Tests marked ``docker``, ``mcp_host``, ``model_provider`` or ``remote_http`` need real
  infrastructure. They run only when the profile is enabled with ``--evidence-profiles``
  (or the ``BOUNDARY_EVIDENCE_PROFILES`` environment variable). Otherwise they are skipped
  with a ``NOT_RUN`` reason and listed in a dedicated summary section, so a missing
  capability is never mistaken for a pass.
* ``@pytest.mark.case("CASE-ID")`` binds a test to an acceptance case. ``--evidence-report
  PATH`` writes a JSON report with per-test outcomes and a per-case result: a case is PASS
  only when it has at least one test and every one of its tests passed; any failure or error
  makes it FAIL; any skipped test makes it NOT_RUN.
"""

from __future__ import annotations

import ipaddress
import json
import os
import platform
import socket
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

PROFILE_MARKERS: dict[str, str] = {
    "docker": "DOCKER",
    "mcp_host": "MCP_HOST",
    "model_provider": "MODEL_PROVIDER",
    "remote_http": "REMOTE_HTTP",
}
NOT_RUN_PREFIX = "NOT_RUN"
_ENV_PROFILES = "BOUNDARY_EVIDENCE_PROFILES"


class NetworkAccessDeniedError(OSError):
    """Raised when an unmarked (UNIT/FIXTURE) test tries to open a non-loopback connection."""


@dataclass
class _TestRecord:
    nodeid: str
    cases: list[str]
    profiles: list[str]
    # "pending" until a report arrives; a test that never ran can never count as passed.
    outcome: str = "pending"
    reason: str = ""


@dataclass
class _EvidenceState:
    enabled_profiles: frozenset[str]
    records: dict[str, _TestRecord] = field(default_factory=dict)


_STATE_KEY = pytest.StashKey[_EvidenceState]()


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("boundary-evidence")
    group.addoption(
        "--evidence-profiles",
        action="store",
        default=None,
        help="Comma-separated evidence profiles available on this machine (docker,mcp_host,model_provider,"
        f"remote_http). Defaults to ${_ENV_PROFILES}.",
    )
    group.addoption(
        "--evidence-report",
        action="store",
        default=None,
        help="Write a JSON evidence report (per-test outcomes and per-case results) to this path.",
    )
    group.addoption(
        "--evidence-dir",
        action="store",
        default=None,
        help="Directory where tests write evidence artifacts (statistics, generated corpora).",
    )


def _parse_profiles(raw: str | None) -> frozenset[str]:
    if not raw:
        return frozenset()
    names = {part.strip().lower() for part in raw.split(",") if part.strip()}
    unknown = names - set(PROFILE_MARKERS)
    if unknown:
        raise pytest.UsageError(f"unknown evidence profile(s): {', '.join(sorted(unknown))}")
    return frozenset(names)


def pytest_configure(config: pytest.Config) -> None:
    raw = config.getoption("--evidence-profiles") or os.environ.get(_ENV_PROFILES)
    config.stash[_STATE_KEY] = _EvidenceState(enabled_profiles=_parse_profiles(raw))


def _item_profiles(item: pytest.Item) -> list[str]:
    return [name for name in PROFILE_MARKERS if item.get_closest_marker(name) is not None]


def _item_cases(item: pytest.Item) -> list[str]:
    cases: list[str] = []
    for marker in item.iter_markers(name="case"):
        if len(marker.args) != 1 or not isinstance(marker.args[0], str):
            raise pytest.UsageError(f"{item.nodeid}: @pytest.mark.case takes exactly one case ID string")
        cases.append(marker.args[0])
    return sorted(set(cases))


@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    # trylast: runs after -m/-k deselection, so only selected items are recorded.
    state = config.stash[_STATE_KEY]
    for item in items:
        profiles = _item_profiles(item)
        state.records[item.nodeid] = _TestRecord(item.nodeid, _item_cases(item), [PROFILE_MARKERS[p] for p in profiles])
        missing = [p for p in profiles if p not in state.enabled_profiles]
        if missing:
            labels = ", ".join(PROFILE_MARKERS[p] for p in missing)
            flag = ",".join(missing)
            item.add_marker(
                pytest.mark.skip(
                    reason=f"{NOT_RUN_PREFIX}: evidence profile {labels} not available "
                    f"(enable with --evidence-profiles={flag} on a machine that has it)"
                )
            )


def _is_loopback(address: Any) -> bool:
    if not isinstance(address, tuple) or not address:
        # AF_UNIX paths and other non-IP families never leave the machine.
        return True
    host = address[0]
    if not isinstance(host, str):
        return False
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.split("%", 1)[0]).is_loopback
    except ValueError:
        return False


@pytest.fixture(autouse=True)
def _boundary_network_guard(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Refuse non-loopback connections for tests that declare no infrastructure profile."""
    if _item_profiles(request.node):
        yield
        return

    original_connect: Callable[[socket.socket, Any], None] = socket.socket.connect
    original_connect_ex: Callable[[socket.socket, Any], int] = socket.socket.connect_ex

    def guarded_connect(sock: socket.socket, address: Any) -> None:
        if not _is_loopback(address):
            raise NetworkAccessDeniedError(f"network access denied in UNIT/FIXTURE test: {address!r}")
        original_connect(sock, address)

    def guarded_connect_ex(sock: socket.socket, address: Any) -> int:
        if not _is_loopback(address):
            raise NetworkAccessDeniedError(f"network access denied in UNIT/FIXTURE test: {address!r}")
        return original_connect_ex(sock, address)

    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", guarded_connect_ex)
    yield


_CURRENT_STATE: dict[str, _EvidenceState] = {}


@pytest.hookimpl(tryfirst=True)
def pytest_sessionstart(session: pytest.Session) -> None:
    _CURRENT_STATE["state"] = session.config.stash[_STATE_KEY]


def pytest_deselected(items: list[pytest.Item]) -> None:
    state = _CURRENT_STATE.get("state")
    if state is not None:
        for item in items:
            state.records.pop(item.nodeid, None)


@pytest.fixture(scope="session")
def evidence_dir(pytestconfig: pytest.Config) -> Path | None:
    """Directory for evidence artifacts, or ``None`` when ``--evidence-dir`` was not given."""
    raw = pytestconfig.getoption("--evidence-dir")
    if not raw:
        return None
    path = Path(raw)
    path.mkdir(parents=True, exist_ok=True)
    return path


def pytest_runtest_logreport(report: pytest.TestReport) -> None:
    state = _CURRENT_STATE.get("state")
    if state is None:
        return
    record = state.records.get(report.nodeid)
    if record is None or record.outcome in ("failed", "error", "skipped"):
        return
    if report.failed:
        record.outcome = "failed" if report.when == "call" else "error"
        record.reason = f"{report.when} failed"
    elif report.skipped:
        record.outcome = "skipped"
        longrepr = report.longrepr
        reason = longrepr[2] if isinstance(longrepr, tuple) else str(longrepr)
        record.reason = reason.removeprefix("Skipped: ")
    elif report.when == "call" and report.passed:
        record.outcome = "passed"


def _case_results(records: dict[str, _TestRecord]) -> dict[str, dict[str, Any]]:
    by_case: dict[str, list[_TestRecord]] = {}
    for record in records.values():
        for case in record.cases:
            by_case.setdefault(case, []).append(record)
    results: dict[str, dict[str, Any]] = {}
    for case, recs in sorted(by_case.items()):
        outcomes = [r.outcome for r in recs]
        if any(o in ("failed", "error") for o in outcomes):
            result = "FAIL"
        elif any(o == "skipped" for o in outcomes):
            result = "NOT_RUN"
        elif outcomes and all(o == "passed" for o in outcomes):
            result = "PASS"
        else:
            result = "NOT_RUN"
        results[case] = {
            "result": result,
            "tests": len(recs),
            "outcomes": {o: outcomes.count(o) for o in sorted(set(outcomes))},
            "profiles": sorted({p for r in recs for p in r.profiles}) or ["UNIT/FIXTURE"],
        }
    return results


def pytest_terminal_summary(terminalreporter: Any, exitstatus: int, config: pytest.Config) -> None:
    state = config.stash[_STATE_KEY]
    not_run = [r for r in state.records.values() if r.outcome == "skipped" and r.reason.startswith(NOT_RUN_PREFIX)]
    if not_run:
        terminalreporter.section("evidence profiles: NOT_RUN (not a pass)")
        for record in not_run:
            terminalreporter.line(f"NOT_RUN {record.nodeid} [{', '.join(record.profiles)}]")
    cases = _case_results(state.records)
    if cases:
        terminalreporter.section("acceptance cases")
        for case, info in cases.items():
            terminalreporter.line(f"{info['result']:<8} {case} ({info['tests']} tests, {info['outcomes']})")


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    path = session.config.getoption("--evidence-report")
    state = session.config.stash[_STATE_KEY]
    _CURRENT_STATE.pop("state", None)
    if not path:
        return
    report = {
        "schema": "boundary.test-evidence.v1",
        "python": platform.python_version(),
        "implementation": platform.python_implementation(),
        "platform": sys.platform,
        "exit_status": int(exitstatus),
        "enabled_profiles": sorted(state.enabled_profiles),
        "cases": _case_results(state.records),
        "tests": [
            {
                "nodeid": r.nodeid,
                "outcome": r.outcome,
                "cases": r.cases,
                "profiles": r.profiles,
                "reason": r.reason,
            }
            for r in sorted(state.records.values(), key=lambda r: r.nodeid)
        ],
    }
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
