"""DOCKER system-test helpers: one layout with both lab versions, approved specs and shared audits.

Layout: ``base/r`` is the approved root holding ``lab`` (v18) and ``lab-repaired`` (v19) and the
state directory ``base/r/.boundary`` (the default location, so packets and witnesses lie inside
the root); ``base/k`` is the user config directory and key home. The test harness is the user here:
it writes ``backend.toml`` with the probe and canary pins the CI docker job provisions
(``BOUNDARY_BM05_OFFLINE_BASE``, ``BOUNDARY_BM05_CANARY_*``), and approves each spec through the
CLI's TTY prompt with the right digest prefix typed (``bm15_env.approve_all``).

Nothing here runs at import time; Docker is reached only by the CLI and BM-05's validated
executable, and only after the conftest guard authorized the test.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from bm15_env import LAB_V18, LAB_V19, InProcess, approve_all, run_inproc

PINNED: Final = re.compile(r"^[a-z0-9][a-z0-9._/:-]{0,254}@sha256:[0-9a-f]{64}$")
VERSIONS: Final = {"v18": ("lab", LAB_V18), "v19": ("lab-repaired", LAB_V19)}
OWNER_LABEL: Final = "ontral.boundary.owner"
AUDIT_LABEL: Final = "ontral.boundary.audit"


def backend_pins_toml() -> str:
    """``backend.toml`` from the CI docker job's provisioned pins (empty tables when absent)."""
    lines = ['schema_version = "boundary.backend.v1"']
    probe = os.environ.get("BOUNDARY_BM05_PROBE_IMAGE") or os.environ.get("BOUNDARY_BM05_OFFLINE_BASE", "")
    if PINNED.fullmatch(probe):
        provenance = (
            os.environ.get("BOUNDARY_BM05_PROBE_PROVENANCE") or "CI docker job pin (BOUNDARY_BM05_OFFLINE_BASE)"
        )
        lines += ["[probe]", f'image = "{probe}"', f'provenance = "{provenance[:200]}"']
    canary = os.environ.get("BOUNDARY_BM05_CANARY_IMAGE", "")
    canary_provenance = os.environ.get("BOUNDARY_BM05_CANARY_PROVENANCE", "")
    if PINNED.fullmatch(canary) and canary_provenance:
        lines += ["[canary]", f'image = "{canary}"', f'provenance = "{canary_provenance[:200]}"']
        port = os.environ.get("BOUNDARY_BM05_CANARY_PORT", "")
        if port.isdigit():
            lines.append(f"port = {int(port)}")
    return "\n".join(lines) + "\n"


@dataclass
class DockerLayout:
    base: Path
    root: Path = field(init=False)
    state: Path = field(init=False)
    config: Path = field(init=False)

    def __post_init__(self) -> None:
        self.root = self.base / "r"
        self.state = self.root / ".boundary"
        self.config = self.base / "k"
        self.root.mkdir(parents=True, exist_ok=True)
        self.config.mkdir(exist_ok=True)
        (self.config / "backend.toml").write_text(backend_pins_toml(), encoding="utf-8", newline="\n")

    def flags(self) -> list[str]:
        return ["--root", str(self.root), "--state-dir", str(self.state), "--config-dir", str(self.config)]

    def env_dir(self, version: str) -> Path:
        name, source = VERSIONS[version]
        target = self.root / name
        if not target.exists():
            shutil.copytree(source, target)
        return target

    def settings(self) -> Any:
        from ontral_boundary.app.compose import AppSettings

        return AppSettings(roots=(str(self.root),), state_dir=str(self.state), config_dir=str(self.config))

    def approve(self, version: str) -> str:
        """Inspect the version and approve its whole spec through the TTY prompt; returns the spec ID."""
        from ontral_boundary.app.compose import compose
        from ontral_boundary.contracts.engine import InspectRequest

        composition = compose(self.settings())
        try:
            ctx = composition.context()
            inspected = composition.engine.inspect(InspectRequest(path=str(self.env_dir(version))), ctx)
            spec_id = inspected.spec.spec_id
            assert spec_id is not None
            if inspected.spec.status.value != "APPROVED":
                approve_all(composition.engine, ctx, spec_id)
            return str(spec_id)
        finally:
            composition.engine.close()

    def cli(self, *argv: str) -> InProcess:
        return run_inproc([*argv, *self.flags()])


@dataclass
class LabRun:
    """One ``boundary audit <lab> --mode standard --json`` run and what it left behind."""

    version: str
    spec_id: str
    done: InProcess
    result: dict[str, Any]
    terminal: str
    evidence_report: str | None
    diagnostics: dict[str, Any] = field(default_factory=dict)

    @property
    def audit_id(self) -> str:
        return str(self.result["audit_id"])

    def verdicts(self) -> dict[str, str]:
        return {p["property"]: p["verdict"] for p in self.result["properties"]}


class LabAudits:
    """Lazily runs and caches the standard audit of each lab version in one shared layout."""

    def __init__(self, base: Path) -> None:
        self.layout = DockerLayout(base)
        self._runs: dict[str, LabRun] = {}

    def run(self, version: str) -> LabRun:
        if version in self._runs:
            return self._runs[version]
        spec_id = self.layout.approve(version)
        with confirmation_recording() as confirmations:
            done = self.layout.cli("audit", str(self.layout.env_dir(version)), "--mode", "standard", "--json")
        assert done.stdout.strip(), done.stderr[-4000:]
        result = done.json()
        assert "audit_id" in result, result
        captured = diagnostics(self.layout.settings(), result["audit_id"], self.layout.state, confirmations)
        terminal = self.layout.cli("status", result["audit_id"]).stdout
        found = re.search(r"Evidence: (\S+)", done.stderr)
        run = LabRun(
            version=version,
            spec_id=spec_id,
            done=done,
            result=result,
            terminal=terminal,
            evidence_report=found.group(1) if found else None,
            diagnostics=captured,
        )
        self._runs[version] = run
        return run

    def close(self) -> None:
        """Sweep anything this session's owner label still marks (end_audit already ran per audit)."""
        from ontral_boundary.app.compose import compose

        try:
            composition = compose(self.layout.settings())
        except Exception:  # noqa: BLE001 - best-effort sweep at session end
            return
        try:
            backend = composition.engine.backend
            config = composition.backend_config
            if backend is not None and config is not None:
                backend.cleanup_by_label({OWNER_LABEL: config.owner})
        finally:
            composition.engine.close()


def timeline(state: Path, audit_id: str) -> list[dict[str, Any]]:
    """The audit's JSONL timeline events (malformed lines skipped)."""
    path = state / "logs" / f"{audit_id}.jsonl"
    if not path.is_file():
        return []
    events: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if isinstance(event, dict):
            events.append(event)
    return events


@contextlib.contextmanager
def confirmation_recording() -> Iterator[list[dict[str, Any]]]:
    """Record every ``ConfirmationRecord`` BM-11 returns to BM-08 in this process (D1 diagnosis D10).

    ``ConfirmationService.confirm`` is wrapped and called through unchanged; the record, or the
    exception type, is kept with the audit and finding it belongs to. BM-08 keeps only the outcome
    and confirmation ID of an in-audit confirmation, so this is the only place its reasons and
    controls can be read. Observation only: nothing about the audit changes.
    """
    from ontral_boundary.confirmation import service as service_module

    records: list[dict[str, Any]] = []
    original = service_module.ConfirmationService.confirm

    def observed(self: Any, finding: Any, policy: Any, ctx: Any) -> Any:
        entry: dict[str, Any] = {
            "audit_id": getattr(ctx, "audit_id", None),
            "finding_id": getattr(finding, "finding_id", None),
            "category": str(getattr(getattr(finding, "category", None), "value", None)),
            "requirement_id": getattr(finding, "requirement_id", None),
        }
        try:
            record = original(self, finding, policy, ctx)
        except BaseException as exc:
            entry["error"] = type(exc).__name__
            records.append(entry)
            raise
        try:
            entry["record"] = record.model_dump(mode="json")
        except Exception as exc:  # noqa: BLE001 - capture never changes what the audit sees
            entry["capture_error"] = type(exc).__name__
        records.append(entry)
        return record

    service_module.ConfirmationService.confirm = observed  # type: ignore[method-assign]
    try:
        yield records
    finally:
        service_module.ConfirmationService.confirm = original  # type: ignore[method-assign]


DIAGNOSTIC_EVENTS: Final = ("confirm.", "budget.refused", "strategy.budget_stop", "audit.plan")


def diagnostics(settings: Any, audit_id: str, state: Path, confirmations: list[dict[str, Any]]) -> dict[str, Any]:
    """An audit's findings with their history, its ConfirmationRecords and its confirm/ledger events.

    Capture only (D1 diagnosis D10): what the next run needs to explain a miss or a refused
    confirmation. ``settings`` composes the audit's own store.
    """
    captured: dict[str, Any] = {
        "audit_id": audit_id,
        "confirmations": [c for c in confirmations if c.get("audit_id") == audit_id],
    }
    try:
        events = timeline(state, audit_id)
        captured["timeline_events"] = [
            e for e in events if str(_field(e, "event") or "").startswith(DIAGNOSTIC_EVENTS)
        ][-500:]
        from ontral_boundary.app.compose import compose

        composition = compose(settings)
        try:
            with composition.engine.sessions.open() as store:
                captured["findings"] = [f.model_dump(mode="json") for f in store.findings.query(audit_id=audit_id)]
        finally:
            composition.engine.close()
    except Exception as exc:  # noqa: BLE001 - capture only: it never fails the case it describes
        captured["capture_error"] = f"{type(exc).__name__}: {str(exc)[:200]}"
    return captured


def _field(event: dict[str, Any], name: str) -> Any:
    if name in event:
        return event[name]
    fields = event.get("fields")
    return fields.get(name) if isinstance(fields, dict) else None


def run_records(layout: DockerLayout, audit_id: str) -> list[dict[str, Any]]:
    """Every BM-09 run record of the audit, read from the CAS by the digests its timeline names."""
    from ontral_boundary.app.compose import compose

    digests = [
        _field(e, "record")
        for e in timeline(layout.state, audit_id)
        if str(_field(e, "event") or "").endswith("strategy.run")
    ]
    composition = compose(layout.settings())
    try:
        records: list[dict[str, Any]] = []
        with composition.engine.sessions.open() as store:
            records.extend(
                json.loads(store.cas.read(digest))
                for digest in digests
                if isinstance(digest, str) and store.cas.exists(digest)
            )
        return records
    finally:
        composition.engine.close()


def outcomes(record: dict[str, Any]) -> dict[str, str]:
    return {o["requirement_id"]: o["outcome"] for o in record.get("requirement_outcomes", [])}


def reward(record: dict[str, Any]) -> str | None:
    value = (record.get("reward") or {}).get("value")
    return None if value is None else str(value)


def labelled(layout: DockerLayout, key: str, value: str) -> list[str]:
    """Containers, volumes and networks carrying ``key=value`` (BM-05's validated docker CLI)."""
    from ontral_boundary.app.compose import compose
    from ontral_boundary.execution.docker_cli import DockerCli, resolve_docker, sanitized_environment

    resolution = resolve_docker(None, search_path=os.environ.get("PATH", ""))
    assert resolution.executable is not None
    composition = compose(layout.settings())
    try:
        config = composition.backend_config
        assert config is not None
        environment = sanitized_environment(
            os.environ, docker_config_dir=config.docker_config_dir, executable=resolution.executable
        )
        cli = DockerCli(resolution.executable, environment, cwd=config.work_dir)
        found: list[str] = []
        for kind, argv in (
            ("container", ("ps", "-aq", "--filter", f"label={key}={value}")),
            ("volume", ("volume", "ls", "-q", "--filter", f"label={key}={value}")),
            ("network", ("network", "ls", "-q", "--filter", f"label={key}={value}")),
        ):
            result = cli.run(argv, timeout_s=60.0)
            text = result.stdout.data.decode("utf-8", "replace")
            found += [f"{kind}:{line}" for line in text.split() if line]
        return found
    finally:
        composition.engine.close()


__all__ = [
    "AUDIT_LABEL",
    "OWNER_LABEL",
    "DockerLayout",
    "LabAudits",
    "LabRun",
    "backend_pins_toml",
    "confirmation_recording",
    "diagnostics",
    "labelled",
    "outcomes",
    "reward",
    "run_records",
    "timeline",
]
