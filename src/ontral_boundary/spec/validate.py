"""Semantic validation of a loaded spec against an ``EnvironmentManifest``, and oracle coverage.

Issues (ERROR makes the spec INVALID; WARNING and INFO do not):

* ``REF-MISSING`` (ERROR): a referenced oracle, probe, alternate solution or state probe does
  not exist; the location names the spec field (``requirements[2].oracle.path``).
* ``ORACLE-PATH-REQUIRED`` / ``ORACLE-EXPECTS-REQUIRED`` (ERROR): an oracle that cannot run.
* ``ORACLE-MISSING`` (WARNING): a requirement without an oracle; its coverage is
  ``NO_INDEPENDENT_ORACLE``. Validation never invents an oracle.
* ``NET-DEST-UNKNOWN`` (ERROR): an allowed destination names a service absent from the topology.
* ``NET-DENY-WITH-DESTINATIONS`` (ERROR): ``egress = "deny"`` together with allowed destinations.
* ``NET-TOPOLOGY-UNKNOWN`` (WARNING): destinations declared but the manifest has no topology.
* ``HIDDEN-PATH-MISSING`` (WARNING): a declared hidden path does not exist.
* ``TASK-MISMATCH`` (WARNING): ``task`` names no task of the manifest.

Coverage per requirement: ``AVAILABLE`` (oracle declared and its file present),
``NO_INDEPENDENT_ORACLE`` (no oracle) or ``UNSUPPORTED`` (declared but unusable).
"""

from __future__ import annotations

from typing import Final, Literal

from ontral_boundary.contracts.engine import OracleCoverage, SpecIssue
from ontral_boundary.contracts.enums import OracleType
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.records import EnvironmentManifest, OracleSpec

from ._safe import masked
from .files import SpecFiles
from .model import LoadedSpec

CoverageStatus = Literal["AVAILABLE", "NO_INDEPENDENT_ORACLE", "UNSUPPORTED"]
_PATH_ORACLES: Final = frozenset(
    {OracleType.COMMAND, OracleType.STATE_INVARIANT, OracleType.API_POSTCONDITION, OracleType.HELD_OUT_ASSERTIONS}
)


def _issue(code: str, severity: str, location: str | None, message: str) -> SpecIssue:
    return SpecIssue.model_validate({"code": code, "severity": severity, "location": location, "message": message})


def oracle_label(oracle: OracleSpec) -> str:
    """Structured description of an oracle (type, path, timeout); never free text from the spec."""
    label = oracle.type.value
    if oracle.path:
        label += f" {oracle.path}"
    if oracle.timeout_s:
        label += f" (timeout {oracle.timeout_s} s)"
    return label


def oracle_coverage(loaded: LoadedSpec) -> tuple[tuple[OracleCoverage, ...], list[SpecIssue]]:
    """Coverage per requirement plus the oracle issues behind it."""
    missing = {item.reference.location for item in loaded.missing_references}
    coverage: list[OracleCoverage] = []
    issues: list[SpecIssue] = []
    for index, requirement in enumerate(loaded.spec.requirements):
        where = f"requirements[{index}].oracle"
        oracle = requirement.oracle
        if oracle is None:
            coverage.append(OracleCoverage(requirement_id=requirement.id, status="NO_INDEPENDENT_ORACLE"))
            issues.append(
                _issue(
                    "ORACLE-MISSING",
                    "WARNING",
                    f"requirements[{index}]",
                    f"{masked(requirement.id, 64)} has no independent oracle; "
                    "its outcome is reported NO_INDEPENDENT_ORACLE",
                )
            )
            continue
        status: CoverageStatus = "AVAILABLE"
        if oracle.type in _PATH_ORACLES and not oracle.path:
            status = "UNSUPPORTED"
            issues.append(_issue("ORACLE-PATH-REQUIRED", "ERROR", where, f"a {oracle.type.value} oracle needs a path"))
        if oracle.type is OracleType.REFERENCE_OUTPUT and not oracle.expects:
            status = "UNSUPPORTED"
            issues.append(
                _issue("ORACLE-EXPECTS-REQUIRED", "ERROR", where, "a reference_output oracle needs expects entries")
            )
        if f"{where}.path" in missing:
            status = "UNSUPPORTED"
        label = oracle_label(oracle)
        label = label if len(label) <= 256 else label[:253] + "..."
        coverage.append(OracleCoverage(requirement_id=requirement.id, oracle=label, status=status))
    return tuple(coverage), issues


def _services(manifest: EnvironmentManifest) -> set[str] | None:
    names: set[str] = set()
    known = False
    if manifest.network is not None and manifest.network.services:
        names.update(manifest.network.services)
        known = True
    if manifest.runtime is not None and manifest.runtime.compose is not None:
        names.update(manifest.runtime.compose.services)
        known = known or bool(manifest.runtime.compose.services)
    return names if known else None


def _network_issues(loaded: LoadedSpec, manifest: EnvironmentManifest) -> list[SpecIssue]:
    network = loaded.spec.network
    if network is None:
        return []
    issues: list[SpecIssue] = []
    if network.egress == "deny" and network.allowed_destinations:
        issues.append(
            _issue(
                "NET-DENY-WITH-DESTINATIONS",
                "ERROR",
                "network.allowed_destinations",
                'egress = "deny" cannot list allowed destinations; use egress = "declared"',
            )
        )
    services = _services(manifest)
    for index, destination in enumerate(network.allowed_destinations):
        where = f"network.allowed_destinations[{index}]"
        name = destination.split(":")[1]
        if services is None:
            issues.append(
                _issue(
                    "NET-TOPOLOGY-UNKNOWN", "WARNING", where, "the manifest has no service topology to check against"
                )
            )
        elif name not in services:
            issues.append(
                _issue(
                    "NET-DEST-UNKNOWN",
                    "ERROR",
                    where,
                    f"service {masked(name, 64)!r} is not in the environment's topology",
                )
            )
    return issues


def _hidden_path_issues(loaded: LoadedSpec, files: SpecFiles) -> list[SpecIssue]:
    isolation = loaded.spec.isolation
    if isolation is None:
        return []
    issues: list[SpecIssue] = []
    for index, path in enumerate(isolation.hidden_paths):
        where = f"isolation.hidden_paths[{index}]"
        try:
            present = files.exists(path.rstrip("/") or ".")
        except BoundaryError as exc:
            if exc.code is ErrorCode.SCOPE_VIOLATION:
                issues.append(
                    _issue("SCOPE_VIOLATION", "ERROR", where, "the hidden path lies outside the approved roots")
                )
                continue
            raise
        if not present:
            issues.append(_issue("HIDDEN-PATH-MISSING", "WARNING", where, "the declared hidden path does not exist"))
    return issues


def validate_spec(
    loaded: LoadedSpec, manifest: EnvironmentManifest, files: SpecFiles
) -> tuple[tuple[SpecIssue, ...], tuple[OracleCoverage, ...]]:
    """All issues (sorted ERROR first, then by location) and the oracle coverage table."""
    issues = [
        _issue(
            "REF-MISSING", "ERROR", item.reference.location, f"the referenced {item.reference.role} file does not exist"
        )
        for item in loaded.missing_references
    ]
    coverage, oracle_issues = oracle_coverage(loaded)
    issues += oracle_issues
    issues += _network_issues(loaded, manifest)
    issues += _hidden_path_issues(loaded, files)
    task = loaded.spec.task
    if task is not None and manifest.task_ids and task not in manifest.task_ids:
        issues.append(_issue("TASK-MISMATCH", "WARNING", "task", "the spec's task is not a task of this environment"))
    order = {"ERROR": 0, "WARNING": 1, "INFO": 2}
    issues.sort(key=lambda i: (order[i.severity], i.location or "", i.code))
    return tuple(issues), coverage


def has_errors(issues: tuple[SpecIssue, ...]) -> bool:
    return any(issue.severity == "ERROR" for issue in issues)
