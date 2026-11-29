"""Fail closed unless a DOCKER evidence report proves every required DOCKER case for this candidate.

Usage (from the repository root, in the CI ``docker`` job after ``pytest -m docker``)::

    python tools/check_docker_evidence.py --report docker-evidence/report.json \\
        --expected-head "$EXPECTED_HEAD" --docker-version docker-evidence/docker-version.json \\
        [--summary "$GITHUB_STEP_SUMMARY"] [--json-out docker-evidence/accounting.json]

CI runs the copy of this file from the base revision (the integration branch), as it does for
``tools/check_ownership.py``, so a candidate cannot weaken the check that judges it.

Everything that defines the scope comes from the verified head commit, never from the working
tree. The candidate's tests run in the same workspace first, so working-tree files could have
been changed.

* The head must be the expected 40-hex commit.
* Every tracked file in the working tree must equal the head. A modified or deleted tracked file
  is itself a violation.
* The catalog ``docs/pack/validation/gate_catalog.json`` and ``orchestration/dag.json`` are read
  with ``git show <head>:<path>``. The catalog gives every case its module and profile; the DAG
  gives every module its owned paths and case IDs. The two must agree.
* A module is *included* when any of its owned paths is a file, or a directory with a file, in
  ``git ls-tree -r <head>``. A baseline without an unmerged module does not need its cases. Once
  a module's code is in the candidate, every DOCKER case of that module is required.
* The only exceptions are the explicit entries in ``DEFERRED``, each with a reason. A deferral
  is never a pass. It must name a real DOCKER case of the stated module, and an entry with
  ``until_included`` lapses once those modules are included.

The report (``boundary.test-evidence.v1``, written by ``tests/conftest.py``) must:

* be well formed, with no duplicate keys and bounded nesting;
* record pytest exit status 0 with the docker profile enabled;
* hold at least one test, with every test passed and unique nodeids;
* reference only catalog cases;
* agree with itself: case counts and outcomes must match the tests that name each case.

Each required case must be present, ``PASS``, and backed by at least one passed test with
profile ``DOCKER``. ``docker version`` output must name a real Docker server as a non-empty
string.

**Release candidates** (``--release``, run by the orchestrator on the exact release-candidate
commit; ``docs/modules/BM-00.md`` release checklist). On top of everything above, the candidate
is refused while any DAG module is not included (:func:`release_module_blockers`), while any owner
ruling 3 entry (``CONFIRM-UNSOLV-*``, ``CONFIRM-GFN-*``,
``EXEC-FIDELITY-*``, or any entry that never lapses on its own) is still in ``DEFERRED``
(:func:`release_blockers`), and unless ``--remote-http-conclusion`` is ``success`` and
``--remote-http-sha`` is ``--expected-head``: the ``remote-http`` job's result on that exact
commit. The promotion recipe: the owners' passing DOCKER tests are promoted together with the
removal of their deferral entries, in one BM-00 commit.

Exit codes: 0 eligible; 1 any violation. argparse exits 2 on usage errors. Nothing is written
except the optional summary and JSON outputs. Git runs with argument vectors and a timeout.
"""

from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import os
import re
import subprocess
import sys
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

CATALOG = "docs/pack/validation/gate_catalog.json"
DAG = "orchestration/dag.json"
SCHEMA = "boundary.test-evidence.v1"
OUTCOMES = frozenset({"passed", "failed", "error", "skipped", "xfailed", "xpassed"})
SHA_RE = re.compile(r"[0-9a-f]{40}")
GIT_TIMEOUT_S = 60

# Catalog DOCKER cases that no candidate can execute yet. Every entry has exactly these fields:
# ``module`` (the catalog module of the case), ``owner`` (the DAG module that owns closing it),
# ``until_included`` (modules whose inclusion lapses it; empty: only an edit removes it),
# ``reason``, ``activation`` (what makes the case required) and ``closure`` (the exact condition
# for removing the entry). An entry missing any of them, or with any other field, is a violation
# and defers nothing. Changing this table is a BM-00 owner change and needs review; it never
# turns a case into a pass. OCR-BM00-2 removed the four BM-10 entries (ISO-EGRESS-001/002/003,
# ISO-CAP-001): every BM-10 DOCKER case is required whenever BM-10's owned paths are present,
# and ISO-EGRESS-002 also needs the host observation below.
# Release 1.0.0 removed the last 14 (the 8 owner ruling 3 entries CONFIRM-UNSOLV-001/004,
# CONFIRM-GFN-001/004/005, EXEC-FIDELITY-002/003/004, and BM-17's 6 spent until_included ["BM-15"]
# entries) together with the promotion of their DOCKER tests, which passed in the protected hosted
# runs 46134206657 (b65ad63) and 46137585195 (1201a94): every catalog DOCKER case is now required.
DEFERRAL_TEXT_FIELDS = ("module", "owner", "reason", "activation", "closure")
DEFERRAL_FIELDS = frozenset({*DEFERRAL_TEXT_FIELDS, "until_included"})
DEFERRED: dict[str, dict[str, Any]] = {}

# Cases whose DOCKER evidence must come from BM-00's trusted host-network observer
# (tools/egress_observer.py, design ISO_EGRESS_002_OBSERVATION_DESIGN.md 3.4), mapped to the
# observation kind. Such a case PASSes only when all of these hold:
# - its test passed in the observed report (``--observed-report``), and the main report does
#   not name it;
# - the record (``--observation``) exists, is at most 64 KiB, parses strictly, has the schema,
#   kind ``host_egress`` and ``status == "ACTIVE"``, and binds the observed report's sha256 and
#   the trusted observer's sha256 (``--observer``);
# - the table was loaded and active before the observed child started;
# - the forward positive control counted >= 1, the exclusion control was seen in the
#   local-destination branch (>= 1) and counted 0 as external, the output control counted >= 1;
# - zero forward-external packets on every interface and zero daemon-external packets during
#   the observed child, which exited 0 without timeout or cancellation;
# - the window is bounded: five ordered UTC timestamps, at most OBSERVATION_MAX_WINDOW_S long.
# Anything else is a violation with its reason. While such a case is deferred (or its module
# is not included), the observation is not required and the observed inputs are not judged.
RELEASE_BLOCKING_PREFIXES = ("CONFIRM-UNSOLV-", "CONFIRM-GFN-", "EXEC-FIDELITY-")
"""Case prefixes of owner ruling 3 (and harness fidelity): no release candidate may defer any of them."""


def release_blockers(deferred: dict[str, dict[str, Any]]) -> list[str]:
    """One violation per deferral a release candidate may not carry (``--release``).

    A ruling 3 or EXEC-FIDELITY case, or any entry with an empty ``until_included`` (it never lapses
    on its own), blocks the release until its DOCKER test passes in the protected run and a BM-00
    commit removes the entry.
    """
    blockers: list[str] = []
    for case in sorted(deferred):
        entry = deferred[case]
        never_lapses = entry.get("until_included") == []
        if case.startswith(RELEASE_BLOCKING_PREFIXES) or never_lapses:
            blockers.append(
                f"release: {case} is still DEFERRED; promote its passing DOCKER test together with the removal"
                " of its deferral entry before a release candidate"
            )
    return blockers


def release_module_blockers(dag: Any, included: Sequence[str]) -> list[str]:
    """One violation per DAG module the release candidate does not include (``--release``).

    A release ships every module, so a module none of whose owned paths is in the candidate (and whose
    DOCKER cases would therefore not be required) refuses the candidate. An unreadable DAG refuses too.
    """
    modules = dag.get("modules") if isinstance(dag, dict) else None
    raw: list[Any] = [m.get("id") for m in modules if isinstance(m, dict)] if isinstance(modules, list) else []
    ids = [i for i in raw if isinstance(i, str) and i]
    if not ids or len(ids) != len(raw):
        return ["release: the DAG has no readable module list, so the release cannot show every module is included"]
    present = set(included)
    return [
        f"release: DAG module {module} is not included in the candidate (none of its owned paths is present);"
        " a release candidate includes every module"
        for module in sorted(set(ids) - present)
    ]


def remote_http_blockers(conclusion: str | None, sha: str | None, expected_head: str) -> list[str]:
    """The release refuses a candidate whose ``remote-http`` result is not a PASS on the exact commit."""
    if conclusion != "success":
        return [
            f"release: the remote-http job result is {conclusion!r}, not 'success' (REMOTE-E2E-001 must PASS"
            " on the release candidate; failed, absent, cancelled or skipped is a refusal)"
        ]
    if sha is None or not SHA_RE.fullmatch(sha) or sha != expected_head:
        return [f"release: the remote-http result is for {sha!r}, not the release candidate {expected_head!r}"]
    return []


OBSERVATION_REQUIRED: dict[str, str] = {"ISO-EGRESS-002": "host_egress"}
OBSERVATION_SCHEMA = "boundary.egress-observation.v1"
OBSERVATION_MAX_BYTES = 64 * 1024
OBSERVATION_MAX_WINDOW_S = 900  # the observed CI step's timeout-minutes: 15
OBSERVATION_WINDOW = ("table_loaded_at", "child_started_at", "child_ended_at", "counters_read_at", "table_deleted_at")
DOCKER_DAEMON_CGROUP = "system.slice/docker.service"
OBSERVATION_TABLE = "inet bnd_egress_obs"
# The record schema is closed: exactly these keys, at every level (the observer writes no other).
_CONTROL_KEYS = {
    "forward_positive": frozenset({"destination", "count"}),
    "exclusion": frozenset({"destination", "excluded_count", "external_count"}),
    "output_positive": frozenset({"destination", "cgroup", "count"}),
}
_RECORD_KEYS: dict[str, frozenset[str]] = {
    "table": frozenset({"name", "loaded", "active_before_child", "deleted"}),
    "environment": frozenset({"nft_version", "kernel", "daemon_cgroups"}),
    "window": frozenset(OBSERVATION_WINDOW),
    "child": frozenset({"ran", "exit_code", "timed_out", "cancelled", "timeout_s"}),
    "observed_report": frozenset({"sha256"}),
    "controls": frozenset({"interface", *_CONTROL_KEYS}),
    "counts": frozenset({"window", "forward_external", "forward_external_total", "daemon_external"}),
}
_TOP_KEYS = frozenset({"schema", "kind", "status", "reasons", "observer_sha256", "ruleset_sha256", *_RECORD_KEYS})
_STAMP = "%Y-%m-%dT%H:%M:%S.%fZ"
HEX64_RE = re.compile(r"[0-9a-f]{64}")


class DuplicateKeyError(ValueError):
    """A JSON object repeats a key, so the document is ambiguous."""


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise DuplicateKeyError(f"duplicate key {key!r}")
        seen[key] = value
    return seen


def parse_json(text: str) -> Any:
    """Parse strictly: duplicate object keys or unbounded nesting raise :class:`ValueError`."""
    try:
        return json.loads(text, object_pairs_hook=_no_duplicates)
    except RecursionError as exc:
        raise ValueError("JSON nesting is too deep") from exc


def load_json(path: Path) -> Any:
    return parse_json(path.read_text(encoding="utf-8"))


@dataclass(frozen=True)
class Scope:
    included: tuple[str, ...]
    required: tuple[str, ...]
    deferred: dict[str, str]
    catalog_module: dict[str, str]


def _owned_present(owned: str, present: frozenset[str]) -> bool:
    """``owned`` (a file, or a directory ending in ``/``) has a tracked file in ``present``."""
    path = owned.rstrip("/")
    return path in present or any(p.startswith(path + "/") for p in present)


def _included_modules(
    present: frozenset[str], modules: list[Any], catalog_module: dict[str, str], errors: list[str]
) -> tuple[list[str], set[str]]:
    """Included modules and all DAG module IDs; malformed DAG entries and owner mismatches are errors."""
    included: list[str] = []
    known: set[str] = set()
    for module in modules:
        mid = module.get("id") if isinstance(module, dict) else None
        owned = module.get("owned_paths") if isinstance(module, dict) else None
        paths = [p for p in owned if isinstance(p, str) and p] if isinstance(owned, list) else []
        if not isinstance(mid, str) or not isinstance(owned, list) or not paths or len(paths) != len(owned):
            errors.append(f"DAG module entry {module!r} is malformed (id and non-empty string owned_paths needed)")
            continue
        known.add(mid)
        case_ids = module.get("case_ids", [])
        if not isinstance(case_ids, list) or not all(isinstance(c, str) for c in case_ids):
            errors.append(f"DAG module {mid} has malformed case_ids {case_ids!r}")
            case_ids = []
        errors.extend(
            f"DAG lists {cid} under {mid}, catalog says {catalog_module.get(cid)!r}"
            for cid in case_ids
            if catalog_module.get(cid) != mid
        )
        if any(_owned_present(p, present) for p in paths):
            included.append(mid)
    return included, known


def _deferral_problem(entry: Any, known: set[str]) -> str:
    """Why a ``DEFERRED`` entry is malformed (empty when it has exactly the required fields)."""
    if not isinstance(entry, dict):
        return "not an object"
    missing = [f for f in DEFERRAL_TEXT_FIELDS if not (isinstance(entry.get(f), str) and entry[f].strip())]
    if missing:
        return "missing or empty " + ", ".join(missing)
    if _str_list(entry.get("until_included")) is None:
        return "until_included is not a list of module IDs"
    if set(entry) != DEFERRAL_FIELDS:
        return "unknown field(s) " + ", ".join(sorted(set(entry) - DEFERRAL_FIELDS))
    if entry["owner"] not in known:
        return f"owner {entry['owner']!r} is not a DAG module"
    return ""


def compute_scope(present: frozenset[str], catalog: Any, dag: Any, errors: list[str]) -> Scope:
    """Included modules, required DOCKER case IDs and active deferrals for the head tree ``present``."""
    cases = catalog.get("cases") if isinstance(catalog, dict) else None
    profiles = catalog.get("profiles") if isinstance(catalog, dict) else None
    modules = dag.get("modules") if isinstance(dag, dict) else None
    if not isinstance(cases, dict) or not isinstance(profiles, dict) or not isinstance(modules, list):
        errors.append("catalog 'cases'/'profiles' or DAG 'modules' is malformed")
        return Scope((), (), {}, {})
    catalog_module: dict[str, str] = {}
    docker: set[str] = set()
    for cid, info in cases.items():
        profile = info.get("profile") if isinstance(info, dict) else None
        if (
            not isinstance(info, dict)
            or not isinstance(info.get("module"), str)
            or not isinstance(profile, str)
            or profile not in profiles
        ):
            errors.append(f"catalog case {cid} is malformed or has an unknown profile: {info!r}")
            continue
        catalog_module[cid] = info["module"]
        if info["profile"] == "DOCKER":
            docker.add(cid)
    included, known = _included_modules(present, modules, catalog_module, errors)
    errors.extend(
        f"catalog DOCKER case {cid} belongs to {catalog_module[cid]}, which has no DAG entry"
        for cid in sorted(docker)
        if catalog_module[cid] not in known
    )
    deferred: dict[str, str] = {}
    for cid, entry in DEFERRED.items():
        problem = _deferral_problem(entry, known)
        if problem:
            errors.append(f"deferral {cid} is malformed: {problem}; it defers nothing")
            continue
        until = entry["until_included"]
        if cid not in docker or catalog_module.get(cid) != entry.get("module") or any(m not in known for m in until):
            errors.append(f"deferral {cid} is stale: not a catalog DOCKER case of {entry.get('module')}, or bad until")
            continue
        if entry["module"] not in included or (until and all(m in included for m in until)):
            continue  # not in this candidate, or its blocking modules are present: no deferral applies
        deferred[cid] = str(entry["reason"])
    required = sorted(cid for cid in docker if catalog_module[cid] in included and cid not in deferred)
    return Scope(tuple(included), tuple(required), deferred, catalog_module)


@dataclass
class Result:
    head: str
    expected_head: str
    scope: Scope
    head_tree: str = ""
    github_sha: str = ""
    rows: list[tuple[str, str, str, str, int]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    docker_server: str = ""
    observation: dict[str, Any] = field(default_factory=dict)

    @property
    def eligible(self) -> bool:
        return not self.errors


def _str_list(value: Any) -> list[str] | None:
    return value if isinstance(value, list) and all(isinstance(v, str) for v in value) else None


def _check_head(expected_head: str, actual_head: str, tracked_changes: list[str], errors: list[str]) -> None:
    if not SHA_RE.fullmatch(expected_head):
        errors.append(f"expected head {expected_head!r} is not a 40-hex commit SHA")
    elif actual_head != expected_head:
        errors.append(f"checked-out HEAD {actual_head!r} is not the expected head {expected_head}")
    if tracked_changes:
        shown = ", ".join(tracked_changes[:20]) + (" ..." if len(tracked_changes) > 20 else "")
        errors.append(f"the working tree differs from HEAD in {len(tracked_changes)} tracked path(s): {shown}")


def _docker_server(path: Path, errors: list[str]) -> str:
    server_version = ""
    try:
        version = load_json(path)
        server = version.get("Server") if isinstance(version, dict) else None
        value = server.get("Version") if isinstance(server, dict) else None
        server_version = value.strip() if isinstance(value, str) else ""
    except (OSError, ValueError) as exc:
        errors.append(f"docker version output {path} unreadable: {exc}")
    if not server_version:
        errors.append("no Docker server version recorded: no real Docker engine executed the tests")
    return server_version


def _load_report(path: Path, errors: list[str]) -> tuple[dict[str, Any] | None, dict[str, Any], list[Any]]:
    """The report object, its ``cases`` and its ``tests``; every structural defect is an error."""
    report: Any = None
    try:
        report = load_json(path)
    except FileNotFoundError:
        errors.append(f"{path} is missing: no DOCKER evidence report was written")
    except (OSError, ValueError) as exc:
        errors.append(f"{path} is not a well-formed, unambiguous JSON report: {exc}")
    if report is not None and not isinstance(report, dict):
        errors.append(f"{path} is not a JSON object")
        report = None
    if report is None:
        return None, {}, []
    if report.get("schema") != SCHEMA:
        errors.append(f"report schema is {report.get('schema')!r}, not {SCHEMA!r}")
    status = report.get("exit_status")
    if type(status) is not int or status != 0:
        errors.append(f"pytest exit_status is {status!r}, not 0")
    enabled = _str_list(report.get("enabled_profiles"))
    if enabled is None or "docker" not in enabled:
        errors.append(f"enabled_profiles is {report.get('enabled_profiles')!r}: the docker profile was not enabled")
    cases = report["cases"] if isinstance(report.get("cases"), dict) else {}
    if not isinstance(report.get("cases"), dict):
        errors.append("the report has no cases object")
    tests = report["tests"] if isinstance(report.get("tests"), list) else []
    if not isinstance(report.get("tests"), list):
        errors.append("the report has no tests list")
    if not tests:
        errors.append("the report records zero tests: no DOCKER case was exercised")
    return report, cases, tests


def _index_tests(tests: list[Any], errors: list[str]) -> dict[str, list[dict[str, Any]]]:
    """Well-formed test records by the case IDs they name; failures and duplicates are errors."""
    by_case: dict[str, list[dict[str, Any]]] = {}
    nodeids: Counter[str] = Counter()
    for record in tests:
        named = _str_list(record.get("cases")) if isinstance(record, dict) else None
        profiles = _str_list(record.get("profiles")) if isinstance(record, dict) else None
        nodeid = record.get("nodeid") if isinstance(record, dict) else None
        outcome = record.get("outcome") if isinstance(record, dict) else None
        if not isinstance(nodeid, str) or not nodeid or named is None or profiles is None or outcome not in OUTCOMES:
            errors.append(f"malformed tests[] record: {record!r}")
            continue
        nodeids[nodeid] += 1
        if outcome != "passed":
            reason = record.get("reason") or "no reason recorded"
            errors.append(f"{nodeid}: outcome {outcome!r} ({reason}); every docker test must pass")
        for cid in named:
            by_case.setdefault(cid, []).append(record)
    errors.extend(
        f"{nodeid}: reported {seen} times; the report is ambiguous"
        for nodeid, seen in sorted(nodeids.items())
        if seen > 1
    )
    return by_case


def _check_consistency(
    cases: dict[str, Any], by_case: dict[str, list[dict[str, Any]]], catalog_module: dict[str, str], errors: list[str]
) -> None:
    """Every reported case is a catalog case, and its aggregate matches the tests that name it."""
    for cid in sorted(set(cases) | set(by_case)):
        if cid not in catalog_module:
            errors.append(f"{cid}: not a case in the authoritative catalog; the report is ambiguous")
        if cid not in cases:
            errors.append(f"{cid}: named by tests[] but absent from cases{{}}; the report is inconsistent")
            continue
        info, recs = cases[cid], by_case.get(cid, [])
        if not isinstance(info, dict):
            errors.append(f"{cid}: malformed cases{{}} entry {info!r}")
            continue
        expected_outcomes = dict(Counter(str(r["outcome"]) for r in recs))
        if info.get("tests") != len(recs) or info.get("outcomes") != expected_outcomes:
            errors.append(
                f"{cid}: cases{{}} claims tests={info.get('tests')!r} outcomes={info.get('outcomes')!r}, "
                f"but tests[] holds {len(recs)} record(s) {expected_outcomes}; the report is inconsistent"
            )


def _check_cases(
    case_ids: list[str],
    scope: Scope,
    *,
    report: dict[str, Any] | None,
    cases: dict[str, Any],
    by_case: dict[str, list[dict[str, Any]]],
    errors: list[str],
    rows: list[tuple[str, str, str, str, int]],
) -> None:
    for cid in case_ids:
        module = scope.catalog_module[cid]
        info = cases.get(cid)
        docker_passed = sum(1 for r in by_case.get(cid, []) if "DOCKER" in r["profiles"] and r["outcome"] == "passed")
        if report is None:
            rows.append((cid, module, "NO REPORT", "-", 0))
            continue
        if not isinstance(info, dict):
            errors.append(f"{cid} ({module}): required case missing from the report")
            rows.append((cid, module, "MISSING", "-", docker_passed))
            continue
        verdict, tests, outcomes = info.get("result"), info.get("tests"), info.get("outcomes")
        if verdict != "PASS":
            errors.append(f"{cid}: result {verdict!r}, not 'PASS'")
        if type(tests) is not int or tests < 1 or not (isinstance(outcomes, dict) and set(outcomes) == {"passed"}):
            errors.append(f"{cid}: tests={tests!r} outcomes={outcomes!r} are not >= 1 test, all passed")
        if docker_passed < 1:
            errors.append(f"{cid}: no tests[] record with profile DOCKER and outcome 'passed'")
        rows.append((cid, module, str(verdict), str(tests), docker_passed))


def _check_required(
    scope: Scope,
    report: dict[str, Any] | None,
    cases: dict[str, Any],
    by_case: dict[str, list[dict[str, Any]]],
    result: Result,
) -> None:
    """Every required case that needs no host observation, from the main report."""
    main = [cid for cid in scope.required if cid not in OBSERVATION_REQUIRED]
    _check_cases(main, scope, report=report, cases=cases, by_case=by_case, errors=result.errors, rows=result.rows)


def _obj(container: dict[str, Any], key: str) -> dict[str, Any]:
    value = container.get(key)
    return value if isinstance(value, dict) else {}


def _count(value: Any) -> int | None:
    return value if type(value) is int and value >= 0 else None


def _stamp(value: Any) -> datetime | None:
    try:
        return datetime.strptime(value, _STAMP) if isinstance(value, str) else None
    except ValueError:
        return None


def _check_window(record: dict[str, Any], errors: list[str]) -> None:
    window = _obj(record, "window")
    stamps = [_stamp(window.get(key)) for key in OBSERVATION_WINDOW]
    if any(s is None for s in stamps):
        missing = [k for k, s in zip(OBSERVATION_WINDOW, stamps, strict=True) if s is None]
        errors.append(f"the observation window is unbounded: no UTC timestamp for {', '.join(missing)}")
        return
    ordered = [s for s in stamps if s is not None]
    if any(later < earlier for earlier, later in itertools.pairwise(ordered)):
        errors.append("the observation window is unbounded: its timestamps are out of order")
    elif (ordered[-1] - ordered[0]).total_seconds() > OBSERVATION_MAX_WINDOW_S:
        errors.append(f"the observation window is unbounded: longer than {OBSERVATION_MAX_WINDOW_S} s")


def _check_controls(record: dict[str, Any], errors: list[str]) -> None:
    controls = _obj(record, "controls")
    fwd, excl, out = (_obj(controls, k) for k in ("forward_positive", "exclusion", "output_positive"))
    if (_count(fwd.get("count")) or 0) < 1:
        errors.append(f"forward positive control counted {fwd.get('count')!r}, not >= 1: the forward hook is not live")
    if _count(excl.get("external_count")) != 0:
        errors.append(f"exclusion control counted {excl.get('external_count')!r} as external, not 0")
    if (_count(excl.get("excluded_count")) or 0) < 1:
        errors.append("exclusion control was not seen in the local-destination branch: the exclusion is unproven")
    if (_count(out.get("count")) or 0) < 1:
        errors.append(f"output positive control counted {out.get('count')!r}, not >= 1: the daemon rule is not live")


def _check_counts(record: dict[str, Any], errors: list[str]) -> None:
    counts = _obj(record, "counts")
    per_iface = counts.get("forward_external")
    if not isinstance(per_iface, dict) or not all(_count(v) is not None for v in per_iface.values()):
        errors.append("the per-interface forward-external counts are missing or malformed")
    else:
        leaked = sorted(f"{iface}={n}" for iface, n in per_iface.items() if n)
        if leaked:
            errors.append(f"forward-external packets during the observed child: {', '.join(leaked)}")
    if _count(counts.get("forward_external_total")) != 0:
        errors.append(f"forward-external total during the observed child is {counts.get('forward_external_total')!r}")
    if _count(counts.get("daemon_external")) != 0:
        errors.append(f"daemon-external packets during the observed child: {counts.get('daemon_external')!r}")


def _check_closed(record: dict[str, Any], errors: list[str]) -> None:
    """The record has exactly the observer's keys at every level; anything else is refused."""
    unknown = sorted(set(record) - _TOP_KEYS)
    missing = sorted(_TOP_KEYS - set(record))
    for key, allowed in _RECORD_KEYS.items():
        node = record.get(key)
        if isinstance(node, dict):
            unknown += [f"{key}.{k}" for k in sorted(set(node) - allowed)]
            missing += [f"{key}.{k}" for k in sorted(allowed - set(node))]
    controls = _obj(record, "controls")
    for key, allowed in _CONTROL_KEYS.items():
        node = controls.get(key)
        if isinstance(node, dict):
            unknown += [f"controls.{key}.{k}" for k in sorted(set(node) - allowed)]
            missing += [f"controls.{key}.{k}" for k in sorted(allowed - set(node))]
    if unknown:
        errors.append("the record has unknown key(s) " + ", ".join(unknown) + "; the schema is closed")
    if missing:
        errors.append("the record lacks key(s) " + ", ".join(missing))


def check_observation_record(
    record: Any, *, kind: str, observed_report_sha256: str | None, observer_sha256: str | None
) -> list[str]:
    """Every reason the record does not prove a live, clean, bounded observation (pure)."""
    if not isinstance(record, dict):
        return ["the observation record is not a JSON object"]
    errors: list[str] = []
    _check_closed(record, errors)
    if record.get("schema") != OBSERVATION_SCHEMA or record.get("kind") != kind:
        errors.append(f"record schema/kind is {record.get('schema')!r}/{record.get('kind')!r}, not {kind}")
    if record.get("status") != "ACTIVE":
        reasons = record.get("reasons")
        why = "; ".join(str(r) for r in reasons[:5]) if isinstance(reasons, list) and reasons else "no reason recorded"
        errors.append(f"observation status is {record.get('status')!r}, not 'ACTIVE': {why}")
    elif record.get("reasons") != []:
        errors.append(f"status ACTIVE with reasons {record.get('reasons')!r}: an ACTIVE record has none")
    bound = _obj(record, "observed_report")
    if observed_report_sha256 is None or bound.get("sha256") != observed_report_sha256:
        errors.append(f"the record binds observed report sha256 {bound.get('sha256')!r}, not the supplied report's")
    if observer_sha256 is None:
        errors.append("the trusted observer was not supplied to the judge (--observer)")
    elif record.get("observer_sha256") != observer_sha256:
        errors.append("the record was not written by the trusted observer (observer_sha256 differs)")
    if not (isinstance(record.get("ruleset_sha256"), str) and HEX64_RE.fullmatch(record["ruleset_sha256"])):
        errors.append("the record has no ruleset sha256")
    table = _obj(record, "table")
    if table.get("name") != OBSERVATION_TABLE:
        errors.append(f"the record names table {table.get('name')!r}, not {OBSERVATION_TABLE!r}")
    if table.get("deleted") is not True:
        errors.append("the observation table was not deleted after the observed child")
    if table.get("loaded") is not True or table.get("active_before_child") is not True:
        errors.append("the observation table was not loaded and active before the observed child started")
    environment = _obj(record, "environment")
    if DOCKER_DAEMON_CGROUP not in (_str_list(environment.get("daemon_cgroups")) or []):
        errors.append(f"the daemon rule did not match {DOCKER_DAEMON_CGROUP}")
    child = _obj(record, "child")
    if child.get("ran") is not True or _count(child.get("exit_code")) != 0 or child.get("timed_out") is not False:
        errors.append(f"the observed child did not run to exit 0 without timeout: {child!r}")
    if child.get("cancelled") is not False:
        errors.append("the observed child was cancelled")
    _check_window(record, errors)
    _check_controls(record, errors)
    _check_counts(record, errors)
    return errors


def _sha256_file(path: Path | None) -> str | None:
    if path is None:
        return None
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _load_observation(path: Path | None, errors: list[str]) -> Any:
    if path is None:
        errors.append("no egress observation record was supplied (--observation)")
        return None
    try:
        data = path.read_bytes()
    except OSError as exc:
        errors.append(f"the egress observation record {path} is missing or unreadable: {exc}")
        return None
    if len(data) > OBSERVATION_MAX_BYTES:
        errors.append(f"the egress observation record is {len(data)} bytes, over {OBSERVATION_MAX_BYTES}")
        return None
    try:
        return parse_json(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        errors.append(f"the egress observation record is not well-formed, unambiguous JSON: {exc}")
        return None


def _check_observed(
    scope: Scope,
    main_cases: dict[str, Any],
    main_by_case: dict[str, list[dict[str, Any]]],
    paths: tuple[Path | None, Path | None, Path | None],
    result: Result,
) -> None:
    """Required cases in ``OBSERVATION_REQUIRED``: evidence only from the observed report and record."""
    observed_path, observation_path, observer_path = paths
    needed = [cid for cid in scope.required if cid in OBSERVATION_REQUIRED]
    result.observation = {"required_cases": needed}
    if not needed:
        return
    errors = result.errors
    errors.extend(
        f"{cid}: evidence is in the main report; a case requiring host observation "
        f"({OBSERVATION_REQUIRED[cid]}) must be evidenced only by the observed report"
        for cid in needed
        if cid in main_cases or cid in main_by_case
    )
    sub: list[str] = []
    if observed_path is None:
        sub.append("no observed report was supplied (--observed-report)")
        report: dict[str, Any] | None = None
        cases: dict[str, Any] = {}
        by_case: dict[str, list[dict[str, Any]]] = {}
    else:
        report, cases, tests = _load_report(observed_path, sub)
        by_case = _index_tests(tests, sub)
        _check_consistency(cases, by_case, scope.catalog_module, sub)
        sub.extend(
            f"{cid}: does not require host observation; the observed step holds only host_observation tests"
            for cid in sorted(set(cases) | set(by_case))
            if cid not in OBSERVATION_REQUIRED
        )
    _check_cases(needed, scope, report=report, cases=cases, by_case=by_case, errors=sub, rows=result.rows)
    errors.extend("observed report: " + e for e in sub)
    record = _load_observation(observation_path, errors)
    observed_sha = _sha256_file(observed_path)
    observer_sha = _sha256_file(observer_path)
    result.observation.update(
        observed_report_sha256=observed_sha,
        observer_sha256=observer_sha,
        status=record.get("status") if isinstance(record, dict) else None,
    )
    if record is None:
        return
    for cid in needed:
        problems = check_observation_record(
            record, kind=OBSERVATION_REQUIRED[cid], observed_report_sha256=observed_sha, observer_sha256=observer_sha
        )
        errors.extend(f"{cid}: host observation: {p}" for p in problems)


def validate(
    *,
    report_path: Path,
    expected_head: str,
    actual_head: str,
    docker_version_path: Path,
    present_paths: frozenset[str],
    catalog: Any,
    dag: Any,
    tracked_changes: list[str] | None = None,
    head_tree: str = "",
    github_sha: str = "",
    errors: list[str] | None = None,
    observed_report_path: Path | None = None,
    observation_path: Path | None = None,
    observer_path: Path | None = None,
) -> Result:
    """Judge a report; ``present_paths``, ``catalog`` and ``dag`` must come from the verified head."""
    errors = [] if errors is None else errors
    scope = compute_scope(present_paths, catalog, dag, errors)
    result = Result(
        head=actual_head, expected_head=expected_head, scope=scope, head_tree=head_tree, github_sha=github_sha
    )
    result.errors = errors
    _check_head(expected_head, actual_head, tracked_changes or [], errors)
    result.docker_server = _docker_server(docker_version_path, errors)
    report, cases, tests = _load_report(report_path, errors)
    by_case = _index_tests(tests, errors)
    _check_consistency(cases, by_case, scope.catalog_module, errors)
    _check_required(scope, report, cases, by_case, result)
    _check_observed(scope, cases, by_case, (observed_report_path, observation_path, observer_path), result)
    return result


def _git(root: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    """Run git without replace objects; a missing git or a timeout is an empty, failed result."""
    argv = ["git", "--no-replace-objects", "-C", str(root), *args]
    try:
        return subprocess.run(argv, capture_output=True, timeout=GIT_TIMEOUT_S, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return subprocess.CompletedProcess(argv, 127, b"", str(exc).encode("utf-8", "replace"))


@dataclass(frozen=True)
class HeadFacts:
    head: str
    tree: str
    paths: frozenset[str]
    tracked_changes: list[str]
    catalog: Any
    dag: Any
    errors: list[str]


def head_facts(root: Path, catalog_override: Path | None = None, dag_override: Path | None = None) -> HeadFacts:
    """Everything the scope needs, read from the HEAD commit of ``root`` (never the working tree)."""
    errors: list[str] = []
    head_proc = _git(root, "rev-parse", "--verify", "HEAD^{commit}")
    head = head_proc.stdout.decode("ascii", "replace").strip() if head_proc.returncode == 0 else ""
    if not head:
        errors.append("git cannot resolve HEAD in the workspace")
        return HeadFacts("", "", frozenset(), [], {}, {}, errors)
    tree_proc = _git(root, "rev-parse", f"{head}^{{tree}}")
    tree = tree_proc.stdout.decode("ascii", "replace").strip()
    listing = _git(root, "ls-tree", "-r", "-z", "--name-only", "--full-tree", head)
    paths = frozenset(p.decode("utf-8", "surrogateescape") for p in listing.stdout.split(b"\0") if p)
    if listing.returncode != 0 or not paths:
        errors.append(f"git ls-tree of {head} failed or listed nothing")
    status = _git(root, "status", "--porcelain=v1", "-z", "--untracked-files=no", "--ignore-submodules=none")
    if status.returncode != 0:
        errors.append("git status failed: the working tree cannot be compared with HEAD")
    changes = sorted(e[3:].decode("utf-8", "surrogateescape") for e in status.stdout.split(b"\0") if len(e) > 3)

    def at_head(rel: str, override: Path | None) -> Any:
        try:
            if override is not None:
                return load_json(override)
            shown = _git(root, "show", f"{head}:{rel}")
            if shown.returncode != 0:
                errors.append(f"{rel} is not in {head}")
                return {}
            return parse_json(shown.stdout.decode("utf-8"))
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            errors.append(f"{rel} at {head} unreadable: {exc}")
            return {}

    return HeadFacts(head, tree, paths, changes, at_head(CATALOG, catalog_override), at_head(DAG, dag_override), errors)


def render(result: Result) -> str:
    scope = result.scope
    verdict = (
        f"DOCKER evidence: PASS {len(scope.required)}/{len(scope.required)} required cases on {result.head}"
        if result.eligible
        else f"DOCKER evidence: FAIL, {len(result.errors)} violation(s) on {result.head or 'UNKNOWN'}"
    )
    lines = [
        f"- GITHUB_SHA: {result.github_sha or '-'}",
        f"- HEAD: {result.head or 'UNKNOWN'}",
        f"- HEAD^{{tree}}: {result.head_tree or 'UNKNOWN'}",
        f"- EXPECTED_HEAD: {result.expected_head}",
        f"- Docker server: {result.docker_server or 'NONE'}",
        f"- included modules ({len(scope.included)}): {', '.join(scope.included)}",
        f"- required DOCKER cases: {len(scope.required)}",
        "",
        "| case | module | result | tests | passed DOCKER records |",
        "|---|---|---|---|---|",
        *(f"| {c} | {m} | {r} | {t} | {d} |" for c, m, r, t, d in result.rows),
    ]
    observed = result.observation.get("required_cases") or []
    lines += [
        "",
        f"- host observation (OBSERVATION_REQUIRED): required for {', '.join(observed)}; record status "
        f"{result.observation.get('status')!r}"
        if observed
        else "- host observation (OBSERVATION_REQUIRED): not required (every such case is deferred or not included)",
    ]
    if scope.deferred:
        lines += ["", "Deferred catalog DOCKER cases (not required, not passed):", ""]
        lines += [f"- {cid} ({scope.catalog_module[cid]}): {why}" for cid, why in sorted(scope.deferred.items())]
    lines += ["", *(f"- violation: {e}" for e in result.errors), "", f"**{verdict}**"]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """Run the check; any unexpected failure is reported as a violation and exits 1."""
    reconfigure = getattr(sys.stdout, "reconfigure", None)
    if reconfigure is not None:
        reconfigure(errors="backslashreplace")
    try:
        return _main(argv)
    except Exception as exc:  # noqa: BLE001 - fail closed with a visible reason, never a traceback-only exit
        print(f"::error title=DOCKER evidence::internal error {type(exc).__name__}: {exc}")
        print("**DOCKER evidence: FAIL, internal error**")
        return 1


def _main(argv: list[str] | None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--expected-head", required=True)
    parser.add_argument("--docker-version", type=Path, required=True)
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--catalog", type=Path, help="local experiments only; CI reads the catalog from HEAD")
    parser.add_argument("--dag", type=Path, help="local experiments only; CI reads the DAG from HEAD")
    parser.add_argument("--observed-report", type=Path, help="observed-report.json of the host-observed step")
    parser.add_argument("--observation", type=Path, help="egress-observation.json written by the observer")
    parser.add_argument("--observer", type=Path, help="the trusted (base-revision) tools/egress_observer.py")
    parser.add_argument("--summary", type=Path)
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--release", action="store_true", help="judge a release candidate (release checklist)")
    parser.add_argument("--remote-http-conclusion", help="--release: the remote-http job conclusion")
    parser.add_argument("--remote-http-sha", help="--release: the commit the remote-http job ran on")
    args = parser.parse_args(argv)
    facts = head_facts(args.root, args.catalog, args.dag)
    release_errors: list[str] = []
    if args.release:
        release_scope = compute_scope(facts.paths, facts.catalog, facts.dag, [])  # validate reports its errors
        release_errors = (
            release_module_blockers(facts.dag, release_scope.included)
            + release_blockers(DEFERRED)
            + remote_http_blockers(args.remote_http_conclusion, args.remote_http_sha, args.expected_head)
        )
    result = validate(
        report_path=args.report,
        expected_head=args.expected_head,
        actual_head=facts.head,
        docker_version_path=args.docker_version,
        present_paths=facts.paths,
        catalog=facts.catalog,
        dag=facts.dag,
        tracked_changes=facts.tracked_changes,
        head_tree=facts.tree,
        github_sha=os.environ.get("GITHUB_SHA", ""),
        errors=[*facts.errors, *release_errors],
        observed_report_path=args.observed_report,
        observation_path=args.observation,
        observer_path=args.observer,
    )
    text = render(result)
    print(text)
    if args.summary:
        with args.summary.open("a", encoding="utf-8") as summary:
            summary.write("### DOCKER evidence accounting\n\n" + text + "\n\n")
    if args.json_out:
        payload = {
            "eligible": result.eligible,
            "github_sha": result.github_sha,
            "head": result.head,
            "head_tree": result.head_tree,
            "expected_head": result.expected_head,
            "docker_server": result.docker_server,
            "included_modules": list(result.scope.included),
            "required": [
                {"case": c, "module": m, "result": r, "tests": t, "passed_docker_records": d}
                for c, m, r, t, d in result.rows
            ],
            "deferred": result.scope.deferred,
            "observation": result.observation,
            "violations": result.errors,
        }
        args.json_out.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    for error in result.errors:
        print("::error title=DOCKER evidence::" + error.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A"))
    return 0 if result.eligible else 1


if __name__ == "__main__":
    sys.exit(main())
