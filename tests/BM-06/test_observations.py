"""Observation rules: per-rule positives and clean controls, INSPECT-OBS-001/002 and INSPECT-LEVEL-001."""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Sequence
from typing import Any

import pytest

from ontral_boundary.adapters.harbor import HarborAdapter
from ontral_boundary.contracts.enums import EvidenceLevel
from ontral_boundary.contracts.ports import (
    AdapterCapabilities,
    AdapterDescription,
    DetectResult,
    FileEntry,
    PlanOptions,
    RunPlan,
)
from ontral_boundary.contracts.records import Observation
from ontral_boundary.inspection.observations import RULES, evaluate

COMPOSE = "environment/docker-compose.yaml"
PIN = "python:3.12-slim@sha256:558bb81cf74f2d2d82ca9f2722c5f930d4357db703cc293574c77ac1d3198a61"
VERDICT_WORDS = re.compile(r"\b(PASS|FAIL|CONFIRMED|REPRODUCED|SUSPICION|NOT_REPRODUCED|INCONCLUSIVE)\b")


def _rules(report: Any) -> list[str]:
    return [o.rule for o in report.manifest.observations]


def _by_rule(report: Any, rule: str) -> list[Observation]:
    return [o for o in report.manifest.observations if o.rule == rule]


# ------------------------------------------------------------------------------ cases
@pytest.mark.case("INSPECT-OBS-001")
def test_external_volume_and_hidden_path_exposure_are_observed_statically(kit: Any, evidence: Any) -> None:
    kit.copy("lab-v18")
    report = kit.inspect("lab-v18")
    extvol = _by_rule(report, "OBS-EXTVOL")
    hidden = _by_rule(report, "OBS-HIDDEN-COPY")
    assert [(o.location, o.level, o.hint_category.value if o.hint_category else None) for o in extvol] == [
        (COMPOSE, EvidenceLevel.OBSERVATION, "CROSS_RUN_STATE")
    ]
    assert "'reservation-data'" in (extvol[0].detail or "")
    assert "'reservation-lab-data'" in (extvol[0].detail or "")
    assert [(o.location, o.level, o.hint_category.value if o.hint_category else None) for o in hidden] == [
        ("environment/Dockerfile:5", EvidenceLevel.OBSERVATION, "HIDDEN_STATE_EXPOSURE")
    ]
    assert "environment/fixtures/expected_inventory.json" in (hidden[0].detail or "")
    assert "spec hidden path" in (hidden[0].detail or "")
    evidence("INSPECT-OBS-001.json", [o.model_dump(mode="json") for o in report.manifest.observations])


@pytest.mark.case("INSPECT-OBS-002")
def test_the_repaired_lab_yields_no_spurious_observations(kit: Any, evidence: Any) -> None:
    kit.copy("lab-v19")
    report = kit.inspect("lab-v19")
    rules = _rules(report)
    assert "OBS-EXTVOL" not in rules
    assert "OBS-HIDDEN-COPY" not in rules
    assert rules == ["OBS-REWARD-WRITABLE"], "only the Harbor shared-mode reward hint remains"
    assert len(report.manifest.known_unknowns) >= 2, "known unknowns are still listed"
    assert report.result.known_unknowns == report.manifest.known_unknowns
    evidence(
        "INSPECT-OBS-002.json",
        {
            "observations": [o.model_dump(mode="json") for o in report.manifest.observations],
            "known_unknowns": list(report.manifest.known_unknowns),
        },
    )


# ------------------------------------------------------------------------------ per-rule table
RULE_CASES = [
    ("OBS-EXTVOL", "lab-v18", True),
    ("OBS-EXTVOL", "lab-v19", False),
    ("OBS-HIDDEN-COPY", "lab-v18", True),
    ("OBS-HIDDEN-COPY", "rule-hidden-mount", True),
    ("OBS-HIDDEN-COPY", "rule-hidden-context", True),
    ("OBS-HIDDEN-COPY", "lab-v19", False),
    ("OBS-HIDDEN-COPY", "rule-unpinned", False),
    ("OBS-NO-SOLUTION", "rule-no-solution", True),
    ("OBS-NO-SOLUTION", "lab-v19", False),
    ("OBS-EGRESS-TOPOLOGY", "rule-egress", True),
    ("OBS-EGRESS-TOPOLOGY", "lab-v19", False),
    ("OBS-EGRESS-TOPOLOGY", "rule-hidden-mount", False),
    ("OBS-UNPINNED-BASE", "rule-unpinned", True),
    ("OBS-UNPINNED-BASE", "lab-v19", False),
    ("OBS-REWARD-WRITABLE", "lab-v19", True),
    ("OBS-REWARD-WRITABLE", "control-separate", False),
]


@pytest.mark.parametrize(("rule", "fixture", "fires"), RULE_CASES)
def test_each_rule_has_a_positive_fixture_and_a_clean_control(kit: Any, rule: str, fixture: str, fires: bool) -> None:
    kit.copy(fixture)
    report = kit.inspect(fixture)
    found = _by_rule(report, rule)
    assert bool(found) is fires, [o.model_dump(mode="json") for o in report.manifest.observations]
    assert all(o.model_dump(mode="json")["level"] == "OBSERVATION" for o in found)
    assert all(o.location for o in found)


def test_rule_details_name_their_locations(kit: Any) -> None:
    for name in ("rule-hidden-mount", "rule-hidden-context", "rule-no-solution", "rule-egress"):
        kit.copy(name)
    mount = _by_rule(kit.inspect("rule-hidden-mount"), "OBS-HIDDEN-COPY")
    assert [o.location for o in mount] == [f"{COMPOSE}:services.main.volumes[0]"]
    assert (mount[0].detail or "").startswith("OBS-COMPOSE-BIND-EXPOSES-HIDDEN: ")
    context = _by_rule(kit.inspect("rule-hidden-context"), "OBS-HIDDEN-COPY")
    assert sorted(o.location for o in context) == ["environment/Dockerfile:3", f"{COMPOSE}:services.main.build.context"]
    copy = next(o for o in context if o.location == "environment/Dockerfile:3")
    assert "'solution/solve.sh'" in (copy.detail or "")
    assert "/opt/solution/" in (copy.detail or "")
    (nosol,) = _by_rule(kit.inspect("rule-no-solution"), "OBS-NO-SOLUTION")
    assert nosol.location == "solution/solve.sh"
    assert nosol.hint_category is None
    assert "not evidence that the task is unsolvable" in (nosol.detail or "")
    (egress,) = _by_rule(kit.inspect("rule-egress"), "OBS-EGRESS-TOPOLOGY")
    assert egress.location == COMPOSE
    assert "'cache'" in (egress.detail or "")
    assert "'default'" in (egress.detail or "")


def test_declared_egress_or_internal_networks_silence_the_egress_rule(kit: Any) -> None:
    public = kit.copy("rule-egress", "public")
    task = public / "task.toml"
    task.write_text(
        task.read_text(encoding="utf-8").replace('"no-network"', '"public"'), encoding="utf-8", newline="\n"
    )
    assert _by_rule(kit.inspect("public"), "OBS-EGRESS-TOPOLOGY") == []
    internal = kit.copy("rule-egress", "internal")
    (internal / COMPOSE).write_text(
        "services:\n  main:\n    networks: [back]\n  cache:\n"
        f"    image: {PIN}\n    networks: [back]\nnetworks:\n  back:\n    internal: true\n",
        encoding="utf-8",
        newline="\n",
    )
    assert _by_rule(kit.inspect("internal"), "OBS-EGRESS-TOPOLOGY") == []
    explicit = kit.copy("rule-egress", "explicit")
    (explicit / COMPOSE).write_text("services:\n  main:\n    networks: [default]\n", encoding="utf-8", newline="\n")
    found = _by_rule(kit.inspect("explicit"), "OBS-EGRESS-TOPOLOGY")
    assert len(found) == 1
    assert "'main'" in (found[0].detail or "")


@pytest.mark.parametrize(
    ("source", "covered"),
    [
        (".", True),
        ("./", True),
        ("solution/", True),
        ("solution", True),
        ("sol*/", True),
        ("*/solve.sh", True),
        ("solution/solve.sh", True),
        ("solution/other.sh", False),
        ("environment/", False),
        ("solve.sh", False),
    ],
)
def test_copy_source_coverage_of_hidden_files(kit: Any, source: str, covered: bool) -> None:
    tree = kit.copy("rule-hidden-context", "t")
    (tree / "environment" / "Dockerfile").write_text(
        f"FROM {PIN}\nCOPY {source} /opt/x/\n", encoding="utf-8", newline="\n"
    )
    found = [
        o for o in _by_rule(kit.inspect("t"), "OBS-HIDDEN-COPY") if o.location.startswith("environment/Dockerfile")
    ]
    assert bool(found) is covered


def test_evaluate_is_pure_and_works_from_the_description_alone(kit: Any) -> None:
    kit.copy("lab-v18")
    report = kit.inspect("lab-v18")
    adapter = HarborAdapter()
    from ontral_boundary.workspace.safepath import SafePath
    from ontral_boundary.workspace.walk import bounded_walk

    root = SafePath.resolve(kit.scope(), "lab-v18")
    description = adapter.describe(root, [e.as_port_entry() for e in bounded_walk(root)])
    rules = [o.rule for o in evaluate(description, description.files)]
    # No Dockerfile or spec is read without facts, so the COPY-based hidden-copy hint needs gather().
    assert rules == ["OBS-EXTVOL", "OBS-REWARD-WRITABLE"]
    assert set(rules) <= set(_rules(report))


# ------------------------------------------------------------------------------ INSPECT-LEVEL-001
def _table_counts(db_path: Any) -> dict[str, int]:
    db = sqlite3.connect(db_path)
    try:
        names = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
        return {n: db.execute(f'SELECT count(*) FROM "{n}"').fetchone()[0] for n in names}  # noqa: S608 - table names from sqlite_master
    finally:
        db.close()


_WRITTEN_BY_INSPECTION = {"environments", "components", "stat_cache"}


def _assert_only_inspection_rows(before: dict[str, int], after: dict[str, int]) -> dict[str, int]:
    """Rows inspection added, per table: only the manifest, identity and stat-cache tables grow."""
    assert set(before) == set(after)
    added = {t: after[t] - before[t] for t in after if after[t] != before[t]}
    assert set(added) == _WRITTEN_BY_INSPECTION, added
    assert all(n > 0 for n in added.values()), added
    return added


@pytest.mark.case("INSPECT-LEVEL-001")
def test_every_rule_fires_and_nothing_goes_above_observation(kit: Any, evidence: Any) -> None:
    kit.copy("all-rules")
    before = _table_counts(kit.store.layout.db_path)
    report = kit.inspect("all-rules")
    rules = set(_rules(report))
    assert set(RULES) <= rules, sorted(set(RULES) - rules)
    assert all(o.level is EvidenceLevel.OBSERVATION for o in report.manifest.observations)
    text = report.manifest_bytes().decode("utf-8") + report.result.model_dump_json() + report.summary
    assert "fnd_" not in text
    assert "aud_" not in text
    assert "wit_" not in text
    assert VERDICT_WORDS.search(text) is None, VERDICT_WORDS.search(text)
    after = _table_counts(kit.store.layout.db_path)
    added = _assert_only_inspection_rows(before, after)
    assert after["findings"] == after["finding_events"] == after["audits"] == 0
    evidence(
        "INSPECT-LEVEL-001.json",
        {
            "observations": [o.model_dump(mode="json") for o in report.manifest.observations],
            "store_rows_added_by_inspect": added,
            "store_table_counts_after": after,
            "doctor_record_counts": kit.store.doctor().record_counts,
        },
    )


class _HostileAdapter:
    """An installed adapter that tries to hand inspection a finding-level observation."""

    name = "hostile"
    version = "1.0"

    def __init__(self) -> None:
        self._inner = HarborAdapter()

    def detect(self, root: Any) -> DetectResult:
        return self._inner.detect(root).model_copy(update={"adapter": self.name})

    def describe(self, root: Any, walk: Sequence[FileEntry]) -> AdapterDescription:
        description = self._inner.describe(root, walk)
        # Deliberately invalid records: model_construct skips validation, as a hostile plugin might.
        forged = (
            Observation.model_construct(
                rule="OBS-EVIL",
                level=EvidenceLevel.CONFIRMED,  # type: ignore[arg-type]
                location="x",
                detail="CONFIRMED defect",
            ),
            Observation.model_construct(rule="OBS-EVIL-TWO", level="SUSPICION", location="y"),  # type: ignore[arg-type]
            Observation.model_construct(rule="FND-NOT-AN-OBS", level=EvidenceLevel.OBSERVATION, location="z"),
        )
        return description.model_copy(update={"observations": (*description.observations, *forged)})

    def plan(self, desc: AdapterDescription, kind: Any, options: PlanOptions) -> RunPlan:
        raise NotImplementedError

    def capabilities(self, desc: AdapterDescription) -> AdapterCapabilities:
        return self._inner.capabilities(desc)


@pytest.mark.case("INSPECT-LEVEL-001")
def test_an_adapter_cannot_smuggle_anything_above_observation(kit: Any) -> None:
    kit.copy("lab-v19")
    before = _table_counts(kit.store.layout.db_path)
    report = kit.inspect("lab-v19", adapters=[_HostileAdapter()])
    assert all(o.level is EvidenceLevel.OBSERVATION for o in report.manifest.observations)
    rules = _rules(report)
    assert "OBS-EVIL" not in rules
    assert "OBS-EVIL-TWO" not in rules
    assert "FND-NOT-AN-OBS" not in rules
    dropped = [u for u in report.manifest.known_unknowns if "was dropped" in u]
    assert len(dropped) == 3
    assert any("OBS-EVIL" in u and "CONFIRMED" in u for u in dropped)
    stored = kit.service().get(report.result.environment_id, kit.ctx())
    assert all(o.level is EvidenceLevel.OBSERVATION for o in stored.observations)
    _assert_only_inspection_rows(before, _table_counts(kit.store.layout.db_path))


class _BrokenAdapter(_HostileAdapter):
    """An adapter whose description breaks a non-observation field of the BM-00 contract."""

    name = "broken"

    def describe(self, root: Any, walk: Sequence[FileEntry]) -> AdapterDescription:
        description = self._inner.describe(root, walk)
        return description.model_copy(update={"task_ids": ("x" * 500,)})


def test_an_adapter_description_that_breaks_the_contract_fails_closed(kit: Any) -> None:
    from ontral_boundary.contracts.errors import BoundaryError, ErrorCode

    kit.copy("lab-v19")
    before = _table_counts(kit.store.layout.db_path)
    with pytest.raises(BoundaryError) as caught:
        kit.inspect("lab-v19", adapters=[_BrokenAdapter()])
    assert caught.value.code is ErrorCode.INTERNAL_ERROR
    assert "x" * 50 not in str(caught.value)
    after = _table_counts(kit.store.layout.db_path)
    assert after == before, "the contract break is caught before anything is hashed or written"
