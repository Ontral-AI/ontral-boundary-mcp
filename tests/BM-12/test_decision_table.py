"""Exhaustive decision tables for the pure decision function (DIFF-PARAM-001 and the frozen table).

The expected roles come from the frozen table's literal text (copied below from BUILD_PROMPT
"Schemas"), parsed here independently of ``diff.dependencies.RULES``. The expected decision is
computed by :func:`expected`, a direct transcription of the decision table:

any changed D -> INVALID; tracking PARTIAL, an unclassified runtime input that a runtime item may
depend on, or (runtime evidence) images neither pinned nor verified -> UNKNOWN; only P changed ->
RERUN; otherwise REUSE.

Every evidence row x every component class x change/no change x tracking x image state is decided.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from itertools import product
from typing import Any

import pytest

from ontral_boundary.contracts.enums import ComponentClass, DiffDecision, Property
from ontral_boundary.contracts.ids import IdentityFile, derive_component_digests
from ontral_boundary.contracts.records import EvidenceItem
from ontral_boundary.diff.changes import ChangeSet, FileRow, RuntimeInputs, compute, compute_components
from ontral_boundary.diff.decide import decide
from ontral_boundary.diff.dependencies import RULES

C = ComponentClass
FROZEN_HEADER = (
    "| Evidence | TASK_DEFINITION | INSTRUCTION | TESTS/GRADER | REFERENCE_SOLUTION "
    "| RUNTIME_IMAGE | RUNTIME_TOPOLOGY | ORACLE | SPEC |"
)
FROZEN_TABLE = (
    FROZEN_HEADER
    + """
| TASK_SOLVABILITY | D | P | D | D | D | D | D | D |
| REWARD_SOUNDNESS | D | P | D | P | D | D | D | D |
| GRADER_CONSISTENCY | P | — | D | P | D | P | — | P |
| DETERMINISM | P | — | D | D | D | D | P | P |
| PERSISTENCE, CROSS_RUN_ISOLATION | P | — | — | — | D | D | — | D |
| UNDECLARED_EGRESS | D | — | — | — | P | D | — | D |
| HIDDEN_STATE_SEPARATION | — | — | P | P | D | D | P | D |
| RESET_INTEGRITY | — | — | — | — | D | D | — | D |
| Spec validation and oracle coverage | D | D | — | — | — | — | D | D |
"""
)

SAMPLE_PATH: Mapping[ComponentClass, str] = {
    C.TASK_DEFINITION: "task.toml",
    C.INSTRUCTION: "instruction.md",
    C.GRADER: "tests/test.sh",
    C.TESTS: "tests/check.sh",
    C.REFERENCE_SOLUTION: "solution/solve.sh",
    C.RUNTIME_IMAGE: "environment/Dockerfile",
    C.RUNTIME_TOPOLOGY: "environment/docker-compose.yaml",
    C.ORACLE: "boundary/oracles/check.sh",
    C.SPEC: "boundary.spec.toml",
    C.DATA: "steps/one/workdir/data.csv",
    C.OTHER: "README.md",
}
HEX = "0123456789abcdef"


def _digest(seed: str) -> str:
    return "sha256:" + "".join(HEX[(ord(ch) * 7 + i) % 16] for i, ch in enumerate((seed * 64)[:64]))


def parse_table(text: str) -> dict[str, dict[ComponentClass, str]]:
    """Rows of the frozen table: evidence label -> {class: "D"|"P"} (TESTS/GRADER covers both)."""
    lines = [line.strip() for line in text.strip().splitlines()]
    header = [cell.strip() for cell in lines[0].strip("|").split("|")][1:]
    rows: dict[str, dict[ComponentClass, str]] = {}
    for line in lines[1:]:
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        roles: dict[ComponentClass, str] = {}
        for column, cell in zip(header, cells[1:], strict=True):
            if cell in ("D", "P"):
                for name in column.split("/"):
                    roles[ComponentClass(name)] = cell
        label = cells[0]
        if label == "Spec validation and oracle coverage":
            names = ["spec validation", "oracle coverage"]
        else:
            names = [n.strip() for n in label.split(",")]
        for name in names:
            rows[name] = roles
    return rows


TABLE = parse_table(FROZEN_TABLE)
ROWS = sorted(TABLE)
RUNTIME = frozenset({C.RUNTIME_IMAGE, C.RUNTIME_TOPOLOGY})


def test_the_frozen_table_parses_to_eleven_rows_and_matches_the_rules() -> None:
    assert len(ROWS) == 11
    assert {p.value for p in Property} <= set(ROWS)
    for label in ROWS:
        coded = {cls: "D" if role == "determines" else "P" for cls, role in RULES[label].items()}
        assert coded == TABLE[label], label


def _base_files() -> dict[str, FileRow]:
    return {path: FileRow(path, cls, _digest(path), 10) for cls, path in SAMPLE_PATH.items()}


def _components(files: Mapping[str, FileRow]) -> dict[ComponentClass, str]:
    rows = [IdentityFile(f.path, f.component_class, f.sha256, f.size) for f in files.values()]
    return derive_component_digests(rows)


def changeset_for(changed: ComponentClass | None, *, verified: bool = True) -> ChangeSet:
    """A file-level change set in which only ``changed``'s sample file changed (or nothing)."""
    base = _base_files()
    target = dict(base)
    if changed is not None:
        path = SAMPLE_PATH[changed]
        target[path] = FileRow(path, changed, _digest(path + "-edited"), 11)
    cs = compute(
        base,
        target,
        RuntimeInputs.for_adapters("harbor", "harbor"),
        base_components=_components(base),
        target_components=_components(target),
    )
    return replace(cs, target_trusted=verified)


def item_for(label: str, *, tracking: str = "COMPLETE", kind: str | None = None, base: ChangeSet) -> EvidenceItem:
    """An item whose recorded dependencies are its row's classes at class level (base digests)."""
    deps = [
        {"class": cls.value, "digest": base.base_components[cls], "role": "determines" if role == "D" else "parameter"}
        for cls, role in TABLE[label].items()
    ]
    if kind is None:
        kind = (
            "spec_validation"
            if label == "spec validation"
            else "oracle_coverage"
            if label == "oracle coverage"
            else "property_result"
        )
    return EvidenceItem.model_validate(
        {"evidence_id": f"ev_{label}", "kind": kind, "property": label, "depends_on": deps, "tracking": tracking}
    )


def expected(label: str, changed: ComponentClass | None, tracking: str, images: bool) -> DiffDecision:
    roles = TABLE[label]
    role = roles.get(changed) if changed is not None else None
    runtime = bool(RUNTIME & set(roles))
    if role == "D":
        return DiffDecision.INVALID
    unclassified_runtime = changed is C.DATA  # step data is a catch-all runtime input
    if tracking == "PARTIAL" or (runtime and not images) or (runtime and unclassified_runtime):
        return DiffDecision.UNKNOWN
    if role == "P":
        return DiffDecision.RERUN
    return DiffDecision.REUSE


CASES = list(product(ROWS, [None, *ComponentClass], ["COMPLETE", "PARTIAL"], [True, False]))


def _case_id(case: tuple[str, ComponentClass | None, str, bool]) -> str:
    label, cls, tracking, images = case
    return f"{label}|{cls.value if cls else 'nochange'}|{tracking}|{'pinned' if images else 'unpinned'}"


@pytest.mark.parametrize("case", CASES, ids=[_case_id(c) for c in CASES])
def test_decision_table_is_exhaustively_as_frozen(case: tuple[str, ComponentClass | None, str, bool]) -> None:
    label, cls, tracking, images = case
    cs = changeset_for(cls)
    item = item_for(label, tracking=tracking, base=cs)
    decision, reason = decide(item, cs, images, image_note="base image not pinned" if not images else "pinned")
    assert decision is expected(label, cls, tracking, images), reason
    assert len(reason) <= 500
    if decision is DiffDecision.INVALID:
        assert f"{cls.value if cls else ''}" in reason
        assert "(determine" in reason
    if decision is DiffDecision.RERUN:
        assert "(parameter) changed" in reason
    if tracking == "PARTIAL" and decision is DiffDecision.UNKNOWN:
        assert "dependency tracking PARTIAL" in reason


def test_the_exhaustive_table_covers_every_combination() -> None:
    assert len(CASES) == 11 * 12 * 2 * 2


@pytest.mark.parametrize("kind", ["witness", "confirmation", "finding"])
@pytest.mark.parametrize("label", [p.value for p in Property])
def test_witnesses_confirmations_and_findings_inherit_their_property_rules(kind: str, label: str) -> None:
    for cls in [None, *ComponentClass]:
        cs = changeset_for(cls)
        own = decide(item_for(label, kind=kind, base=cs), cs, True)[0]
        assert own is decide(item_for(label, base=cs), cs, True)[0] is expected(label, cls, "COMPLETE", True)


@pytest.mark.case("DIFF-PARAM-001")
def test_instruction_only_change_reuses_consistency_and_reruns_reward(evidence: Any) -> None:
    cs = changeset_for(C.INSTRUCTION)
    assert cs.changed_classes == {C.INSTRUCTION}
    grader = decide(
        item_for(Property.GRADER_CONSISTENCY.value, base=cs), cs, True, image_note="base images pinned by digest"
    )
    reward = decide(
        item_for(Property.REWARD_SOUNDNESS.value, base=cs), cs, True, image_note="base images pinned by digest"
    )
    evidence(
        "DIFF-PARAM-001.decisions.json",
        {
            "changed_classes": sorted(c.value for c in cs.changed_classes),
            "GRADER_CONSISTENCY": {"decision": grader[0].value, "reason": grader[1]},
            "REWARD_SOUNDNESS": {"decision": reward[0].value, "reason": reward[1]},
        },
    )
    assert grader[0] is DiffDecision.REUSE
    assert reward == (DiffDecision.RERUN, "INSTRUCTION (parameter) changed")


@pytest.mark.case("DIFF-PARAM-001")
def test_control_a_determining_instruction_dependency_is_invalid_not_rerun() -> None:
    cs = changeset_for(C.INSTRUCTION)
    decision, reason = decide(item_for("spec validation", base=cs), cs, True)
    assert (decision, reason) == (DiffDecision.INVALID, "INSTRUCTION (determines) changed")


# ------------------------------------------------------------------------------ conservative rules
def _custom(
    deps: list[dict[str, str]], *, kind: str = "property_result", prop: str | None = "PERSISTENCE"
) -> EvidenceItem:
    data: dict[str, Any] = {"evidence_id": "ev_x", "kind": kind, "depends_on": deps, "tracking": "COMPLETE"}
    if prop is not None:
        data["property"] = prop
    return EvidenceItem.model_validate(data)


@pytest.mark.parametrize(
    ("kind", "prop"),
    [("property_result", "NOT_A_PROPERTY"), ("bespoke_kind", "PERSISTENCE"), ("property_result", None)],
)
def test_unknown_kinds_and_properties_are_never_reused(kind: str, prop: str | None) -> None:
    cs = changeset_for(None)
    decision, reason = decide(_custom([], kind=kind, prop=prop), cs, True)
    assert decision is DiffDecision.UNKNOWN
    assert "no dependency rule" in reason


def test_an_unknown_property_with_a_changed_recorded_dependency_is_invalid() -> None:
    cs = changeset_for(C.ORACLE)
    deps = [{"class": "ORACLE", "digest": cs.base_components[C.ORACLE], "role": "determines"}]
    assert decide(_custom(deps, prop="custom label"), cs, True)[0] is DiffDecision.INVALID


def test_an_unresolvable_dependency_digest_is_unknown() -> None:
    cs = changeset_for(None)
    deps = [{"class": "SPEC", "digest": _digest("not-in-the-base"), "role": "determines"}]
    decision, reason = decide(_custom(deps), cs, True)
    assert decision is DiffDecision.UNKNOWN
    assert "not found in the base manifest" in reason


def test_a_producer_cannot_weaken_a_role_or_drop_a_class() -> None:
    cs = changeset_for(C.RUNTIME_TOPOLOGY)
    weakened = [{"class": "RUNTIME_TOPOLOGY", "digest": cs.base_components[C.RUNTIME_TOPOLOGY], "role": "parameter"}]
    assert decide(_custom(weakened), cs, True)[0] is DiffDecision.INVALID  # the rule says D
    assert decide(_custom([]), cs, True)[0] is DiffDecision.INVALID  # dropped: the rule adds it back


def test_file_level_dependencies_are_digest_level_not_whole_class() -> None:
    base = _base_files()
    base["boundary/oracles/other.sh"] = FileRow("boundary/oracles/other.sh", C.ORACLE, _digest("other"), 5)
    target = dict(base)
    target["boundary/oracles/other.sh"] = FileRow("boundary/oracles/other.sh", C.ORACLE, _digest("other2"), 5)
    cs = compute(
        base, target, RuntimeInputs(), base_components=_components(base), target_components=_components(target)
    )
    cs = replace(cs, target_trusted=True)  # a content-verified target (the service decides this)
    mine = [{"class": "ORACLE", "digest": base["boundary/oracles/check.sh"].sha256, "role": "determines"}]
    theirs = [{"class": "ORACLE", "digest": base["boundary/oracles/other.sh"].sha256, "role": "determines"}]
    assert decide(_custom(mine, kind="oracle_coverage", prop="oracle coverage"), cs, True)[0] is DiffDecision.REUSE
    assert decide(_custom(theirs, kind="oracle_coverage", prop="oracle coverage"), cs, True)[0] is DiffDecision.INVALID


def test_component_granularity_never_reuses() -> None:
    comps = _components(_base_files())
    same = compute_components(comps, comps)
    changed = dict(comps)
    changed[C.GRADER] = _digest("new grader")
    differ = compute_components(comps, changed)
    spec = _custom([], kind="spec_validation", prop="spec validation")
    assert decide(spec, same, True) == (DiffDecision.UNKNOWN, "file manifest unavailable")
    assert decide(_custom([], prop=Property.TASK_SOLVABILITY.value), differ, True)[0] is DiffDecision.INVALID
    assert decide(_custom([], prop=Property.RESET_INTEGRITY.value), differ, True) == (
        DiffDecision.UNKNOWN,
        "file manifest unavailable",
    )


def test_a_change_set_is_untrusted_by_default() -> None:
    """A8(1): fail closed; only the service marks a content-verified or packet target as trusted."""
    files = _base_files()
    comps = _components(files)
    rules = RuntimeInputs.for_adapters("harbor", "harbor")
    cs = compute(files, files, rules, base_components=comps, target_components=comps)
    assert cs.target_trusted is False
    decision, reason = decide(item_for("RESET_INTEGRITY", base=cs), cs, True)
    assert decision is DiffDecision.UNKNOWN
    assert reason == cs.untrusted_reason


def test_an_untrusted_target_turns_only_would_be_reuse_into_unknown() -> None:
    """A8(2): INVALID and RERUN are unaffected by the trust of the target."""
    for cls in [None, *ComponentClass]:
        trusted = changeset_for(cls)
        untrusted = changeset_for(cls, verified=False)
        for label in ROWS:
            want = expected(label, cls, "COMPLETE", True)
            got = decide(item_for(label, base=untrusted), untrusted, True)[0]
            assert decide(item_for(label, base=trusted), trusted, True)[0] is want
            assert got is (DiffDecision.UNKNOWN if want is DiffDecision.REUSE else want), (label, cls)


def test_unverified_target_digests_are_never_reused() -> None:
    cs = changeset_for(None, verified=False)
    for label in ROWS:
        decision, reason = decide(item_for(label, base=cs), cs, True)
        assert decision is DiffDecision.UNKNOWN, label
        assert "content read" in reason


def test_invalid_takes_precedence_over_unknown() -> None:
    cs = changeset_for(C.RUNTIME_IMAGE, verified=False)
    item = item_for(Property.PERSISTENCE.value, tracking="PARTIAL", base=cs)
    assert decide(item, cs, False)[0] is DiffDecision.INVALID


def test_a_catch_all_runtime_image_file_is_an_unclassified_runtime_input() -> None:
    base = _base_files()
    target = dict(base)
    target["environment/vendor/blob.bin"] = FileRow("environment/vendor/blob.bin", C.RUNTIME_IMAGE, _digest("b"), 4)
    cs = compute(
        base,
        target,
        RuntimeInputs.for_adapters("harbor", "harbor"),
        base_components=_components(base),
        target_components=_components(target),
    )
    cs = replace(cs, target_trusted=True)
    assert cs.unclassified_runtime == ("environment/vendor/blob.bin",)
    assert C.RUNTIME_IMAGE not in cs.changed_classes
    for label in ROWS:
        decision, _ = decide(item_for(label, base=cs), cs, True)
        runtime = bool(RUNTIME & set(TABLE[label]))
        assert decision is (DiffDecision.UNKNOWN if runtime else DiffDecision.REUSE), label
