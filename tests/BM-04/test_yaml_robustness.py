"""Phase E: compose scalars PyYAML cannot construct or BM-04 cannot stringify fail closed.

Pre-existing defect found in Phase E (probe ``_ops/logs/SEC-E/B3/yaml_probe``): an integer over Python's
4300-digit limit, an impossible timestamp (``2024-13-45``, ``2024-02-30``, ``2024-01-01 99:00:00``) and a
YAML 1.1 sexagesimal integer whose value is over 4300 digits in a stringified field (``image``,
``ports``, ``container_name``) made ``describe()`` raise a bare ``ValueError``. Each now takes the
existing route: ``load_compose`` raises INVALID_ARGUMENT, and ``describe()`` gives topology
``unknown`` with a defect that never echoes the value, so every plan is refused. Valid inputs are
unchanged.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.adapters.harbor import HarborAdapter
from ontral_boundary.adapters.harbor.compose import load_compose
from ontral_boundary.contracts.enums import RunKind
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import PlanOptions

CASE = "ADAPTER-YAMLBOMB-001"
DIGITS = "7" * 4301
SEXAGESIMAL = "1" + ":59" * 3000  # about 60**3000: constructed by arithmetic, over 5000 digits as text

CONSTRUCTION = [
    ("int-over-digit-limit", f"services:\n  main:\n    labels:\n      x: {DIGITS}\n"),
    ("timestamp-month-13", "services:\n  main:\n    labels:\n      x: 2024-13-45\n"),
    ("timestamp-feb-30", "x-when: 2024-02-30\nservices: {}\n"),
    ("timestamp-hour-99", "x-when: 2024-01-01 99:00:00\nservices: {}\n"),
]
ANALYSIS = [
    ("sexagesimal-image", f"services:\n  main:\n    image: {SEXAGESIMAL}\n"),
    ("sexagesimal-port", f"services:\n  main:\n    ports:\n      - {SEXAGESIMAL}\n"),
    ("sexagesimal-container-name", f"services:\n  main:\n    container_name: {SEXAGESIMAL}\n"),
]


def _task(hfx: Any, name: str, compose: str) -> Path:
    copy: Path = hfx.copy("tasks/hello", name)
    (copy / "environment" / "docker-compose.yaml").write_text(compose, encoding="utf-8", newline="\n")
    return copy


@pytest.mark.case(CASE)
@pytest.mark.parametrize(("label", "text"), CONSTRUCTION)
def test_unconstructable_scalars_are_invalid_argument(label: str, text: str) -> None:
    with pytest.raises(BoundaryError) as raised:
        load_compose(text)
    assert raised.value.code is ErrorCode.INVALID_ARGUMENT, label
    assert "cannot be constructed" in raised.value.detail
    assert DIGITS[:40] not in raised.value.detail
    assert isinstance(raised.value.__cause__, (ValueError, OverflowError, RecursionError))


@pytest.mark.case(CASE)
@pytest.mark.parametrize(("label", "text"), CONSTRUCTION + ANALYSIS)
def test_describe_fails_closed_with_a_masked_defect(hfx: Any, label: str, text: str) -> None:
    adapter = HarborAdapter()
    desc = hfx.describe_path(_task(hfx, f"yaml-{label}", text), adapter)
    topology = desc.harbor.topology
    assert topology is not None
    assert topology.status == "unknown", label
    assert topology.services == ()
    assert topology.builds == ()
    assert topology.error is not None
    assert "topology unknown" in topology.error
    problems = [d.problem for d in desc.harbor.defects if d.location == "environment/docker-compose.yaml"]
    assert problems, desc.harbor.defects
    for problem in problems:
        assert DIGITS[:40] not in problem
        assert ":59:59:59" not in problem
        assert "2024-13" not in problem
    with pytest.raises(BoundaryError):
        adapter.plan(desc, RunKind.NOP, PlanOptions())


@pytest.mark.case(CASE)
def test_valid_scalars_are_unchanged(hfx: Any) -> None:
    text = (
        "x-limits:\n"
        f"  big: {'7' * 4300}\n"
        "  when: 2024-02-29\n"
        "  stamp: 2024-01-01 23:59:59\n"
        "  sexa: 1:30\n"
        "services:\n  main:\n    labels:\n      x: '2024-13-45'\n"
    )
    doc = load_compose(text)
    assert doc["x-limits"]["big"] == int("7" * 4300)
    assert doc["x-limits"]["sexa"] == 90, "PyYAML's YAML 1.1 reading is unchanged"
    desc = hfx.describe_path(_task(hfx, "yaml-valid", text))
    topology = desc.harbor.topology
    assert topology is not None
    assert topology.status == "described"
    assert [s.name for s in topology.services] == ["main"]


# --------------------------------------------------------------------------------------------
# BM-04-E2 (brief E-A10): YAML 1.1 sexagesimal scalars are bounded before construction
# --------------------------------------------------------------------------------------------
SEXA_CASE = "ADAPTER-YAMLBOMB-001"
BOUND = 16  # compose.MAX_SEXAGESIMAL_GROUPS


def _groups(count: int, *, suffix: str = "") -> str:
    """``1:59:...:59`` with ``count`` colon groups (a YAML 1.1 sexagesimal integer when plain)."""
    return "1" + ":59" * (count - 1) + suffix


def _value(groups: int) -> int:
    total = 1
    for _ in range(groups - 1):
        total = total * 60 + 59
    return total


REFUSED = [
    ("plain-int", f"x: {_groups(BOUND + 1)}\n"),
    ("plain-int-signed", f"x: -{_groups(BOUND + 1)}\n"),
    ("plain-int-underscore", f"x: 1_0{_groups(BOUND + 1)[1:]}\n"),
    ("plain-float", f"x: {_groups(BOUND + 1, suffix='.5')}\n"),
    ("explicit-int-quoted", f"x: !!int '{_groups(BOUND + 1)}'\n"),
    ("explicit-float-quoted", f"x: !!float '{_groups(BOUND + 1, suffix='.5')}'\n"),
    ("non-specific-plain", f"x: ! {_groups(BOUND + 1)}\n"),
    ("non-specific-quoted", f"x: ! '{_groups(BOUND + 1)}'\n"),
    ("mapping-key", f"? {_groups(BOUND + 1)}\n: 1\n"),
    ("in-compose-port", f"services:\n  main:\n    ports:\n      - {_groups(BOUND + 1)}\n"),
]
KEPT = [
    # label, text, expected value of x
    ("plain-int-at-bound", f"x: {_groups(BOUND)}\n", _value(BOUND)),
    ("plain-float-at-bound", f"x: {_groups(BOUND, suffix='.5')}\n", _value(BOUND) + 0.5),
    ("explicit-int-at-bound", f"x: !!int '{_groups(BOUND)}'\n", _value(BOUND)),
    ("quoted-string", f"x: '{_groups(40)}'\n", _groups(40)),
    ("explicit-str", f"x: !!str {_groups(40)}\n", _groups(40)),
    ("not-sexagesimal-digits", "x: 1" + ":99" * 39 + "\n", "1" + ":99" * 39),
    ("leading-zero-string", "x: 0" + ":59" * 39 + "\n", "0" + ":59" * 39),
    ("ssh-port", "x: 22:22\n", 1342),
    ("port-mapping", "x: 8080:80\n", "8080:80"),
    ("minutes", "x: 1:30\n", 90),
    ("clock", "x: 12:00:00\n", 43200),
    ("mac-shaped", "x: 12:34:56:12:34:56\n", 12 * 60**5 + 34 * 60**4 + 56 * 60**3 + 12 * 60**2 + 34 * 60 + 56),
    ("ipv6-shaped", "x: 1:2:3:4:5:6:7:8\n", sum(d * 60 ** (7 - i) for i, d in enumerate(range(1, 9)))),
]


@pytest.mark.case(SEXA_CASE)
@pytest.mark.parametrize(("label", "text"), REFUSED)
def test_sexagesimal_over_the_bound_is_refused_before_construction(
    label: str, text: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    import yaml

    loads: list[object] = []
    original = yaml.load

    def load_spy(stream: Any, Loader: Any) -> Any:  # noqa: N803 - yaml.load's own parameter name
        loads.append(Loader)
        return original(stream, Loader=Loader)

    monkeypatch.setattr(yaml, "load", load_spy)
    with pytest.raises(BoundaryError) as raised:
        load_compose(text)
    assert raised.value.code is ErrorCode.INPUT_TOO_LARGE, label
    assert "sexagesimal" in raised.value.detail
    assert str(BOUND) in raised.value.detail
    assert ":59:59" not in raised.value.detail, "the value is never echoed"
    assert loads == [], "refused by the event scan, before anything is constructed"


@pytest.mark.case(SEXA_CASE)
@pytest.mark.parametrize(("label", "text", "expected"), KEPT)
def test_sexagesimal_at_the_bound_and_realistic_values_keep_their_reading(
    label: str, text: str, expected: object
) -> None:
    value = load_compose(text)["x"]
    assert value == expected, label
    assert type(value) is type(expected), "PyYAML's resolver is unchanged"


@pytest.mark.case(SEXA_CASE)
def test_the_bound_is_sixteen_groups() -> None:
    from ontral_boundary.adapters.harbor import compose as compose_mod

    assert getattr(compose_mod, "MAX_SEXAGESIMAL_GROUPS", None) == BOUND
    load_compose(f"x: {_groups(BOUND)}\n")
    with pytest.raises(BoundaryError):
        load_compose(f"x: {_groups(BOUND + 1)}\n")


@pytest.mark.case(SEXA_CASE)
def test_aliases_of_a_bounded_value_stay_cheap() -> None:
    text = f"x-a: &s {_groups(BOUND)}\nx-b: [" + ", ".join(["*s"] * 500) + "]\nservices: {}\n"
    doc = load_compose(text)
    assert doc["x-b"][0] == _value(BOUND)


@pytest.mark.case(SEXA_CASE)
def test_describe_refuses_a_long_sexagesimal_scalar_fail_closed(hfx: Any) -> None:
    adapter = HarborAdapter()
    text = f"x-s: {_groups(40_000)}\nservices:\n  main: {{}}\n"
    desc = hfx.describe_path(_task(hfx, "yaml-sexa-long", text), adapter)
    topology = desc.harbor.topology
    assert topology is not None
    assert (topology.status, topology.services, topology.builds) == ("unknown", (), ())
    assert topology.error is not None
    assert "INPUT_TOO_LARGE" in topology.error
    assert "sexagesimal" in topology.error
    assert ":59:59" not in topology.error
    with pytest.raises(BoundaryError):
        adapter.plan(desc, RunKind.NOP, PlanOptions())


@pytest.mark.case(SEXA_CASE)
def test_ports_with_realistic_sexagesimal_reading_are_described_as_before(hfx: Any) -> None:
    text = "services:\n  main:\n    ports:\n      - 22:22\n      - 8080:80\n      - '2222:22'\n"
    desc = hfx.describe_path(_task(hfx, "yaml-sexa-ports", text))
    topology = desc.harbor.topology
    assert topology is not None
    assert topology.status == "described"
    assert topology.services[0].ports == ("1342", "8080:80", "2222:22"), "PyYAML's 22:22 reading is kept"


@pytest.mark.case(SEXA_CASE)
def test_an_analysis_error_still_fails_closed(hfx: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """The analysis guard stays as defence in depth now that long sexagesimal values never reach it."""
    from ontral_boundary.adapters.harbor import adapter as adapter_mod

    def boom(*_args: Any, **_kwargs: Any) -> Any:
        raise ValueError("synthetic")

    monkeypatch.setattr(adapter_mod, "analyse_compose", boom)
    desc = hfx.describe_path(_task(hfx, "yaml-analysis-guard", "services: {}\n"))
    topology = desc.harbor.topology
    assert topology is not None
    assert topology.status == "unknown"
    assert topology.error is not None
    assert "cannot be analysed (ValueError)" in topology.error
    assert "synthetic" not in topology.error
