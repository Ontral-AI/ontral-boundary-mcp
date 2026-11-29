"""Adapter SDK pieces: base helpers, entry-point registry and component classification."""

from __future__ import annotations

import importlib.metadata
import json
import logging
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.adapters import base, registry
from ontral_boundary.adapters.harbor import HarborAdapter
from ontral_boundary.adapters.harbor.components import classify, component_digests, normalize_digest
from ontral_boundary.contracts.enums import ComponentClass, Phase
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import AdapterCapabilities, ClassifiedFile, FileEntry


def test_capabilities_default_to_false() -> None:
    assert not any(base.capability_map(base.NO_CAPABILITIES).values())
    assert list(base.capability_map(AdapterCapabilities())) == [
        "supports_fresh_reset",
        "supports_reference_solution",
        "supports_nop_control",
        "supports_gold_actions",
        "supports_independent_oracle",
        "supports_hidden_oracle",
        "supports_network_policy",
        "supports_multi_container",
        "supports_multi_step",
        "supports_separate_verifier",
    ]


def test_safe_path_is_required() -> None:
    with pytest.raises(BoundaryError) as refused:
        base.require_safe_path(Path("."))  # type: ignore[arg-type]
    assert refused.value.code is ErrorCode.INVALID_ARGUMENT
    with pytest.raises(BoundaryError):
        HarborAdapter().detect(Path("."))  # type: ignore[arg-type]


def test_text_helpers_escape_and_bound() -> None:
    rlo = chr(0x202E)
    assert base.display("a" + chr(10) + "b" + rlo + chr(92) + "c") == "a\\u000ab\\u202e\\\\c"
    assert base.display("x" * 300, 10) == "xxxxxxx..."
    assert base.clip("y" * 400) == "y" * 277 + "..."
    known = base.KnownUnknowns()
    known.extend(f"item {i}" for i in range(250))
    known.add("item 1")
    items = known.items()
    assert len(items) == base.MAX_KNOWN_UNKNOWNS
    assert items[-1] == "51 more known unknowns were omitted (limit 200)"
    assert "item 1" in known


def test_decimal_helpers_never_round() -> None:
    assert base.decimal_text(Decimal("1E+2")) == "100"
    assert base.decimal_text(Decimal("0.0010")) == "0.0010"
    assert base.decimal_text(5) == "5"
    assert base.decimal_text(True) is None
    assert base.decimal_text(Decimal("NaN")) is None
    assert base.decimal_text(Decimal("1E-70")) is None
    assert base.to_decimal(0.5) == Decimal("0.5")
    assert base.to_decimal(True) is None
    assert base.to_decimal(float("inf")) is None
    assert base.to_decimal(Decimal("Infinity")) is None
    assert base.to_decimal(3) == Decimal(3)
    assert base.to_decimal("1") is None


def test_events_are_ascii_json_lines(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO, logger="ontral_boundary.adapters"):
        base.log_event("adapter.unknown_field", location="task.toml:[\u00e9]")
    record = caplog.records[-1]
    assert record.getMessage().isascii()
    assert json.loads(record.getMessage())["fields"]["location"] == "task.toml:[\u00e9]"
    assert record.boundary_event == "adapter.unknown_field"  # type: ignore[attr-defined]


class _EntryPoint:
    def __init__(self, name: str, value: object, *, broken: bool = False) -> None:
        self.name = name
        self.value = f"tests:{name}"
        self.dist = None
        self._value = value
        self._broken = broken

    def load(self) -> object:
        if self._broken:
            raise ImportError("secret detail never shown")
        return self._value


def test_registry_discovers_in_fixed_order_and_lists_broken_plugins(monkeypatch: pytest.MonkeyPatch) -> None:
    eps = [
        _EntryPoint("zeta", HarborAdapter),
        _EntryPoint("alpha", HarborAdapter()),
        _EntryPoint("broken", None, broken=True),
        _EntryPoint("notadapter", object),
        _EntryPoint("alpha", HarborAdapter),
    ]
    monkeypatch.setattr(importlib.metadata, "entry_points", lambda group: eps)
    found = registry.discover(refresh=True)
    try:
        assert [i.name for i in found] == ["alpha", "broken", "notadapter", "zeta"]
        broken = found[1]
        assert broken.adapter is None
        assert broken.error == "ImportError"
        assert broken.version is None
        assert found[2].error == "does not implement EnvironmentAdapter"
        assert registry.installed_versions()["zeta"] == HarborAdapter.version
        assert registry.discover() is found, "cached per process"
    finally:
        registry.clear_cache()
    monkeypatch.undo()
    assert [i.name for i in registry.discover()] == ["harbor"]
    registry.clear_cache()


def test_registry_wraps_unexpected_detect_failures(hfx: Any) -> None:
    class Crashing(HarborAdapter):
        name = "crash"

        def detect(self, root: Any) -> Any:
            raise RuntimeError("boom with a path C:/secret")

    with pytest.raises(BoundaryError) as wrapped:
        registry.resolve(hfx.root("tasks/hello"), adapters=[Crashing()])
    assert wrapped.value.code is ErrorCode.INTERNAL_ERROR
    assert "secret" not in wrapped.value.message
    with pytest.raises(BoundaryError) as none:
        registry.resolve(hfx.root("tasks/hello"), adapters=[])
    assert "no adapter is installed" in none.value.detail


def test_registry_never_swallows_scope_violations(hfx: Any) -> None:
    class Escaping(HarborAdapter):
        name = "esc"

        def detect(self, root: Any) -> Any:
            raise BoundaryError(ErrorCode.SCOPE_VIOLATION, "outside")

    with pytest.raises(BoundaryError) as refused:
        registry.resolve(hfx.root("tasks/hello"), adapters=[Escaping()])
    assert refused.value.code is ErrorCode.SCOPE_VIOLATION


@pytest.mark.parametrize(
    ("rel", "os_name", "expected"),
    [
        ("task.toml", "linux", ComponentClass.TASK_DEFINITION),
        ("trajectory.json", "linux", ComponentClass.INSTRUCTION),
        ("boundary.spec.toml", "linux", ComponentClass.SPEC),
        ("boundary/oracles/check.py", "linux", ComponentClass.ORACLE),
        ("environment/docker-compose.yaml", "linux", ComponentClass.RUNTIME_TOPOLOGY),
        ("environment/app/main.c", "linux", ComponentClass.RUNTIME_IMAGE),
        ("tests/test.bat", "windows", ComponentClass.GRADER),
        ("tests/test.sh", "windows", ComponentClass.TESTS),
        ("steps/a/tests/test.sh", "linux", ComponentClass.GRADER),
        ("steps/a/tests/helper.py", "linux", ComponentClass.TESTS),
        ("steps/a/workdir/setup.sh", "linux", ComponentClass.DATA),
        ("steps/a/trajectory.json", "linux", ComponentClass.INSTRUCTION),
        ("steps/a", "linux", ComponentClass.OTHER),
        ("docs/notes.md", "linux", ComponentClass.OTHER),
    ],
)
def test_classification_table(rel: str, os_name: str, expected: ComponentClass) -> None:
    assert classify(rel, os_name=os_name) is expected


def test_component_digests_are_all_or_nothing_per_class() -> None:
    sha = "a" * 64
    files = [
        ClassifiedFile(rel_path="tests/a", component_class=ComponentClass.TESTS),
        ClassifiedFile(rel_path="tests/b", component_class=ComponentClass.TESTS),
        ClassifiedFile(rel_path="task.toml", component_class=ComponentClass.TASK_DEFINITION),
    ]
    walk = [
        FileEntry("tests/a", "file", 1, sha),
        FileEntry("tests/b", "file", 1, None),
        FileEntry("task.toml", "file", 2),
    ]
    digests = component_digests(files, walk, {"task.toml": ("sha256:" + "b" * 64, 2)})
    assert ComponentClass.TESTS not in digests, "one unhashed file means no partial class digest"
    assert digests[ComponentClass.TASK_DEFINITION].files == 1
    assert normalize_digest("SHA256:" + "C" * 64) == "sha256:" + "c" * 64
    assert normalize_digest("md5:x") is None
    assert normalize_digest(None) is None


def test_collect_paths_name_the_verifier_files(hfx: Any) -> None:
    adapter = HarborAdapter()
    desc = hfx.describe("tasks/hello", adapter)
    assert adapter.collect_paths(desc, Phase.VERIFY) == [
        "/logs/verifier/reward.json",
        "/logs/verifier/reward.txt",
        "/logs/verifier/test-stdout.txt",
        "/logs/verifier/rewards.json",
    ]
    assert adapter.collect_paths(desc, Phase.AGENT) == ["/logs/artifacts"]
    assert adapter.list_tasks(hfx.root("tasks/hello")) == ["boundary/hello"]


def test_every_fixture_has_a_provenance_note(hfx: Any) -> None:
    notes = json.loads((hfx.fixtures / "provenance.json").read_text(encoding="utf-8"))
    top = {f"{group}/{d.name}" for group in ("tasks", "nonharbor") for d in (hfx.fixtures / group).iterdir()}
    top |= {"datasets/three", "rewards"}
    assert top == set(notes), top ^ set(notes)
    for note in notes.values():
        assert note["harbor_version"] == "0.24.0"
        assert note["date"] == "2026-11-12"
        assert note["produced"]
        assert note["cases"]
    assert not list(hfx.fixtures.rglob("test_*.py")), "no fixture file pytest could collect"


def test_goldens_state_how_they_were_produced(hfx: Any) -> None:
    for name in ("reward_baseline.json", "task_config_baseline.json"):
        provenance = hfx.golden_json(name)["provenance"]
        assert provenance["how"].startswith(
            "produced by calling the baseline reward parsers and config models directly, not by a trial"
        ), name
        assert provenance["harbor_version"] == "0.24.0"
        assert provenance["harbor_tag_commit"] == "b53b8134e1241686dca7759af188f987ecc48e8b"
        assert provenance["fields_from_source_reading"], "fields derived from reading source are named"
    variants = hfx.golden_json("reward_baseline.json")["variants"]
    assert all(v["selected_by"].startswith("source reading") for v in variants.values())
