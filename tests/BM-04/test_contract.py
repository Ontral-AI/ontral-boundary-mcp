"""BM-04's records are strict extensions of the BM-00 contract (the integrator's conditions).

* ``HarborDescription`` and ``HarborRunPlan`` subclass ``AdapterDescription`` and ``RunPlan``.
  They keep ``frozen=True`` and ``extra="forbid"``, redefine no base field, and validate as the
  base type wherever ``EnvironmentAdapter`` is typed.
* Plan phases are BM-00 ``PlannedPhase`` objects (the per-phase extras live in ``phase_io``).
* Dumps are canonical JSON (RFC 8785 via BM-00 ``canonical_json``): deterministic and float-free.
"""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import BaseModel, ValidationError

from ontral_boundary.adapters.base import FrozenRecord
from ontral_boundary.adapters.harbor import HarborAdapter, HarborDescription, HarborRunPlan, description
from ontral_boundary.contracts.canonical import canonical_json
from ontral_boundary.contracts.enums import RunKind
from ontral_boundary.contracts.errors import BoundaryError
from ontral_boundary.contracts.ports import AdapterDescription, EnvironmentAdapter, PlannedPhase, PlanOptions, RunPlan

PAIRS = [(HarborDescription, AdapterDescription), (HarborRunPlan, RunPlan)]
FIXTURES = ("tasks/hello", "tasks/compose", "tasks/fields", "tasks/multi", "tasks/r-priv", "datasets/three")


def _plan(adapter: HarborAdapter, desc: Any, kind: RunKind, *, seed: int) -> dict[str, Any] | None:
    """The plan's JSON dump, or ``None`` when the adapter refuses it (refusals are tested elsewhere)."""
    try:
        return adapter.plan(desc, kind, PlanOptions(seed=seed)).model_dump(mode="json")
    except BoundaryError:
        return None


def _floats(value: Any, path: str = "$") -> list[str]:
    if isinstance(value, float):
        return [path]
    if isinstance(value, dict):
        return [p for k, v in value.items() for p in _floats(v, f"{path}.{k}")]
    if isinstance(value, list):
        return [p for i, v in enumerate(value) for p in _floats(v, f"{path}[{i}]")]
    return []


@pytest.mark.parametrize(("sub", "base"), PAIRS)
def test_subclasses_keep_frozen_and_forbid_and_redefine_no_base_field(
    sub: type[BaseModel], base: type[BaseModel]
) -> None:
    assert issubclass(sub, base)
    assert sub.model_config.get("frozen") is True
    assert sub.model_config.get("extra") == "forbid"
    for name, base_field in base.model_fields.items():
        sub_field = sub.model_fields[name]
        assert sub_field.annotation == base_field.annotation, name
        assert sub_field.is_required() == base_field.is_required(), name
        assert sub_field.default == base_field.default, name
        assert sub_field.default_factory == base_field.default_factory, name
        assert repr(sub_field.metadata) == repr(base_field.metadata), name
        assert sub_field.alias == base_field.alias, name


def test_every_adapter_record_is_frozen_and_forbids_extra_fields() -> None:
    records = [obj for obj in vars(description).values() if isinstance(obj, type) and issubclass(obj, FrozenRecord)]
    assert len(records) >= 15
    for record in records:
        assert record.model_config.get("frozen") is True, record
        assert record.model_config.get("extra") == "forbid", record


def test_instances_are_the_base_types_and_validate_as_them(hfx: Any) -> None:
    adapter: EnvironmentAdapter = HarborAdapter()
    assert isinstance(adapter, EnvironmentAdapter)
    root = hfx.root("tasks/hello")
    desc = adapter.describe(root, hfx.walk(root))
    plan = adapter.plan(desc, RunKind.REFERENCE, PlanOptions())
    assert AdapterDescription.model_validate(desc) is desc
    assert RunPlan.model_validate(plan) is plan
    assert all(type(phase) is PlannedPhase for phase in plan.phases), "phases are plain BM-00 records"
    for obj, base in ((desc, AdapterDescription), (plan, RunPlan)):
        projection = obj.model_dump(mode="json", include=set(base.model_fields))
        rebuilt = base.model_validate(projection)
        assert rebuilt.model_dump(mode="json") == projection, "base fields keep their BM-00 meaning"
    with pytest.raises(ValidationError):
        AdapterDescription.model_validate(desc.model_dump(mode="json"))  # extra keys: see the owner-change request
    with pytest.raises(ValidationError):
        HarborDescription.model_validate({**desc.model_dump(mode="json"), "smuggled": True})
    assert isinstance(desc, HarborDescription)
    with pytest.raises(ValidationError):
        type(desc.harbor).model_validate({**desc.harbor.model_dump(), "extra": 1})
    with pytest.raises(ValidationError):
        desc.adapter = "other"  # type: ignore[misc]


@pytest.mark.parametrize("rel", FIXTURES)
def test_dumps_are_deterministic_canonical_json_without_floats(hfx: Any, rel: str) -> None:
    adapter = HarborAdapter()
    first = hfx.describe(rel, adapter).model_dump(mode="json")
    second = hfx.describe(rel, adapter).model_dump(mode="json")
    assert _floats(first) == [], _floats(first)
    assert canonical_json(first) == canonical_json(second), "describe is deterministic"
    desc = hfx.describe(rel, adapter)
    for kind in (RunKind.NOP, RunKind.REFERENCE, RunKind.BUILD):
        plan_a = _plan(adapter, desc, kind, seed=1)
        plan_b = _plan(adapter, desc, kind, seed=2)
        if plan_a is None or plan_b is None:
            assert plan_a is plan_b, "a refusal does not depend on the run"
            continue
        assert _floats(plan_a) == []
        assert canonical_json(plan_a) == canonical_json(plan_b), "plans do not depend on the run"


def test_canonical_json_rejects_floats_so_the_check_is_real() -> None:
    with pytest.raises(TypeError):
        canonical_json({"reward": 0.5})


def test_stored_form_is_the_subclass_and_reloads_only_through_the_adapter(hfx: Any) -> None:
    adapter = HarborAdapter()
    desc = hfx.describe("tasks/compose", adapter)
    plan = adapter.plan(desc, RunKind.REFERENCE, PlanOptions())
    stored_desc, stored_plan = desc.model_dump_json(), plan.model_dump_json()
    with pytest.raises(ValidationError):
        AdapterDescription.model_validate_json(stored_desc)  # never re-parse with the BM-00 type
    with pytest.raises(ValidationError):
        RunPlan.model_validate_json(stored_plan)
    reloaded = adapter.load_description(stored_desc)
    assert isinstance(reloaded, AdapterDescription)
    assert reloaded.model_dump(mode="json") == desc.model_dump(mode="json")
    replanned = adapter.plan(reloaded, RunKind.REFERENCE, PlanOptions())
    assert replanned.model_dump(mode="json") == plan.model_dump(mode="json"), "no env values to lose here"
    reloaded_plan = adapter.load_plan(stored_plan)
    assert isinstance(reloaded_plan, RunPlan)
    assert reloaded_plan.model_dump(mode="json") == plan.model_dump(mode="json")
    for bad in ("{}", "not json", stored_plan):
        with pytest.raises(BoundaryError) as refused:
            adapter.load_description(bad)
        assert refused.value.code.value == "INVALID_ARGUMENT"
    with pytest.raises(BoundaryError):
        adapter.load_plan(stored_desc)
