"""The production composition wires real services only and runs recovery first (ENGINE-COMPOSE-001)."""

from __future__ import annotations

import functools
import subprocess
import sys
import types
from collections import deque
from pathlib import Path
from typing import Any

import pytest
from bm15_env import Layout, child_env, python_flags, write_evidence

from ontral_boundary.app.compose import compose
from ontral_boundary.contracts.engine import EngineAPI
from ontral_boundary.contracts.enums import AuditStatus, CheckFamily
from ontral_boundary.contracts.ids import mint_handle

MAX_NODES = 60_000
ORPHAN_CHILD = """
import sys
from pathlib import Path
from ontral_boundary.contracts.fakes import canned_audit_running
from ontral_boundary.store.mac import FileKeyProvider
from ontral_boundary.store.store import Store
state, keys, root, audit_id = sys.argv[1:5]
store = Store.open(Path(state), FileKeyProvider(Path(keys)), approved_roots=[Path(root)])
store.audits.create(canned_audit_running(audit_id))
store.close()
"""


def _children(obj: Any) -> list[Any]:
    found: list[Any] = []
    if isinstance(obj, dict):
        found.extend(obj.keys())
        found.extend(obj.values())
    elif isinstance(obj, list | tuple | set | frozenset | deque):
        found.extend(obj)
    elif isinstance(obj, types.MethodType):
        found.append(obj.__self__)
        found.append(obj.__func__)
    elif isinstance(obj, types.FunctionType):
        found.extend(cell.cell_contents for cell in obj.__closure__ or () if _filled(cell))
        found.extend(obj.__defaults__ or ())
    elif isinstance(obj, functools.partial):
        found.extend([obj.func, *obj.args, *obj.keywords.values()])
    else:
        found.extend(getattr(obj, "__dict__", {}).values())
        found.extend(getattr(obj, slot) for slot in _slots(type(obj)) if hasattr(obj, slot))
    return found


def _filled(cell: Any) -> bool:
    try:
        cell.cell_contents  # noqa: B018 - probing an empty cell raises
    except ValueError:
        return False
    return True


def _slots(cls: type) -> list[str]:
    names: list[str] = []
    for klass in cls.__mro__:
        slots = klass.__dict__.get("__slots__", ())
        names.extend([slots] if isinstance(slots, str) else list(slots))
    return names


def object_graph(root: Any) -> list[Any]:
    """Every object reachable from ``root`` through attributes, containers, closures (bounded)."""
    seen: set[int] = set()
    order: list[Any] = []
    queue: deque[Any] = deque([root])
    while queue and len(order) < MAX_NODES:
        obj = queue.popleft()
        if id(obj) in seen or isinstance(obj, type | types.ModuleType | str | bytes | int | float | bool):
            continue
        seen.add(id(obj))
        order.append(obj)
        queue.extend(_children(obj))
    assert len(order) < MAX_NODES, "object graph larger than the walk bound"
    return order


def _orphan(layout: Layout) -> str:
    audit_id = mint_handle("aud")
    done = subprocess.run(
        [
            sys.executable,
            *python_flags(),
            "-c",
            ORPHAN_CHILD,
            str(layout.state),
            str(layout.config),
            str(layout.root),
            audit_id,
        ],
        capture_output=True,
        env=child_env(layout),
        timeout=120,
        check=False,
    )
    assert done.returncode == 0, done.stderr.decode()
    return audit_id


@pytest.mark.case("ENGINE-COMPOSE-001")
def test_composition_wires_real_services_only_and_recovers_first(layout: Layout, evidence_dir: Path | None) -> None:
    orphan = _orphan(layout)  # the child that "owned" it has exited

    composition = compose(layout.settings())
    engine = composition.engine
    try:
        # Recovery ran inside compose, before anything could serve.
        assert composition.recovery is not None
        assert orphan in {s.audit_id for s in composition.recovery.swept}
        with engine.sessions.open() as store:
            record = store.audits.get(orphan)  # no handle binding: the orphan was planted directly
        assert record.status is AuditStatus.INCOMPLETE

        assert isinstance(engine, EngineAPI)
        graph = object_graph(engine)
        types_seen = {f"{type(o).__module__}.{type(o).__qualname__}" for o in graph}
        doubles = [t for t in types_seen if ".fakes." in t or t.startswith("ontral_boundary.contracts.fakes")]
        flagged = [f"{type(o).__module__}.{type(o).__qualname__}" for o in graph if getattr(o, "IS_TEST_DOUBLE", False)]
        assert not doubles, doubles
        assert not flagged, flagged
        assert not any(t.startswith(("bm0", "bm1", "tests.")) for t in types_seen)
        for required in (
            "ontral_boundary.audit.lifecycle.AuditEngine",
            "ontral_boundary.confirmation.service.ConfirmationService",
            "ontral_boundary.confirmation.runs.ConfirmationRuns",
            "ontral_boundary.execution.run.DockerBackend",
            "ontral_boundary.app.wiring.CasOutputSink",
            "ontral_boundary.witness.service.WitnessService",
            "ontral_boundary.audit.lifecycle.InspectionVerifier",
        ):
            assert required in types_seen, required

        families = {strategy.family for strategy in engine.strategies}
        assert families == set(CheckFamily), "every check family has a registered strategy"
        modules = {type(s).__module__ for s in engine.strategies}
        assert modules <= {
            "ontral_boundary.integrity.solvability",
            "ontral_boundary.integrity.reward_integrity",
            "ontral_boundary.integrity.consistency",
            "ontral_boundary.conformance.persistence",
            "ontral_boundary.conformance.crossrun",
            "ontral_boundary.conformance.hidden",
            "ontral_boundary.conformance.reachability",
            "ontral_boundary.conformance.reset",
        }, modules
        write_evidence(
            evidence_dir,
            "ENGINE-COMPOSE-001.json",
            {
                "orphan": record.model_dump(mode="json"),
                "swept": [s.audit_id for s in composition.recovery.swept],
                "strategies": sorted(f"{type(s).__module__}.{type(s).__qualname__}" for s in engine.strategies),
                "object_graph_types": sorted(t for t in types_seen if t.startswith("ontral_boundary.")),
            },
        )
    finally:
        engine.close()


def test_a_broad_root_is_refused_without_the_flag(tmp_path: Path) -> None:
    from ontral_boundary.app.compose import AppSettings
    from ontral_boundary.contracts.errors import BoundaryError

    with pytest.raises(BoundaryError) as refused:
        compose(AppSettings(roots=(str(Path.home()),), state_dir=str(tmp_path / "s"), config_dir=str(tmp_path / "k")))
    assert refused.value.code.value == "INVALID_ARGUMENT"


def test_a_store_that_fails_integrity_refuses_startup(layout: Layout) -> None:
    from ontral_boundary.contracts.errors import BoundaryError

    layout.state.mkdir()
    (layout.state / "boundary.db").write_bytes(b"this is not a Boundary database" * 64)
    with pytest.raises(BoundaryError) as refused:
        compose(layout.settings())
    assert refused.value.code.value == "STORE_INTEGRITY_ERROR"
