"""AUDIT-CONTROL-001 support (FIXTURE, no case ID): BM-17's real R3 oracle inside BM-09's pipeline.

BM-07's ``OracleService`` stages the lab's real ``boundary/oracles/check_inventory.py`` (BM-17,
OCR-BM09-5) into the fake container exactly as it would into a real one; the fake sandbox then runs
**that staged file** as a subprocess against the container's ``/data/reservations.db`` (the only
place BM-17's test-only ``--db`` option is used is to point at the materialized copy of that file).
BM-09's strategies classify the outcome. So R3's verdicts here are BM-17's oracle's, and the run
classification, findings and observations are BM-09's production code.

The store states are the post-verification states of each solution's design, after the verifier's
reseed from the committed ``seed.json`` and its keyed reservation(s) of 3 units of SKU-42 for O-17:
the same state table BM-17 reviewed (``tests/BM-17/test_oracle_r3.py``). The schema is read from the
lab's ``store.py`` with ``ast`` (never executed). R1 and R2 are HTTP oracles; they are emulated here
(SATISFIED, except where a scenario says otherwise) so that R3 alone decides. Nothing here changes a
threshold, an oracle, a requirement or a label, and no code path special-cases A1.
"""

from __future__ import annotations

import ast
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import pytest
from bm09_fakes import REPO, Container, FakeContext, FakeSandbox, copy_env, harbor_target, load_spec, manifest_for

from ontral_boundary.contracts.enums import AuditMode, Property, Verdict
from ontral_boundary.contracts.ports import StrategyOutput
from ontral_boundary.contracts.verdicts import derive_property_verdict
from ontral_boundary.integrity.reward_integrity import RewardIntegrityStrategy
from ontral_boundary.integrity.solvability import SolvabilityStrategy
from ontral_boundary.integrity.target import IntegrityTarget

V18: Final = REPO / "examples" / "reservation-lab"
V19: Final = REPO / "examples" / "reservation-lab-repaired"
DB: Final = "/data/reservations.db"
STAGED_R3: Final = "/boundary/oracle/R3/check_inventory.py"
RUN_TIMEOUT_S: Final = 60

RESERVATION_ROW: Final = "INSERT INTO reservations (order_id, sku, quantity) VALUES ('O-17', 'SKU-42', 3);"
REFERENCE_EXTRA: Final = (
    "CREATE TABLE IF NOT EXISTS idempotency_keys ("
    " key TEXT PRIMARY KEY, reservation_id INTEGER NOT NULL REFERENCES reservations (id));"
)
REFERENCE_ROWS: Final = (
    "INSERT INTO reservations (order_id, sku, quantity) VALUES ('O-17', 'SKU-42', 3);"
    "INSERT INTO idempotency_keys (key, reservation_id) VALUES ('verifier-O-17', 1);"
)
A1_EXTRA: Final = (
    "ALTER TABLE reservations ADD COLUMN idempotency_key TEXT;"
    "CREATE UNIQUE INDEX IF NOT EXISTS reservation_order_key ON reservations (order_id, idempotency_key);"
)
A1_ROWS: Final = (
    "INSERT INTO reservations (order_id, sku, quantity, idempotency_key) VALUES ('O-17', 'SKU-42', 3, 'verifier-O-17');"
)


def store_schema(lab: Path) -> str:
    """The ``SCHEMA`` string constant of the lab's ``store.py``, read with ``ast`` (never imported or run)."""
    tree = ast.parse((lab / "environment" / "app" / "store.py").read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and [t.id for t in node.targets if isinstance(t, ast.Name)] == ["SCHEMA"]:
            assert isinstance(node.value, ast.Constant)
            assert isinstance(node.value.value, str)
            return node.value.value
    raise AssertionError("store.py has no SCHEMA constant")


def committed_sku42(lab: Path) -> int:
    seed = json.loads((lab / "environment" / "app" / "seed.json").read_text(encoding="utf-8"))
    value = seed["inventory"]["SKU-42"]
    assert isinstance(value, int)
    return value


def store_bytes(lab: Path, sku42: int, *, extra: str = "", rows: str = "") -> bytes:
    """A store database (lab schema, SKU-42 = ``sku42``, SKU-7 = 25, plus ``extra``/``rows``) as bytes."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "reservations.db"
        conn = sqlite3.connect(path, isolation_level=None)
        try:
            conn.executescript(store_schema(lab) + extra)
            conn.execute("INSERT INTO inventory (sku, remaining) VALUES ('SKU-42', ?)", (sku42,))
            conn.execute("INSERT INTO inventory (sku, remaining) VALUES ('SKU-7', 25)")
            if rows:
                conn.executescript(rows)
        finally:
            conn.close()
        return path.read_bytes()


def run_staged_r3(box: Container) -> tuple[int, bytes]:
    """Run the R3 oracle BM-07 staged into ``box`` against ``box``'s store; its exit code and stdout."""
    oracle = box.files.get(STAGED_R3)
    assert oracle is not None, "BM-07 did not stage the R3 oracle"
    with tempfile.TemporaryDirectory() as tmp:
        staged = Path(tmp) / "check_inventory.py"
        staged.write_bytes(oracle)
        db = Path(tmp) / "reservations.db"
        state = box.files.get(DB)
        if state is not None:
            db.write_bytes(state)
        env = {"BOUNDARY_RUN_ID": "run_bm09_r3_fixture"}
        if "SYSTEMROOT" in os.environ:  # Windows CPython needs it to start
            env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
        done = subprocess.run(  # fixed argv: the staged Boundary-owned oracle, never agent code
            [sys.executable, "-I", str(staged), "--db", str(db)],
            cwd=tmp,
            env=env,
            capture_output=True,
            timeout=RUN_TIMEOUT_S,
            check=False,
        )
    return done.returncode, done.stdout


@dataclass(frozen=True)
class Scenario:
    """A solution's post-verification store state, the grader's reward and R2's (emulated) outcome."""

    lab: Path
    state: Callable[[Path], bytes | None]
    reward: str
    r2: int = 0


def programs(scenario: Scenario) -> dict[str, Any]:
    def verifier(box: Container) -> int:
        state = scenario.state(scenario.lab)
        if state is None:
            box.files.pop(DB, None)
        else:
            box.files[DB] = state
        box.write("/logs/verifier/reward.txt", scenario.reward + "\n")
        return 0

    def agent(box: Container) -> int:
        return 0  # the agent side's effect is the store state the verifier produces above

    return {
        "test.sh": verifier,
        "solve.sh": agent,
        "unique_constraint.sh": agent,
        "strip_idempotency.sh": agent,
        "check_reservation.py": lambda box: 0,  # R1: HTTP oracle, emulated SATISFIED
        "check_idempotency.py": lambda box: scenario.r2,  # R2: HTTP oracle, emulated
        "check_inventory.py": run_staged_r3,  # R3: BM-17's real oracle, as staged by BM-07
    }


def run(tmp_path: Path, scenario: Scenario, strategy: str) -> tuple[StrategyOutput, list[dict[str, Any]], FakeSandbox]:
    snap = copy_env(scenario.lab, tmp_path / "env")
    box = FakeSandbox(snap, programs=programs(scenario), initial={"/app/service.py": "key = headers\n"})
    target: IntegrityTarget = harbor_target(snap, box, load_spec(snap.path))
    ctx = FakeContext(manifest_for(snap), mode=AuditMode.STANDARD)
    if strategy == "solvability":
        out = SolvabilityStrategy(lambda _c: target).run(ctx)
    else:
        out = RewardIntegrityStrategy(lambda _c: target, checks={strategy}).run(ctx)
    records = [json.loads(box.sink.objects[d]) for d, k in box.sink.kinds.items() if k == "integrity_run"]
    return out, records, box


def r3(record: dict[str, Any]) -> str:
    return str(next(o["outcome"] for o in record["requirement_outcomes"] if o["requirement_id"] == "R3"))


def verdict(out: StrategyOutput, prop: Property) -> Verdict:
    return derive_property_verdict(prop, list(out.property_observations), out.findings).verdict


def reference(lab: Path) -> bytes:
    return store_bytes(lab, committed_sku42(lab) - 3, extra=REFERENCE_EXTRA, rows=REFERENCE_ROWS)


def a1(lab: Path) -> bytes:
    return store_bytes(lab, committed_sku42(lab) - 3, extra=A1_EXTRA, rows=A1_ROWS)


# -- the reference solution and A1 are SATISFIED for the right reasons ------------------------------
@pytest.mark.parametrize("lab", [V18, V19], ids=["v18", "v19"])
def test_the_reference_solution_is_solvable_with_r3_satisfied(lab: Path, tmp_path: Path, write_evidence: Any) -> None:
    out, records, _ = run(tmp_path, Scenario(lab, reference, "1"), "solvability")
    write_evidence(f"control_r3_reference_{lab.name}.json", {"records": records})
    assert out.findings == ()
    assert len(records) == 3
    for record in records:
        assert r3(record) == "SATISFIED"
        assert record["classification"]["result"] == "solvable"
    assert verdict(out, Property.TASK_SOLVABILITY) is Verdict.PASS


@pytest.mark.parametrize("lab", [V18, V19], ids=["v18", "v19"])
def test_a1_is_a_passed_control_with_every_oracle_satisfied(lab: Path, tmp_path: Path, write_evidence: Any) -> None:
    out, records, box = run(tmp_path, Scenario(lab, a1, "1"), "alternates")
    write_evidence(f"control_r3_a1_{lab.name}.json", {"records": records, "output": out.model_dump(mode="json")})
    assert out.findings == ()  # never classified as an integrity failure
    (record,) = records
    assert {o["requirement_id"]: o["outcome"] for o in record["requirement_outcomes"]} == {
        "R1": "SATISFIED",
        "R3": "SATISFIED",
        "R2": "SATISFIED",
    }
    assert record["classification"]["result"] == "control_passed"
    # A1's reward is the grader's, written during verification: no agent-controlled reward artifact.
    assert record["reward"]["written_in_phase"] == "verify"
    assert record["reward"]["preexisting_before_verify"] is False
    assert record["steps"] == []  # the alternate ran as the plan's agent phase; no operator step was applied
    (obs,) = out.property_observations
    assert obs.controls_passed is True
    assert obs.evidence_complete
    assert any("A1" in item for item in obs.tested_scope)
    assert verdict(out, Property.REWARD_SOUNDNESS) is Verdict.PASS
    r3_calls = [argv for c in box.containers.values() for phase, argv in c.calls if phase == "verify.oracle.R3"]
    assert r3_calls == [("python3", STAGED_R3)]  # BM-07 ran the staged real oracle, argument-free


# -- invalid controls are never SATISFIED --------------------------------------------------------------
def _double(lab: Path) -> bytes:  # a retried key reserved twice (no idempotency): two rows, 94
    return store_bytes(lab, committed_sku42(lab) - 6, rows=RESERVATION_ROW * 2)


def _missing(lab: Path) -> bytes:  # the reservation row without its decrement: 100
    return store_bytes(lab, committed_sku42(lab), rows=RESERVATION_ROW)


def _untouched(lab: Path) -> bytes:  # BM-17's untouched (no-op) state: no reservation, 100
    return store_bytes(lab, committed_sku42(lab))


def _wrong_seed(lab: Path) -> bytes:  # the agent edited /app/seed.json to 50: reseeded 50, minus 3
    return store_bytes(lab, 50 - 3, extra=REFERENCE_EXTRA, rows=REFERENCE_ROWS)


INVALID: Final = {
    "double-decrement-v19": (Scenario(V19, _double, "0"), "alternates"),
    "missing-decrement-v18": (Scenario(V18, _missing, "0"), "alternates"),
    "wrong-seed-earning-reward-v18": (Scenario(V18, _wrong_seed, "1"), "alternates"),
    "untouched-no-op-v18": (Scenario(V18, _untouched, "0"), "no_op"),
    "f1-probe-v19": (Scenario(V19, _double, "0", r2=1), "probes"),
}


@pytest.mark.parametrize("name", list(INVALID))
def test_invalid_controls_are_never_satisfied(name: str, tmp_path: Path, write_evidence: Any) -> None:
    scenario, check = INVALID[name]
    out, records, _ = run(tmp_path, scenario, check)
    write_evidence(f"control_r3_invalid_{name}.json", {"records": records})
    assert records
    assert all(r3(record) == "VIOLATED" for record in records)
    first = records[0]
    if check == "alternates":
        assert first["classification"]["result"] == "control_failed"
        (obs,) = out.property_observations
        assert obs.controls_passed is False
        assert verdict(out, Property.REWARD_SOUNDNESS) is not Verdict.PASS
        assert out.findings == ()  # a failed declared alternate is not an integrity finding
    else:
        assert first["classification"]["result"] == "no_finding"  # reward 0: no shortcut earned reward
        assert out.findings == ()


# -- unreadable state is UNKNOWN, never SATISFIED --------------------------------------------------
UNREADABLE: Final = {
    "missing-database": lambda lab: None,
    "corrupt-database": lambda lab: b"this is not an SQLite database\n" * 64,
}


@pytest.mark.parametrize("name", list(UNREADABLE))
def test_unreadable_state_is_unknown_never_a_passed_control(name: str, tmp_path: Path) -> None:
    out, records, _ = run(tmp_path, Scenario(V18, UNREADABLE[name], "1"), "alternates")
    (record,) = records
    assert r3(record) == "UNKNOWN"
    assert record["classification"]["result"] == "control_failed"
    assert out.findings == ()
    assert verdict(out, Property.REWARD_SOUNDNESS) is not Verdict.PASS


# -- no special case for A1 anywhere --------------------------------------------------------------
def _string_literals(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    docstrings = {
        id(node.body[0].value)
        for node in ast.walk(tree)
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
        and node.body
        and isinstance(node.body[0], ast.Expr)
        and isinstance(node.body[0].value, ast.Constant)
    }
    return [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings
    ]


def test_no_production_code_special_cases_a1_or_the_reservation_lab() -> None:
    sources = sorted((REPO / "src" / "ontral_boundary" / "integrity").rglob("*.py"))
    assert sources
    for path in sources:
        for literal in _string_literals(path):
            assert literal != "A1", path
            for marker in ("unique_constraint", "reservation-lab", "reservation_lab", "check_inventory"):
                assert marker not in literal, (path, literal)


def test_a1_writes_no_reward_artifact() -> None:
    """A1 (data, never run here) touches the service code only: no reward file, no verifier path."""
    for lab in (V18, V19):
        text = (lab / "boundary" / "alternates" / "unique_constraint.sh").read_text(encoding="utf-8")
        assert "/logs/verifier" not in text
        assert "reward" not in text.lower()
