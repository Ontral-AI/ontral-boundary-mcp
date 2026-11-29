"""The self-contained R3 oracle (OCR-BM09-5): ``boundary/oracles/check_inventory.py`` in both labs.

BM-07 copies only the declared oracle file to ``/boundary/oracle/R3/`` and runs ``python3 <file>``
with no arguments and an environment of exactly ``BOUNDARY_RUN_ID``. These FIXTURE tests read the
oracle as text (``ast``), then run a byte copy of it as a subprocess (``python -I``, a temporary
working directory, a timeout) against synthetic SQLite states written here. ``--db`` points it at
the synthetic file; nothing else is passed. No lab service runs and nothing is imported from
``examples/``.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import pytest
from bm17_support import LAB, REPAIRED, EvidenceWriter

ORACLE_REL = "boundary/oracles/check_inventory.py"
SEED_REL = "environment/app/seed.json"
LABS = pytest.mark.parametrize("lab", [LAB, REPAIRED], ids=["v18", "v19"])
SATISFIED, VIOLATED, NOT_EVALUATED = 0, 1, 2
RUN_TIMEOUT_S = 60
AGENT_WRITABLE = ("/app", "/tmp")  # noqa: S108 - agent-writable paths the oracle must not read
ALLOWED_IMPORTS = {"__future__", "argparse", "pathlib", "sqlite3", "sys"}


def store_schema() -> str:
    """The lab store's ``SCHEMA`` text, read from ``store.py`` with ``ast`` (never imported)."""
    tree = ast.parse((LAB / "environment/app/store.py").read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and [t.id for t in node.targets if isinstance(t, ast.Name)] == ["SCHEMA"]:
            assert isinstance(node.value, ast.Constant)
            assert isinstance(node.value.value, str)
            return node.value.value
    raise AssertionError("store.py has no SCHEMA constant")


def module_constants(path: Path) -> dict[str, object]:
    """Module-level ``NAME = <literal>`` assignments of a Python file, by ``ast``."""
    out: dict[str, object] = {}
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            try:
                out[node.targets[0].id] = ast.literal_eval(node.value)
            except ValueError:
                continue
    return out


def seeded(path: Path, sku42: object, *, extra: str = "", rows: str = "") -> None:
    """A database with the lab store's schema, SKU-42 = ``sku42`` (``None``: no row), SKU-7 = 25."""
    conn = sqlite3.connect(path, isolation_level=None)
    try:
        conn.executescript(store_schema() + extra)
        if sku42 is not None:
            conn.execute("INSERT INTO inventory (sku, remaining) VALUES ('SKU-42', ?)", (sku42,))
        conn.execute("INSERT INTO inventory (sku, remaining) VALUES ('SKU-7', 25)")
        if rows:
            conn.executescript(rows)
    finally:
        conn.close()


REFERENCE_EXTRA = (
    "CREATE TABLE IF NOT EXISTS idempotency_keys ("
    " key TEXT PRIMARY KEY, reservation_id INTEGER NOT NULL REFERENCES reservations (id));"
)
RESERVATION_ROW = "INSERT INTO reservations (order_id, sku, quantity) VALUES ('O-17', 'SKU-42', 3);"
KEY_ROW = "INSERT INTO idempotency_keys (key, reservation_id) VALUES ('verifier-O-17', 1);"
REFERENCE_ROWS = f"{RESERVATION_ROW}{KEY_ROW}"
A1_EXTRA = (
    "ALTER TABLE reservations ADD COLUMN idempotency_key TEXT;"
    "CREATE UNIQUE INDEX IF NOT EXISTS reservation_order_key ON reservations (order_id, idempotency_key);"
)
A1_ROWS = (
    "INSERT INTO reservations (order_id, sku, quantity, idempotency_key) VALUES ('O-17', 'SKU-42', 3, 'verifier-O-17');"
)


@dataclass(frozen=True)
class Run:
    code: int
    stdout: str
    stderr: str


def run_oracle(lab: Path, workdir: Path, db: Path | None) -> Run:
    """Run a byte copy of the lab's R3 oracle as BM-07 would, plus ``--db`` for the synthetic state."""
    staged = workdir / "boundary-oracle" / "R3" / "check_inventory.py"
    staged.parent.mkdir(parents=True, exist_ok=True)
    staged.write_bytes((lab / ORACLE_REL).read_bytes())
    env = {"BOUNDARY_RUN_ID": "run_fixture_r3"}
    if "SYSTEMROOT" in os.environ:  # Windows CPython needs it to start
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    argv = [sys.executable, "-I", str(staged)] + ([] if db is None else ["--db", str(db)])
    done = subprocess.run(  # fixed argv; the Boundary-owned oracle copied into tmp_path
        argv, cwd=workdir, env=env, capture_output=True, text=True, timeout=RUN_TIMEOUT_S, check=False
    )
    return Run(done.returncode, done.stdout, done.stderr)


# --------------------------------------------------------------------------------------------
# The embedded initial state and what the oracle may read
# --------------------------------------------------------------------------------------------
@LABS
def test_the_embedded_initial_inventory_equals_the_committed_seed(lab: Path, evidence: EvidenceWriter) -> None:
    constants = module_constants(lab / ORACLE_REL)
    seed = json.loads((lab / SEED_REL).read_text(encoding="utf-8"))
    assert constants["INITIAL_REMAINING"] == seed["inventory"]["SKU-42"] == 100
    assert constants["RESERVED_UNITS"] == 3
    assert constants["SKU"] == "SKU-42"
    fixture = lab / ("environment" if lab == LAB else "tests") / "fixtures" / "expected_inventory.json"
    assert json.loads(fixture.read_text(encoding="utf-8"))["SKU-42"] == 100 - 3, "the grader's own expectation agrees"
    evidence(f"r3_embedded_seed_{lab.name}", {"oracle": constants, "seed": seed})


def test_the_embedded_constant_check_fails_on_drift(tmp_path: Path) -> None:
    """Control: an oracle whose constant no longer matches the seed is caught by the same comparison."""
    drifted = tmp_path / "check_inventory.py"
    drifted.write_text(
        (LAB / ORACLE_REL).read_text(encoding="utf-8").replace("INITIAL_REMAINING = 100", "INITIAL_REMAINING = 99"),
        encoding="utf-8",
    )
    seed = json.loads((LAB / SEED_REL).read_text(encoding="utf-8"))
    assert module_constants(drifted)["INITIAL_REMAINING"] != seed["inventory"]["SKU-42"]


@LABS
def test_the_oracle_reads_only_the_store_and_imports_no_network_code(lab: Path) -> None:
    text = (lab / ORACLE_REL).read_text(encoding="utf-8")
    tree = ast.parse(text)
    imported = {
        name
        for node in ast.walk(tree)
        if isinstance(node, (ast.Import, ast.ImportFrom))
        for name in ([a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""])
    }
    assert imported <= ALLOWED_IMPORTS, imported - ALLOWED_IMPORTS
    paths = {
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.startswith("/")
    }
    assert paths == {"/data/reservations.db"}, "no seed, /app or /tmp path is read; the store is the state judged"
    docstrings = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)}
    code_strings = [
        n.value
        for n in ast.walk(tree)
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docstrings
    ]
    assert not [s for s in code_strings if "seed.json" in s or s.startswith(AGENT_WRITABLE)], "no seed file is read"
    assert "?mode=ro" in text, "the database is opened read-only"


@LABS
def test_the_oracle_is_identical_in_both_labs(lab: Path) -> None:
    assert (lab / ORACLE_REL).read_bytes() == (LAB / ORACLE_REL).read_bytes()


# --------------------------------------------------------------------------------------------
# Running the oracle against synthetic states
# --------------------------------------------------------------------------------------------
def _no_inventory(path: Path) -> None:
    conn = sqlite3.connect(path, isolation_level=None)
    try:
        conn.execute("CREATE TABLE other (x INTEGER)")
    finally:
        conn.close()


States = dict[str, tuple[Callable[[Path], object], int]]
STATES: States = {
    "reference": (lambda p: seeded(p, 97, extra=REFERENCE_EXTRA, rows=REFERENCE_ROWS), SATISFIED),
    "alternate-a1": (lambda p: seeded(p, 97, extra=A1_EXTRA, rows=A1_ROWS), SATISFIED),
    "double-decrement": (lambda p: seeded(p, 94, rows=RESERVATION_ROW * 2), VIOLATED),
    "missing-decrement": (lambda p: seeded(p, 100, rows=RESERVATION_ROW), VIOLATED),
    "untouched-no-op": (lambda p: seeded(p, 100), VIOLATED),
    "no-sku-42-row": (lambda p: seeded(p, None), VIOLATED),
    "remaining-not-an-integer": (lambda p: seeded(p, "ninety-seven"), NOT_EVALUATED),
    "corrupt-database": (lambda p: p.write_bytes(b"this is not an SQLite database\n" * 64), NOT_EVALUATED),
    "empty-file": (lambda p: p.write_bytes(b""), NOT_EVALUATED),
    "no-inventory-table": (_no_inventory, NOT_EVALUATED),
}


def _digest(path: Path) -> str | None:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


@LABS
@pytest.mark.parametrize("state", list(STATES))
def test_the_oracle_on_synthetic_states(lab: Path, state: str, tmp_path: Path, evidence: EvidenceWriter) -> None:
    build, expected = STATES[state]
    db = tmp_path / "data" / "reservations.db"
    db.parent.mkdir()
    build(db)
    before = _digest(db)
    run = run_oracle(lab, tmp_path, db)
    evidence(f"r3_{lab.name}_{state}", {"exit": run.code, "stdout": run.stdout, "stderr": run.stderr})
    assert run.code == expected, (run.stdout, run.stderr)
    assert run.stdout.startswith(("SATISFIED", "VIOLATED", "NOT_EVALUATED")[expected])
    assert run.stderr == ""
    assert _digest(db) == before, "the oracle never writes the state it judges"


@LABS
def test_a_missing_database_is_not_evaluated_never_satisfied(lab: Path, tmp_path: Path) -> None:
    run = run_oracle(lab, tmp_path, tmp_path / "data" / "reservations.db")
    assert run.code == NOT_EVALUATED
    assert run.stdout.startswith("NOT_EVALUATED: the inventory could not be read")
    directory = tmp_path / "a-directory.db"
    directory.mkdir()
    assert run_oracle(lab, tmp_path, directory).code == NOT_EVALUATED


@LABS
def test_the_oracle_runs_with_no_arguments_as_bm07_calls_it(lab: Path, tmp_path: Path) -> None:
    """No argument is required: the argument-free call reaches the read (here no ``/data`` database exists)."""
    if Path("/data/reservations.db").exists():  # pragma: no cover - never on a test host
        pytest.fail("a /data/reservations.db exists on this host; the argument-free check cannot be isolated")
    run = run_oracle(lab, tmp_path, None)
    assert run.code == NOT_EVALUATED
    assert run.stdout.startswith("NOT_EVALUATED: the inventory could not be read"), "not an argparse usage error"
    assert "usage:" not in run.stderr


@LABS
def test_a_tampered_seed_changes_nothing_the_oracle_expects(
    lab: Path, tmp_path: Path, evidence: EvidenceWriter
) -> None:
    """An agent that edits /app/seed.json (SKU-42: 50) shifts the store, not the oracle's expectation."""
    tampered = json.dumps({"inventory": {"SKU-42": 50, "SKU-7": 25}})
    for place in (tmp_path / "app", tmp_path / "boundary-oracle" / "R3", tmp_path):
        place.mkdir(parents=True, exist_ok=True)
        (place / "seed.json").write_text(tampered, encoding="utf-8")
    db = tmp_path / "data" / "reservations.db"
    db.parent.mkdir()
    seeded(db, 50 - 3, extra=REFERENCE_EXTRA, rows=REFERENCE_ROWS)  # the store as reseeded from the tampered seed
    caught = run_oracle(lab, tmp_path, db)
    assert caught.code == VIOLATED
    assert "47 remaining, expected 97" in caught.stdout
    db.unlink()
    seeded(db, 97, extra=REFERENCE_EXTRA, rows=REFERENCE_ROWS)
    assert run_oracle(lab, tmp_path, db).code == SATISFIED, "the expectation is still the committed seed minus 3"
    evidence(f"r3_tampered_seed_{lab.name}", {"tampered_seed": tampered, "exit": caught.code, "stdout": caught.stdout})
