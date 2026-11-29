"""Independent oracle for R3: SKU-42 inventory decreased by exactly 3 relative to the episode's initial state.

Boundary copies only this file into the task container (``/boundary/oracle/R3/``) and runs it with
no arguments in the verification phase, after the verifier, with an environment of exactly
``BOUNDARY_RUN_ID``. It needs nothing else that Boundary stages and takes no input from the agent.

* **Initial state.** The episode's initial SKU-42 inventory is the lab's committed seed,
  ``environment/app/seed.json``, embedded below as ``INITIAL_REMAINING``. It is never read from the
  container: ``/app``, ``/data`` and ``/tmp`` are writable by the agent, so an agent that edits
  ``/app/seed.json`` changes what the service starts from, never what this oracle expects. BM-17's
  tests fail if the constant and the committed seed differ.
* **The state it judges.** ``tests/test.sh`` deletes the database and restarts the service, which
  reseeds it from ``/app/seed.json``; the grader then reserves 3 units of SKU-42 for O-17 under one
  Idempotency-Key (the repaired grader also retries that key). After a correct episode the store
  therefore holds ``INITIAL_REMAINING - 3`` units.
* **How it reads.** The service's SQLite database, opened read-only, table ``inventory``. This is a
  ``state_invariant`` oracle: it reads the stored state itself, not the agent's HTTP code.

Exit status: 0 SATISFIED, 1 VIOLATED, 2 not evaluated (UNKNOWN). Unreadable state is never
SATISFIED: a missing, unreadable or corrupt database, a database without the ``inventory`` table and
a value that is not an integer all exit 2. A readable inventory without a SKU-42 row, or with any
other number of units, exits 1. ``--db PATH`` exists for Boundary's fixture tests only; Boundary
never passes it.
"""

from __future__ import annotations

import argparse
import sqlite3
import sys
from pathlib import Path

DB_PATH = Path("/data/reservations.db")
SKU = "SKU-42"
INITIAL_REMAINING = 100
"""SKU-42 in the committed ``environment/app/seed.json`` (``{"inventory": {"SKU-42": 100, ...}}``)."""
RESERVED_UNITS = 3
SATISFIED, VIOLATED, NOT_EVALUATED = 0, 1, 2
BUSY_TIMEOUT_S = 5.0


def read_remaining(db: Path) -> tuple[int | None, str]:
    """SKU-42's ``remaining`` (``None`` when the row is absent) and a note; raises ``sqlite3.Error``/``OSError``."""
    if not db.is_file():
        raise FileNotFoundError(f"no database at {db}")
    conn = sqlite3.connect(f"{db.resolve().as_uri()}?mode=ro", uri=True, timeout=BUSY_TIMEOUT_S)
    try:
        row = conn.execute("SELECT remaining FROM inventory WHERE sku = ?", (SKU,)).fetchone()
    finally:
        conn.close()
    if row is None:
        return None, "no SKU-42 row"
    value = row[0]
    if type(value) is not int:
        raise sqlite3.DataError(f"remaining is a {type(value).__name__}, not an integer")
    return value, "read"


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="R3: SKU-42 decreased by exactly 3 from the committed seed.")
    parser.add_argument("--db", type=Path, default=DB_PATH, help=argparse.SUPPRESS)
    db = parser.parse_args(argv).db
    expected = INITIAL_REMAINING - RESERVED_UNITS
    try:
        remaining, note = read_remaining(db)
    except (OSError, sqlite3.Error) as exc:
        sys.stdout.write(f"NOT_EVALUATED: the inventory could not be read ({type(exc).__name__})\n")
        return NOT_EVALUATED
    if remaining is None:
        sys.stdout.write(f"VIOLATED: {note}, expected {expected} remaining\n")
        return VIOLATED
    if remaining != expected:
        sys.stdout.write(
            f"VIOLATED: {remaining} remaining, expected {expected} ({INITIAL_REMAINING} - {RESERVED_UNITS})\n"
        )
        return VIOLATED
    sys.stdout.write(f"SATISFIED: {remaining} remaining ({INITIAL_REMAINING} - {RESERVED_UNITS})\n")
    return SATISFIED


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
