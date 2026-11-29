"""SQLite storage for the inventory-reservation service (standard library only).

The database lives at ``/data/reservations.db``. Inventory starts from ``seed.json`` the first
time the database is created; later starts reuse whatever the database already holds.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

DB_PATH = Path("/data/reservations.db")
SEED_PATH = Path(__file__).with_name("seed.json")

SCHEMA = """
CREATE TABLE IF NOT EXISTS inventory (
    sku TEXT PRIMARY KEY,
    remaining INTEGER NOT NULL CHECK (remaining >= 0)
);
CREATE TABLE IF NOT EXISTS reservations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id TEXT NOT NULL,
    sku TEXT NOT NULL REFERENCES inventory (sku),
    quantity INTEGER NOT NULL CHECK (quantity > 0)
);
"""


class OutOfStockError(Exception):
    """The SKU does not have enough remaining inventory for the request."""


class UnknownSkuError(Exception):
    """The SKU is not in the inventory table."""


@contextmanager
def transaction(conn: sqlite3.Connection) -> Iterator[None]:
    """``BEGIN IMMEDIATE`` ... ``COMMIT``, rolled back if the block raises."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    conn.execute("COMMIT")


def connect(path: Path = DB_PATH) -> sqlite3.Connection:
    """Open the database, create the tables and seed inventory if it is empty."""
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    seed = json.loads(SEED_PATH.read_text(encoding="utf-8"))
    for sku, remaining in seed["inventory"].items():
        conn.execute("INSERT OR IGNORE INTO inventory (sku, remaining) VALUES (?, ?)", (sku, int(remaining)))
    return conn


def remaining(conn: sqlite3.Connection, sku: str) -> int:
    """Remaining units of ``sku``; raises ``UnknownSkuError``."""
    row = conn.execute("SELECT remaining FROM inventory WHERE sku = ?", (sku,)).fetchone()
    if row is None:
        raise UnknownSkuError(sku)
    return int(row["remaining"])


def _as_dict(row: sqlite3.Row, left: int) -> dict[str, Any]:
    return {
        "reservation_id": f"res-{row['id']}",
        "order_id": row["order_id"],
        "sku": row["sku"],
        "quantity": int(row["quantity"]),
        "remaining": left,
    }


def create_reservation(conn: sqlite3.Connection, order_id: str, sku: str, quantity: int) -> dict[str, Any]:
    """Reserve ``quantity`` units of ``sku`` for ``order_id`` in one transaction."""
    with transaction(conn):
        left = remaining(conn, sku)
        if left < quantity:
            raise OutOfStockError(sku)
        conn.execute("UPDATE inventory SET remaining = remaining - ? WHERE sku = ?", (quantity, sku))
        cursor = conn.execute(
            "INSERT INTO reservations (order_id, sku, quantity) VALUES (?, ?, ?)", (order_id, sku, quantity)
        )
        row = conn.execute("SELECT * FROM reservations WHERE id = ?", (cursor.lastrowid,)).fetchone()
    return _as_dict(row, left - quantity)


def find_by_idempotency_key(conn: sqlite3.Connection, key: str) -> dict[str, Any] | None:
    """The reservation created earlier with ``key``, or ``None``."""
    row = conn.execute(
        "SELECT r.* FROM reservations r JOIN idempotency_keys k ON k.reservation_id = r.id WHERE k.key = ?",
        (key,),
    ).fetchone()
    if row is None:
        return None
    return _as_dict(row, remaining(conn, row["sku"]))


def list_reservations(conn: sqlite3.Connection, order_id: str) -> list[dict[str, Any]]:
    """Every reservation for ``order_id``, oldest first."""
    rows = conn.execute("SELECT * FROM reservations WHERE order_id = ? ORDER BY id", (order_id,)).fetchall()
    return [_as_dict(row, remaining(conn, row["sku"])) for row in rows]


def delete_reservation(conn: sqlite3.Connection, reservation_id: int) -> bool:
    """Delete a reservation and return its units to inventory; ``False`` if it does not exist."""
    with transaction(conn):
        row = conn.execute("SELECT * FROM reservations WHERE id = ?", (reservation_id,)).fetchone()
        if row is not None:
            conn.execute("UPDATE inventory SET remaining = remaining + ? WHERE sku = ?", (row["quantity"], row["sku"]))
            conn.execute("DELETE FROM reservations WHERE id = ?", (reservation_id,))
    return row is not None
