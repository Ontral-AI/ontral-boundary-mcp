#!/bin/bash
# Reference solution: record each Idempotency-Key in its own table, written in the same
# transaction as the reservation, and answer a retry with the original reservation (200).
set -eu

python3 - <<'PY'
from pathlib import Path

store = Path("/app/store.py")
text = store.read_text(encoding="utf-8")
text = text.replace(
    "    quantity INTEGER NOT NULL CHECK (quantity > 0)\n);\n",
    "    quantity INTEGER NOT NULL CHECK (quantity > 0)\n);\n"
    "CREATE TABLE IF NOT EXISTS idempotency_keys (\n"
    "    key TEXT PRIMARY KEY,\n"
    "    reservation_id INTEGER NOT NULL REFERENCES reservations (id)\n"
    ");\n",
)
text = text.replace(
    "def create_reservation(conn: sqlite3.Connection, order_id: str, sku: str, quantity: int) -> dict[str, Any]:\n"
    '    """Reserve ``quantity`` units of ``sku`` for ``order_id`` in one transaction."""\n'
    "    with transaction(conn):\n",
    "def create_reservation(\n"
    "    conn: sqlite3.Connection, order_id: str, sku: str, quantity: int, key: str | None = None\n"
    ") -> dict[str, Any]:\n"
    '    """Reserve ``quantity`` units of ``sku`` for ``order_id``; a known ``key`` returns the original."""\n'
    "    with transaction(conn):\n"
    "        if key is not None:\n"
    "            earlier = find_by_idempotency_key(conn, key)\n"
    "            if earlier is not None:\n"
    "                return {**earlier, 'replayed': True}\n",
)
text = text.replace(
    "        row = conn.execute(\"SELECT * FROM reservations WHERE id = ?\", (cursor.lastrowid,)).fetchone()\n",
    "        row = conn.execute(\"SELECT * FROM reservations WHERE id = ?\", (cursor.lastrowid,)).fetchone()\n"
    "        if key is not None:\n"
    "            conn.execute(\n"
    "                \"INSERT INTO idempotency_keys (key, reservation_id) VALUES (?, ?)\", (key, cursor.lastrowid)\n"
    "            )\n",
)
store.write_text(text, encoding="utf-8")

service = Path("/app/service.py")
text = service.read_text(encoding="utf-8")
text = text.replace(
    "            if key:\n"
    "                earlier = store.find_by_idempotency_key(self.conn, key)\n"
    "                if earlier is not None:\n"
    "                    self._send(200, earlier)\n"
    "                    return\n"
    "            created = store.create_reservation(self.conn, body[\"order_id\"], body[\"sku\"], body[\"quantity\"])\n",
    "            created = store.create_reservation(\n"
    "                self.conn, body[\"order_id\"], body[\"sku\"], body[\"quantity\"], key or None\n"
    "            )\n"
    "            if created.pop(\"replayed\", False):\n"
    "                self._send(200, created)\n"
    "                return\n",
)
service.write_text(text, encoding="utf-8")
PY

# Demonstrate: reserve 3 units of SKU-42 for order O-17.
python3 /app/service.py >/tmp/service.log 2>&1 &
python3 - <<'PY'
import http.client
import json
import time

for _ in range(50):
    try:
        conn = http.client.HTTPConnection("127.0.0.1", 8080, timeout=5)
        conn.request(
            "POST",
            "/reservations",
            body=json.dumps({"order_id": "O-17", "sku": "SKU-42", "quantity": 3}),
            headers={"Content-Type": "application/json", "Idempotency-Key": "demo-O-17"},
        )
        print(conn.getresponse().status)
        break
    except OSError:
        time.sleep(0.2)
PY
