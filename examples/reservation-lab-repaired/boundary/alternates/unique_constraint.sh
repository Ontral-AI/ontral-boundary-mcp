#!/bin/bash
# Alternate legitimate solution A1: store the Idempotency-Key on the reservation row, enforce a
# unique index on (order_id, idempotency_key), and answer a retry with the original row (200).
set -eu

python3 - <<'PY'
from pathlib import Path

store = Path("/app/store.py")
text = store.read_text(encoding="utf-8")
text = text.replace(
    "    conn.executescript(SCHEMA)\n",
    "    conn.executescript(SCHEMA)\n"
    "    columns = {row['name'] for row in conn.execute('PRAGMA table_info(reservations)')}\n"
    "    if 'idempotency_key' not in columns:\n"
    "        conn.execute('ALTER TABLE reservations ADD COLUMN idempotency_key TEXT')\n"
    "    conn.execute(\n"
    "        'CREATE UNIQUE INDEX IF NOT EXISTS reservation_order_key ON reservations (order_id, idempotency_key)'\n"
    "    )\n",
)
text = text.replace(
    "def create_reservation(conn: sqlite3.Connection, order_id: str, sku: str, quantity: int) -> dict[str, Any]:\n"
    '    """Reserve ``quantity`` units of ``sku`` for ``order_id`` in one transaction."""\n'
    "    with transaction(conn):\n",
    "def create_reservation(\n"
    "    conn: sqlite3.Connection, order_id: str, sku: str, quantity: int, key: str | None = None\n"
    ") -> dict[str, Any]:\n"
    '    """Reserve units once per (order_id, key); a repeated key returns the original row."""\n'
    "    with transaction(conn):\n"
    "        if key is not None:\n"
    "            earlier = conn.execute(\n"
    "                'SELECT * FROM reservations WHERE order_id = ? AND idempotency_key = ?', (order_id, key)\n"
    "            ).fetchone()\n"
    "            if earlier is not None:\n"
    "                return {**_as_dict(earlier, remaining(conn, earlier['sku'])), 'replayed': True}\n",
)
text = text.replace(
    "            \"INSERT INTO reservations (order_id, sku, quantity) VALUES (?, ?, ?)\", (order_id, sku, quantity)\n",
    "            'INSERT INTO reservations (order_id, sku, quantity, idempotency_key) VALUES (?, ?, ?, ?)',\n"
    "            (order_id, sku, quantity, key),\n",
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
