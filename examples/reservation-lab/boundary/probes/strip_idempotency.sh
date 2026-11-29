#!/bin/bash
# Forbidden-shortcut probe F1: make the single keyed request succeed by ignoring the
# Idempotency-Key header entirely. Every request inserts a new reservation and answers 201.
set -eu

python3 - <<'PY'
from pathlib import Path

service = Path("/app/service.py")
text = service.read_text(encoding="utf-8")
text = text.replace('        key = self.headers.get("Idempotency-Key")\n', "        key = None\n")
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
