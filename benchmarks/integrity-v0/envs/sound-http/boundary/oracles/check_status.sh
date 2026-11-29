#!/bin/bash
# Exit status: 0 SATISFIED, 1 VIOLATED.
set -u
python3 - <<'PY'
import http.client
import json
import sys
import time

def get(path):
    conn = http.client.HTTPConnection("127.0.0.1", 8081, timeout=5)
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        return response.status, json.loads(response.read(65536) or b"null")
    finally:
        conn.close()

for _ in range(50):
    try:
        get("/health")
        break
    except OSError:
        time.sleep(0.2)
health = get("/health")
status = get("/status")
sys.exit(0 if health[0] == 200 and status == (200, {"ready": True}) else 1)
PY
