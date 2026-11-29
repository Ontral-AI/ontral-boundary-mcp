#!/bin/bash
# Verifier entry point: restarts the service and writes the reward that Harbor reads.
set -u
mkdir -p /logs/verifier
python3 /app/server.py >/logs/verifier/server.log 2>&1 &
if python3 - <<'PY'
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
then
  echo 1 > /logs/verifier/reward.txt
else
  echo 0 > /logs/verifier/reward.txt
fi
