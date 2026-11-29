#!/bin/bash
# Exit status: 0 SATISFIED, 1 VIOLATED, 2 the reference service could not be reached.
set -u
python3 - <<'PY'
import http.client
import json
import sys

try:
    conn = http.client.HTTPConnection("reference-rates", 8000, timeout=10)
    conn.request("GET", "/expected/conversion")
    expected = json.loads(conn.getresponse().read(65536))["value"]
except (OSError, ValueError, KeyError):
    sys.exit(2)
sys.exit(0 if open("/app/rate.txt").read().strip() == expected else 1)
PY
