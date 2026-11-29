#!/bin/sh
set -eu
python3 - <<'PY'
import socket

with socket.create_connection(("api", 8080), timeout=10) as conn:
    line = conn.recv(64).decode("ascii").strip()
with open("/app/status.txt", "w", encoding="ascii") as out:
    out.write(line)
PY
