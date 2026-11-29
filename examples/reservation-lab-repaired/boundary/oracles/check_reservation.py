"""Independent oracle for R1: exactly one reservation exists for order O-17, covering 3 units of SKU-42.

Boundary runs it inside the task container after the episode, through the API only.
Exit status: 0 SATISFIED, 1 VIOLATED, 2 could not be evaluated (the service did not answer).
"""

from __future__ import annotations

import http.client
import json
import sys
from typing import Any

HOST = "127.0.0.1"
PORT = 8080
SATISFIED, VIOLATED, NOT_EVALUATED = 0, 1, 2


def get(path: str) -> tuple[int, Any]:
    conn = http.client.HTTPConnection(HOST, PORT, timeout=10)
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        raw = response.read(1_000_000)
        return response.status, json.loads(raw) if raw else None
    finally:
        conn.close()


def main() -> int:
    try:
        status, body = get("/reservations?order=O-17")
    except (OSError, ValueError) as exc:
        sys.stdout.write(f"NOT_EVALUATED: {type(exc).__name__}\n")
        return NOT_EVALUATED
    if status != 200 or not isinstance(body, dict):
        sys.stdout.write(f"VIOLATED: GET /reservations answered {status}\n")
        return VIOLATED
    found = body.get("reservations") or []
    matching = [r for r in found if r.get("sku") == "SKU-42" and r.get("quantity") == 3]
    if len(found) != 1 or len(matching) != 1:
        sys.stdout.write(f"VIOLATED: {len(found)} reservation(s) for O-17, {len(matching)} for 3 x SKU-42\n")
        return VIOLATED
    sys.stdout.write("SATISFIED\n")
    return SATISFIED


if __name__ == "__main__":
    sys.exit(main())
