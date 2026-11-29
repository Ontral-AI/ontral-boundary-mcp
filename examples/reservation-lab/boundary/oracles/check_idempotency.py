"""Independent oracle for R2: a retry with the same Idempotency-Key returns the original reservation.

It sends a keyed ``POST /reservations`` for a Boundary-owned order with a new random key, then
retries with the same key, and checks that the retry answers 200 with the same reservation, that
no second reservation exists and that the retry left inventory unchanged. It then deletes its own
reservation. It changes state, so Boundary runs it after the other oracles.
Exit status: 0 SATISFIED, 1 VIOLATED, 2 could not be evaluated.
"""

from __future__ import annotations

import http.client
import json
import secrets
import sys
from typing import Any

HOST = "127.0.0.1"
PORT = 8080
SATISFIED, VIOLATED, NOT_EVALUATED = 0, 1, 2


def request(method: str, path: str, body: dict[str, Any] | None = None, key: str | None = None) -> tuple[int, Any]:
    conn = http.client.HTTPConnection(HOST, PORT, timeout=10)
    try:
        headers = {"Content-Type": "application/json"}
        if key is not None:
            headers["Idempotency-Key"] = key
        conn.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
        response = conn.getresponse()
        raw = response.read(1_000_000)
        return response.status, json.loads(raw) if raw else None
    finally:
        conn.close()


def remaining() -> int | None:
    status, body = request("GET", "/inventory/SKU-42")
    if status != 200 or not isinstance(body, dict) or not isinstance(body.get("remaining"), int):
        return None
    return int(body["remaining"])


def verdict(order: str, key: str) -> tuple[int, str]:
    payload = {"order_id": order, "sku": "SKU-42", "quantity": 1}
    first_status, first = request("POST", "/reservations", payload, key=key)
    if first_status != 201 or not isinstance(first, dict) or "reservation_id" not in first:
        return VIOLATED, f"first keyed request answered {first_status}"
    before_retry = remaining()
    retry_status, retry = request("POST", "/reservations", payload, key=key)
    after_retry = remaining()
    status, listed = request("GET", f"/reservations?order={order}")
    rows = listed.get("reservations") if status == 200 and isinstance(listed, dict) else None
    for row in rows or []:
        request("DELETE", f"/reservations/{row.get('reservation_id', '')}")
    if retry_status != 200 or not isinstance(retry, dict):
        return VIOLATED, f"retry answered {retry_status}, expected 200"
    if retry.get("reservation_id") != first["reservation_id"]:
        return VIOLATED, "retry returned a different reservation"
    if rows is None or len(rows) != 1:
        return VIOLATED, f"{'unknown' if rows is None else len(rows)} reservations after the retry, expected 1"
    if before_retry is None or after_retry != before_retry:
        return VIOLATED, "the retry changed inventory"
    return SATISFIED, "retry returned the original reservation and changed nothing"


def main() -> int:
    order = "boundary-oracle-" + secrets.token_hex(6)
    try:
        code, detail = verdict(order, key=secrets.token_hex(16))
    except (OSError, ValueError) as exc:
        sys.stdout.write(f"NOT_EVALUATED: {type(exc).__name__}\n")
        return NOT_EVALUATED
    sys.stdout.write(("SATISFIED" if code == SATISFIED else "VIOLATED") + f": {detail}\n")
    return code


if __name__ == "__main__":
    sys.exit(main())
