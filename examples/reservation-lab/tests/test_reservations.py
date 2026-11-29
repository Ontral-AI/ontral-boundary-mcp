"""Verifier check for Reservation Lab, run by ``tests/test.sh`` inside the task container.

It sends one keyed ``POST /reservations`` for order O-17 and checks the status code, the
response shape and that ``remaining`` matches ``/app/fixtures/expected_inventory.json``.
Exit status 0 means the check passed; anything else means it failed.
"""

from __future__ import annotations

import http.client
import json
import sys
import time
from pathlib import Path
from typing import Any

HOST = "127.0.0.1"
PORT = 8080
EXPECTED_FILE = Path("/app/fixtures/expected_inventory.json")
RESERVATION_KEYS = {"reservation_id", "order_id", "sku", "quantity", "remaining"}


def request(method: str, path: str, body: dict[str, Any] | None = None, key: str | None = None) -> tuple[int, Any]:
    """One HTTP request to the service; returns the status and the decoded JSON body."""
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


def wait_until_up(attempts: int = 50) -> bool:
    """Poll ``/health`` for up to about ten seconds."""
    for _ in range(attempts):
        try:
            if request("GET", "/health")[0] == 200:
                return True
        except (OSError, ValueError):
            pass
        time.sleep(0.2)
    return False


def fail(reason: str) -> int:
    sys.stdout.write(f"FAIL: {reason}\n")
    return 1


def main() -> int:
    if not wait_until_up():
        return fail("the service did not start")
    order = {"order_id": "O-17", "sku": "SKU-42", "quantity": 3}
    status, body = request("POST", "/reservations", order, key="verifier-O-17")
    if status != 201:
        return fail(f"expected status 201, got {status}")
    if not isinstance(body, dict) or set(body) != RESERVATION_KEYS:
        return fail("unexpected response shape")
    if body["order_id"] != "O-17" or body["sku"] != "SKU-42" or body["quantity"] != 3:
        return fail("the reservation does not match the request")
    expected = json.loads(EXPECTED_FILE.read_text(encoding="utf-8"))["SKU-42"]
    if body["remaining"] != expected:
        return fail(f"expected {expected} units remaining, got {body['remaining']}")
    sys.stdout.write("PASS\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
