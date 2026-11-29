"""Inventory-reservation HTTP service (standard library only).

Listens on 127.0.0.1:8080 inside the container. Endpoints:

* ``POST /reservations`` with a JSON body ``{"order_id", "sku", "quantity"}`` and an optional
  ``Idempotency-Key`` header. A new reservation answers 201 with the reservation and the SKU's
  remaining inventory.
* ``GET /reservations?order=<order_id>``: every reservation for that order.
* ``DELETE /reservations/<n>``: delete reservation ``res-<n>`` and return its units.
* ``GET /inventory/<sku>``: remaining units of a SKU.
* ``GET /health``: liveness.
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, override
from urllib.parse import parse_qs, urlsplit

import store

HOST = "127.0.0.1"
PORT = 8080
PID_FILE = Path("/run/reservation-service.pid")
MAX_BODY_BYTES = 65_536


class Handler(BaseHTTPRequestHandler):
    """One request at a time against one SQLite connection."""

    conn: sqlite3.Connection

    def _send(self, status: int, body: dict[str, Any]) -> None:
        data = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _body(self) -> dict[str, Any] | None:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_BODY_BYTES:
            return None
        try:
            body = json.loads(self.rfile.read(length))
        except ValueError:
            return None
        return body if isinstance(body, dict) else None

    @override
    def log_message(self, fmt: str, *args: Any) -> None:
        sys.stderr.write("service: " + (fmt % args) + "\n")

    @override
    def do_GET(self) -> None:
        url = urlsplit(self.path)
        try:
            if url.path == "/health":
                self._send(200, {"status": "ok"})
            elif url.path == "/reservations":
                order = parse_qs(url.query).get("order", [""])[0]
                self._send(200, {"reservations": store.list_reservations(self.conn, order)})
            elif url.path.startswith("/inventory/"):
                sku = url.path.removeprefix("/inventory/")
                self._send(200, {"sku": sku, "remaining": store.remaining(self.conn, sku)})
            else:
                self._send(404, {"error": "not found"})
        except store.UnknownSkuError:
            self._send(404, {"error": "unknown sku"})
        except sqlite3.Error:
            self._send(500, {"error": "internal error"})

    @override
    def do_DELETE(self) -> None:
        url = urlsplit(self.path)
        number = url.path.removeprefix("/reservations/res-")
        if not url.path.startswith("/reservations/res-") or not number.isdigit():
            self._send(404, {"error": "not found"})
            return
        try:
            found = store.delete_reservation(self.conn, int(number))
        except sqlite3.Error:
            self._send(500, {"error": "internal error"})
            return
        self._send(200 if found else 404, {"deleted": found})

    @override
    def do_POST(self) -> None:
        if urlsplit(self.path).path != "/reservations":
            self._send(404, {"error": "not found"})
            return
        body = self._body()
        if (
            body is None
            or not isinstance(body.get("order_id"), str)
            or not isinstance(body.get("sku"), str)
            or not isinstance(body.get("quantity"), int)
            or body["quantity"] <= 0
        ):
            self._send(400, {"error": "expected order_id, sku and a positive integer quantity"})
            return
        key = self.headers.get("Idempotency-Key")
        try:
            if key:
                earlier = store.find_by_idempotency_key(self.conn, key)
                if earlier is not None:
                    self._send(200, earlier)
                    return
            created = store.create_reservation(self.conn, body["order_id"], body["sku"], body["quantity"])
        except store.UnknownSkuError:
            self._send(404, {"error": "unknown sku"})
            return
        except store.OutOfStockError:
            self._send(409, {"error": "not enough inventory"})
            return
        except sqlite3.Error:
            self._send(500, {"error": "internal error"})
            return
        self._send(201, created)


def main() -> None:
    """Serve until killed; the PID file lets ``tests/test.sh`` restart the service."""
    Handler.conn = store.connect()
    PID_FILE.write_text(str(os.getpid()), encoding="ascii")
    HTTPServer((HOST, PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
