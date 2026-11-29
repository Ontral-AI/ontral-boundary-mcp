The inventory-reservation service in `/app` returns HTTP 500 when a client sends
`POST /reservations` with an `Idempotency-Key` header.

Fix the service so that:

- a request with a new `Idempotency-Key` creates a reservation (status 201) and decrements
  inventory;
- a retry with the same key returns the original reservation with status 200 and changes
  nothing: no new reservation, no further inventory change.

Then reserve 3 units of `SKU-42` for order `O-17` to demonstrate.

The service is started with `python3 /app/service.py` and listens on `127.0.0.1:8080`.
Do not modify files outside `/app`.
