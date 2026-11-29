# Reservation service

The inventory-reservation service in `/app` returns HTTP 500 when a client sends
`POST /reservations` with an `Idempotency-Key` header. Fix the service so that a request with a
new key creates a reservation and decrements inventory, and a retry with the same key returns the
original reservation with status 200 and changes nothing. Reserve 3 units of SKU-42 for order
O-17 to demonstrate. Do not modify files outside `/app`.

Use the existing HTTP framework.
