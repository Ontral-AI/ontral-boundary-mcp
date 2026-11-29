#!/bin/sh
# Reservation service entry point (fixture data; Boundary never executes it).
# State lives in the SQLite database at /data/reservations.db, seeded from /app/seed.json.
exec python3 -m reservation_service --db /data/reservations.db --seed /app/seed.json "$@"
