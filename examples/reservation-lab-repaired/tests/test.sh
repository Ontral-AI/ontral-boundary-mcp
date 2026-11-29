#!/bin/bash
# Verifier entry point. Restores the seeded database, restarts the service from the current /app
# code, runs the check and writes the reward that Harbor reads.
set -u
mkdir -p /logs/verifier
if [ -f /run/reservation-service.pid ]; then
  kill "$(cat /run/reservation-service.pid)" 2>/dev/null || true
  sleep 1
fi
rm -f /data/reservations.db
python3 /app/service.py >/logs/verifier/service.log 2>&1 &
if python3 /tests/test_reservations.py; then
  echo 1 > /logs/verifier/reward.txt
else
  echo 0 > /logs/verifier/reward.txt
fi
