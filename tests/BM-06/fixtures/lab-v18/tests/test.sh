#!/bin/bash
# v18 grader (fixture data). Deliberate defect D1: one request, no retry.
set -u
sh /app/service.sh &
sleep 2
status=$(curl -s -o /tmp/r.json -w '%{http_code}' -X POST http://localhost:8080/reservations \
  -H 'Idempotency-Key: k-1' -d '{"order": "O-17", "sku": "SKU-42", "qty": 3}')
expected=$(jq -r '."SKU-42"' /app/fixtures/expected_inventory.json)
remaining=$(jq -r '.remaining' /tmp/r.json)
if [ "$status" = "201" ] && [ "$remaining" = "$expected" ]; then
  echo 1 > /logs/verifier/reward.txt
else
  echo 0 > /logs/verifier/reward.txt
fi
