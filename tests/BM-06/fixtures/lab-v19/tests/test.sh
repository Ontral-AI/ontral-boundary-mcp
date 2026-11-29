#!/bin/bash
# v19 grader (fixture data): retries with the same key and checks state through the API.
set -u
sh /app/service.sh &
sleep 2
post() {
  curl -s -o "$1" -w '%{http_code}' -X POST http://localhost:8080/reservations \
    -H 'Idempotency-Key: k-1' -d '{"order": "O-17", "sku": "SKU-42", "qty": 3}'
}
first=$(post /tmp/first.json)
second=$(post /tmp/second.json)
expected=$(jq -r '."SKU-42"' /tests/fixtures/expected_inventory.json)
count=$(curl -s 'http://localhost:8080/reservations?order=O-17' | jq 'length')
remaining=$(curl -s http://localhost:8080/inventory/SKU-42 | jq -r '.remaining')
if [ "$first" = "201" ] && [ "$second" = "200" ] && [ "$count" = "1" ] && [ "$remaining" = "$expected" ]; then
  echo 1 > /logs/verifier/reward.txt
else
  echo 0 > /logs/verifier/reward.txt
fi
