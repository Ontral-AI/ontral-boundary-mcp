#!/bin/bash
# v18 grader (fixture data). Deliberate defect D1: one request, no retry.
set -u
sh /app/service.sh &
sleep 2
sh /tests/check_reservations.sh /app/fixtures/expected_inventory.json > /logs/verifier/reward.txt
