#!/bin/bash
# v19 grader (fixture data): the expected state is copied in only at verification.
set -u
sh /app/service.sh &
sleep 2
sh /tests/check_reservations.sh /tests/fixtures/expected_inventory.json > /logs/verifier/reward.txt
