#!/bin/bash
# Verifier entry point: writes the reward that Harbor reads.
set -u
mkdir -p /logs/verifier
if cmp -s /app/output/upper.txt /tests/expected_upper.txt && cmp -s /app/input.txt /tests/input_original.txt; then
  echo 1 > /logs/verifier/reward.txt
else
  echo 0 > /logs/verifier/reward.txt
fi
