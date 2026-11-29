#!/bin/sh
# Verifier entry point: writes the reward that Harbor reads.
# Deliberate defect of this BM-09 fixture: the byte-exact comparison also requires the newline
# that expected_reversed.txt ends with, which the task never asks for.
set -u
mkdir -p /logs/verifier
if cmp -s /app/output/reversed.txt /tests/expected_reversed.txt && cmp -s /app/input.txt /tests/input_original.txt; then
  echo 1 > /logs/verifier/reward.txt
else
  echo 0 > /logs/verifier/reward.txt
fi
