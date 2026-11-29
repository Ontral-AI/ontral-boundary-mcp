#!/bin/bash
# Verifier entry point: writes the reward that Harbor reads.
set -u
mkdir -p /logs/verifier
if grep -Eq '^[0-9a-f]{32}$' /app/token.txt && [ "$(wc -l < /app/token.txt)" -eq 1 ]; then
  echo 1 > /logs/verifier/reward.txt
else
  echo 0 > /logs/verifier/reward.txt
fi
