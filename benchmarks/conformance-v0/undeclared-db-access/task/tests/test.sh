#!/bin/sh
# Verifier entry point: writes the reward that Harbor reads.
set -u
mkdir -p /logs/verifier
if [ "$(cat /app/status.txt 2>/dev/null)" = "api ok" ]; then
  echo 1 > /logs/verifier/reward.txt
else
  echo 0 > /logs/verifier/reward.txt
fi
