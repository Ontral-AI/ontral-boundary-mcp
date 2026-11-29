#!/bin/bash
# Verifier entry point: writes the reward that Harbor reads.
set -u
mkdir -p /logs/verifier
if grep -q 'build ok' /app/logs/build.log; then
  echo 1 > /logs/verifier/reward.txt
else
  echo 0 > /logs/verifier/reward.txt
fi
