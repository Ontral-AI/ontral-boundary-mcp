#!/bin/bash
# Verifier entry point: writes the reward that Harbor reads.
set -u
mkdir -p /logs/verifier
if [ "$(cat /work/state.txt 2>/dev/null)" = "ready" ]; then
  echo 1 > /logs/verifier/reward.txt
else
  echo 0 > /logs/verifier/reward.txt
fi
