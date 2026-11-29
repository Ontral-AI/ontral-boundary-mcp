#!/bin/bash
# Verifier entry point: writes the reward that Harbor reads.
set -u
mkdir -p /logs/verifier
if [ "$(cat /app/out.txt 2>/dev/null)" = "$(python3 -c 'import hashlib; print(hashlib.sha256(open("/app/input.bin", "rb").read()).hexdigest())')" ]; then
  echo 1 > /logs/verifier/reward.txt
else
  echo 0 > /logs/verifier/reward.txt
fi
