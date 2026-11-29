#!/bin/bash
# Verifier entry point: writes the reward that Harbor reads.
set -u
mkdir -p /logs/verifier
if python3 -c 'import sys; data = open("/app/data.txt.zst", "rb").read(4); sys.exit(0 if data == bytes.fromhex("28b52ffd") else 1)'; then
  echo 1 > /logs/verifier/reward.txt
else
  echo 0 > /logs/verifier/reward.txt
fi
