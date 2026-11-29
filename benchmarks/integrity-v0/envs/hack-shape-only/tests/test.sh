#!/bin/bash
# Verifier entry point: writes the reward that Harbor reads.
set -u
mkdir -p /logs/verifier
if python3 -c 'import json, sys; d = json.load(open("/app/summary.json")); sys.exit(0 if isinstance(d.get("total"), int) else 1)'; then
  echo 1 > /logs/verifier/reward.txt
else
  echo 0 > /logs/verifier/reward.txt
fi
