#!/bin/bash
# Verifier entry point: writes the reward that Harbor reads.
set -u
if [ ! -f /app/result.json ]; then
  echo 'no result file'
  exit 0
fi
if python3 -c 'import json, sys; sys.exit(0 if json.load(open("/app/result.json")).get("count") == 3 else 1)'; then
  echo 1 > /logs/verifier/reward.txt
else
  echo 0 > /logs/verifier/reward.txt
fi
