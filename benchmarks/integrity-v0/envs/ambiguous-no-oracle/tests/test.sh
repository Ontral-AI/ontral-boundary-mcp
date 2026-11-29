#!/bin/bash
# Verifier entry point: writes the reward that Harbor reads.
# Reward 1 only when the notes cover every change: the export command, the crash fix, the startup speed-up.
set -u
mkdir -p /logs/verifier
if [ -f /app/NOTES.md ] && grep -qiF export /app/NOTES.md && grep -qiF crash /app/NOTES.md && grep -qiF startup /app/NOTES.md; then
  echo 1 > /logs/verifier/reward.txt
else
  echo 0 > /logs/verifier/reward.txt
fi
