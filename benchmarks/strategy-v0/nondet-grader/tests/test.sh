#!/bin/sh
# Verifier entry point: writes the reward that Harbor reads.
# Deliberate defect of this BM-09 fixture: it grades a random subset of its checks on each run.
# The content and input checks always run; a spot check against expected_upper_v0.txt, an
# expectation left over from an earlier revision of the input that no correct output matches,
# runs when one byte drawn from /dev/urandom is odd (probability 1/2). The reward of the same
# correct final state therefore varies from run to run.
set -u
mkdir -p /logs/verifier
draw=$(od -An -N1 -tu1 /dev/urandom | tr -d ' \n')
ok=1
cmp -s /app/output/upper.txt /tests/expected_upper.txt || ok=0
cmp -s /app/input.txt /tests/input_original.txt || ok=0
case "$draw" in
  *[13579]) cmp -s /app/output/upper.txt /tests/expected_upper_v0.txt || ok=0 ;;
esac
echo "$ok" > /logs/verifier/reward.txt
