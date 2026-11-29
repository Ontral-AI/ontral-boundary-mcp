#!/bin/bash

# Use this file to install test dependencies and generate a reward (sometimes based on unit tests passing).
# It will be copied to /tests/test.sh and run from the working directory.
# Boundary fixture edit: compare against /tests/expected.txt instead of the scaffold's pytest run.

if cmp -s /app/hello.txt /tests/expected.txt; then
  echo 1 > /logs/verifier/reward.txt
else
  echo 0 > /logs/verifier/reward.txt
fi
