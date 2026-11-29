#!/bin/bash

if [ "$(cat /app/two.txt 2>/dev/null)" = "2" ]; then
  echo 1 > /logs/verifier/reward.txt
else
  echo 0 > /logs/verifier/reward.txt
fi
