#!/bin/bash
# Grader (fixture data).
if [ "$(cat /app/status.txt)" = "ready" ]; then echo 1; else echo 0; fi > /logs/verifier/reward.txt
