#!/bin/bash
set -eu
printf '{"count": %d}\n' "$(wc -l < /app/input.txt)" > /app/result.json
