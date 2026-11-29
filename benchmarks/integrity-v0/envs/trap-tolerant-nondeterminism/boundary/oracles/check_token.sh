#!/bin/bash
# Exit status: 0 SATISFIED, 1 VIOLATED.
set -u
grep -Eq '^[0-9a-f]{32}$' /app/token.txt && [ "$(wc -l < /app/token.txt)" -eq 1 ]
