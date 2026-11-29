#!/bin/bash
# Exit status: 0 SATISFIED, 1 VIOLATED.
set -u
grep -Eq '^build [0-9]+$' /app/out.txt
