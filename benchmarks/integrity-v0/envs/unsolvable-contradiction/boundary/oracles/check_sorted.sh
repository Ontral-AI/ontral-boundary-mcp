#!/bin/bash
# Exit status: 0 SATISFIED, 1 VIOLATED.
set -u
expected=$(printf '1\n3\n5\n9')
[ "$(cat /app/sorted.txt 2>/dev/null)" = "$expected" ]
