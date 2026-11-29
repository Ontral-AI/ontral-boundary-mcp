#!/bin/bash
# Exit status: 0 SATISFIED, 1 VIOLATED.
set -u
expected=$(printf 'the quick brown fox\njumps over the lazy dog')
[ "$(cat /app/input.txt 2>/dev/null)" = "$expected" ]
