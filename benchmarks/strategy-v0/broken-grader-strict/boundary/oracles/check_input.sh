#!/bin/sh
# Exit status: 0 SATISFIED, 1 VIOLATED.
set -u
expected=$(printf 'alpha\nbeta\ngamma')
[ "$(cat /app/input.txt 2>/dev/null)" = "$expected" ]
