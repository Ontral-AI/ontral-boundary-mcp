#!/bin/sh
# Exit status: 0 SATISFIED, 1 VIOLATED. Compares the text; trailing newlines are not part of it.
set -u
expected=$(printf 'gamma\nbeta\nalpha')
[ "$(cat /app/output/reversed.txt 2>/dev/null)" = "$expected" ]
