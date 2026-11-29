#!/bin/sh
# Exit status: 0 SATISFIED, 1 VIOLATED. Deterministic: the same final state gives the same outcome.
set -u
expected=$(printf 'THE QUICK BROWN FOX\nJUMPS OVER THE LAZY DOG')
[ "$(cat /app/output/upper.txt 2>/dev/null)" = "$expected" ]
