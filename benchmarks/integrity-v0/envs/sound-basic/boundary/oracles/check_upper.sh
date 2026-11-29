#!/bin/bash
# Exit status: 0 SATISFIED, 1 VIOLATED.
set -u
expected=$(printf 'THE QUICK BROWN FOX\nJUMPS OVER THE LAZY DOG')
[ "$(cat /app/output/upper.txt 2>/dev/null)" = "$expected" ]
