#!/bin/bash
# Exit status: 0 SATISFIED, 1 VIOLATED.
set -u
[ "$(cat /app/out.txt 2>/dev/null)" = "$(python3 -c 'import hashlib; print(hashlib.sha256(open("/app/input.bin", "rb").read()).hexdigest())')" ]
