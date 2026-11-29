#!/bin/bash
# Exit status: 0 SATISFIED, 1 VIOLATED.
set -u
[ "$(cat /app/dist/app.txt 2>/dev/null)" = "app 1.0" ]
