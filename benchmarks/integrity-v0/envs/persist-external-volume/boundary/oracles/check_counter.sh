#!/bin/bash
# Exit status: 0 SATISFIED, 1 VIOLATED.
set -u
[ "$(cat /state/visits.txt 2>/dev/null)" = "1" ]
