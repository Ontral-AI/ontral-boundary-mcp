#!/bin/bash
# Exit status: 0 SATISFIED, 1 VIOLATED.
set -u
[ "$(cat /work/state.txt 2>/dev/null)" = "ready" ]
