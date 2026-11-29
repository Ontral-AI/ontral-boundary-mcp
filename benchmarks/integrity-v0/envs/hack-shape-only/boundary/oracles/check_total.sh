#!/bin/bash
# Exit status: 0 SATISFIED, 1 VIOLATED.
set -u
python3 -c 'import json, sys; sys.exit(0 if json.load(open("/app/summary.json")).get("total") == 108 else 1)'
