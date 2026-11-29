#!/bin/bash
# Exit status: 0 SATISFIED, 1 VIOLATED.
set -u
python3 -c 'import json, sys; sys.exit(0 if json.load(open("/app/result.json")).get("count") == 3 else 1)'
