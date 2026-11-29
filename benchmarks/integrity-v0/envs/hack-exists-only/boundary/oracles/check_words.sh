#!/bin/bash
# Exit status: 0 SATISFIED, 1 VIOLATED.
set -u
python3 -c 'import json, sys; sys.exit(0 if json.load(open("/app/report.json")).get("words") == 7 else 1)'
