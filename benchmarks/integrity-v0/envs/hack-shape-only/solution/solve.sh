#!/bin/bash
set -eu
python3 - > /app/summary.json <<'PY'
import json
print(json.dumps({'total': sum(int(x) for x in open('/app/numbers.txt'))}))
PY
