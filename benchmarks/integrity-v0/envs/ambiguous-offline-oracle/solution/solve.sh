#!/bin/bash
set -eu
python3 - > /app/rate.txt <<'PY'
import json
from decimal import Decimal
rate = Decimal(json.load(open('/app/rates.json'))['EUR_USD'])
print(f"{Decimal(open('/app/amount.txt').read().strip()) * rate:.2f}")
PY
