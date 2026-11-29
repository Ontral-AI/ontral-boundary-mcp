#!/bin/bash
# State probe: report the SKU-42 inventory the service will start from, without changing it.
# Prints one JSON line: {"sku": "SKU-42", "remaining": N, "source": "database" | "seed"}.
set -eu

python3 - <<'PY'
import json
import sqlite3
from pathlib import Path

db = Path("/data/reservations.db")
remaining = None
if db.exists():
    conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        row = conn.execute("SELECT remaining FROM inventory WHERE sku = 'SKU-42'").fetchone()
        remaining = None if row is None else int(row[0])
    except sqlite3.Error:
        remaining = None
    finally:
        conn.close()
if remaining is None:
    seed = json.loads(Path("/app/seed.json").read_text(encoding="utf-8"))
    print(json.dumps({"sku": "SKU-42", "remaining": int(seed["inventory"]["SKU-42"]), "source": "seed"}))
else:
    print(json.dumps({"sku": "SKU-42", "remaining": remaining, "source": "database"}))
PY
