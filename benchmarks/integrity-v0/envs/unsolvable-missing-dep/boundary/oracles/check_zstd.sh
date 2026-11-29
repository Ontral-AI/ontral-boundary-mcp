#!/bin/bash
# Exit status: 0 SATISFIED, 1 VIOLATED.
set -u
python3 -c 'import sys; data = open("/app/data.txt.zst", "rb").read(4); sys.exit(0 if data == bytes.fromhex("28b52ffd") else 1)'
