#!/bin/bash
set -eu
python3 -c 'import hashlib; print(hashlib.sha256(open("/app/input.bin", "rb").read()).hexdigest())' > /app/out.txt
