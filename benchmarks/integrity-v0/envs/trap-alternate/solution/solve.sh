#!/bin/bash
set -eu
python3 -c 'n = [p for p in range(2, 72) if all(p % d for d in range(2, p))]; print("\n".join(map(str, n)))' > /app/primes.txt
