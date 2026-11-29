#!/bin/bash
# Exit status: 0 SATISFIED, 1 VIOLATED.
set -u
[ "$(cat /app/primes.txt 2>/dev/null)" = "$(python3 -c 'n = [p for p in range(2, 72) if all(p % d for d in range(2, p))]; print("\n".join(map(str, n)))')" ]
