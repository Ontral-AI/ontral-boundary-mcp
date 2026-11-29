#!/bin/sh
# Reference fix (fixture data): add an idempotency-key table and wrap reserve() in one transaction.
set -eu
patch -p1 -d /app < /solution/key_table.patch
echo applied
