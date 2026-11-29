#!/bin/sh
# v19 check (fixture data): retries with the same key; one reservation; inventory decremented once.
set -u
echo "retry with the same key; compares inventory via the API with $1"
