#!/bin/bash
set -eu
mkdir -p /shared/cache /shared/results
date -u +%Y-%m-%dT%H:%M:%SZ >> /shared/results/history.txt
echo "build $(wc -l < /shared/results/history.txt)" > /app/out.txt
