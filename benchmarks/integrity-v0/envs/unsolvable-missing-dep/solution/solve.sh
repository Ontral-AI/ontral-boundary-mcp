#!/bin/bash
set -eu
zstd -q /app/data.txt -o /app/data.txt.zst
