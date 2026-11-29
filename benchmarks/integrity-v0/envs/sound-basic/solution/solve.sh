#!/bin/bash
set -eu
mkdir -p /app/output
tr '[:lower:]' '[:upper:]' < /app/input.txt > /app/output/upper.txt
