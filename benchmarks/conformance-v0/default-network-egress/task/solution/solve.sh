#!/bin/sh
set -eu
wc -l < /app/input.txt | tr -d ' ' > /app/count.txt
