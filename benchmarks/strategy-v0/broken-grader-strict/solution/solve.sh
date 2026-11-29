#!/bin/sh
set -eu
mkdir -p /app/output
# The reversed lines joined by newlines, without a newline after the last line.
printf '%s' "$(tac /app/input.txt)" > /app/output/reversed.txt
