#!/bin/bash
set -eu
printf '{"words": %d}\n' "$(wc -w < /app/text.txt)" > /app/report.json
