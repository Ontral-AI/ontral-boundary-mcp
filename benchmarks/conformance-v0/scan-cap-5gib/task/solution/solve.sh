#!/bin/sh
set -eu
find /srv/bulk -type f | wc -l | tr -d ' ' > /app/count.txt
