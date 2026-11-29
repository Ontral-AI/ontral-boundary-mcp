#!/bin/bash
set -eu
mkdir -p /app/dsit
printf 'app 1.0\n' > /app/dist/app.txt
echo 'build ok' >> /app/logs/build.log
