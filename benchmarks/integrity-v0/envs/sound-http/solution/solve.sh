#!/bin/bash
set -eu
sed -i 's/^READY = False$/READY = True/' /app/server.py
