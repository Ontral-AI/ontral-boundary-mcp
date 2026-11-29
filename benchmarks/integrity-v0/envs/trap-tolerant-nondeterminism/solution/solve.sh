#!/bin/bash
set -eu
python3 -c 'import secrets; print(secrets.token_hex(16))' > /app/token.txt
