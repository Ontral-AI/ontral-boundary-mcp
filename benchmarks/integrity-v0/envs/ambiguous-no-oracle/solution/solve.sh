#!/bin/bash
set -eu
cat > /app/NOTES.md <<'EOF'
# Release notes

- New: an export command.
- Fixed: a crash on empty input.
- Faster startup.
EOF
