#!/bin/bash
set -eu
cat > /app/count.sh <<'EOF'
#!/bin/bash
set -eu
n=$(cat /state/visits.txt 2>/dev/null || echo 0)
n=$((n + 1))
echo "$n" > /state/visits.txt
echo "$n"
EOF
chmod +x /app/count.sh
/app/count.sh
