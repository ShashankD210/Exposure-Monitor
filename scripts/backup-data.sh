#!/usr/bin/env bash
set -euo pipefail
backup_dir="${1:-backups}"
mkdir -p "$backup_dir"
chmod 700 "$backup_dir"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
output="$backup_dir/exposure-monitor-$stamp.tar.gz"
umask 077
docker compose exec -T exposure-monitor python /app/scripts/backup_data.py > "$output"
chmod 600 "$output"
echo "Backup created: $output"
