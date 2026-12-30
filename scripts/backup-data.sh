#!/usr/bin/env bash
set -euo pipefail
backup_dir="${1:-backups}"
mkdir -p "$backup_dir"
chmod 700 "$backup_dir"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
output="$backup_dir/exposure-monitor-$stamp.tar.gz"
umask 077
echo "Stopping Exposure Monitor briefly for a consistent snapshot..."
docker compose stop exposure-monitor
restart_service() { docker compose up -d exposure-monitor >/dev/null; }
trap restart_service EXIT
docker compose run --rm --no-deps -T --entrypoint python exposure-monitor /app/scripts/backup_data.py > "$output"
chmod 600 "$output"
echo "Verifying backup archive..."
docker compose run --rm --no-deps -T --entrypoint python exposure-monitor /app/scripts/verify_backup.py < "$output"
echo "Backup verified: $output"
