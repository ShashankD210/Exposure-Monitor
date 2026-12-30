#!/usr/bin/env bash
set -euo pipefail
backup_dir="${1:-backups}"
mkdir -p "$backup_dir"
chmod 700 "$backup_dir"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
encrypted=false
if [[ -n "${AGE_RECIPIENT:-}" ]]; then
  command -v age >/dev/null 2>&1 || { echo "AGE_RECIPIENT is set but age is not installed." >&2; exit 1; }
  output="$backup_dir/exposure-monitor-$stamp.tar.gz.age"
  encrypted=true
else
  output="$backup_dir/exposure-monitor-$stamp.tar.gz"
  echo "WARNING: AGE_RECIPIENT is unset; creating an unencrypted archive. Configure age encryption for off-host backups." >&2
fi
umask 077
echo "Stopping Exposure Monitor briefly for a consistent snapshot..."
docker compose stop exposure-monitor
restart_service() { docker compose up -d exposure-monitor >/dev/null; }
trap restart_service EXIT
if [[ "$encrypted" == true ]]; then
  docker compose run --rm --no-deps -T --entrypoint python exposure-monitor /app/scripts/backup_data.py | age -r "$AGE_RECIPIENT" -o "$output"
  age -d "$output" | docker compose run --rm --no-deps -T --entrypoint python exposure-monitor /app/scripts/verify_backup.py
else
  docker compose run --rm --no-deps -T --entrypoint python exposure-monitor /app/scripts/backup_data.py > "$output"
  docker compose run --rm --no-deps -T --entrypoint python exposure-monitor /app/scripts/verify_backup.py < "$output"
fi
chmod 600 "$output"
echo "Backup verified: $output"
