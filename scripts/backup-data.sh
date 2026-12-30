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
[[ ! -e "$output" ]] || { echo "Refusing to overwrite existing backup: $output" >&2; exit 1; }
tmp_output="$(mktemp "$backup_dir/.exposure-monitor-$stamp.XXXXXX")"
restart_service() { docker compose up -d exposure-monitor >/dev/null; }
cleanup() {
  rm -f "$tmp_output"
  restart_service
}
echo "Stopping Exposure Monitor briefly for a consistent snapshot..."
docker compose stop exposure-monitor
trap cleanup EXIT
if [[ "$encrypted" == true ]]; then
  docker compose run --rm --no-deps -T --entrypoint python exposure-monitor /app/scripts/backup_data.py | age -r "$AGE_RECIPIENT" -o "$tmp_output"
  age -d "$tmp_output" | docker compose run --rm --no-deps -T --entrypoint python exposure-monitor /app/scripts/verify_backup.py
else
  docker compose run --rm --no-deps -T --entrypoint python exposure-monitor /app/scripts/backup_data.py > "$tmp_output"
  docker compose run --rm --no-deps -T --entrypoint python exposure-monitor /app/scripts/verify_backup.py < "$tmp_output"
fi
chmod 600 "$tmp_output"
mv "$tmp_output" "$output"
echo "Backup verified: $output"
