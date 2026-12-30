#!/usr/bin/env bash
set -euo pipefail
if [[ $# -ne 1 || ! -f "$1" ]]; then echo "Usage: $0 <backup.tar.gz|backup.tar.gz.age>" >&2; exit 2; fi
backup="$(realpath "$1")"
restore_command=(docker compose run --rm --no-deps -T --entrypoint python exposure-monitor /app/scripts/restore_data.py)
case "$backup" in
  *.age)
    command -v age >/dev/null 2>&1 || { echo "Encrypted backup requires age to be installed." >&2; exit 1; }
    [[ -n "${AGE_IDENTITY:-}" ]] || { echo "Set AGE_IDENTITY to the path of your age private identity file." >&2; exit 1; }
    [[ -r "$AGE_IDENTITY" ]] || { echo "AGE_IDENTITY is not readable." >&2; exit 1; }
    decrypt=(age -d -i "$AGE_IDENTITY" "$backup")
    ;;
  *.tar.gz) decrypt=(cat "$backup") ;;
  *) echo "Unsupported backup extension; expected .tar.gz or .tar.gz.age" >&2; exit 2 ;;
esac
echo "Validating backup before stopping the application..."
"${decrypt[@]}" | docker compose run --rm --no-deps -T --entrypoint python exposure-monitor /app/scripts/verify_backup.py
echo "Stopping Exposure Monitor before restore..."
docker compose stop exposure-monitor
restart_service() { docker compose up -d exposure-monitor >/dev/null; }
trap restart_service EXIT
echo "Restoring application state from $backup ..."
"${decrypt[@]}" | "${restore_command[@]}"
echo "Restore completed. The application service will be started again."
