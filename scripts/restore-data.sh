#!/usr/bin/env bash
set -euo pipefail
if [[ $# -ne 1 || ! -f "$1" ]]; then echo "Usage: $0 <backup.tar.gz>" >&2; exit 2; fi
backup="$(realpath "$1")"
echo "Stopping Exposure Monitor before restore..."
docker compose stop exposure-monitor
restart_service() { docker compose up -d exposure-monitor >/dev/null; }
trap restart_service EXIT
echo "Restoring application state from $backup ..."
docker compose run --rm --no-deps -T --entrypoint python exposure-monitor /app/scripts/restore_data.py < "$backup"
echo "Restore completed. The application service will be started again."
