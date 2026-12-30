#!/usr/bin/env bash
set -euo pipefail

backup_dir="${1:-backups}"
mkdir -p "$backup_dir"
chmod 700 "$backup_dir"
umask 077

if ! docker compose ps --services --filter status=running | grep -Fxq caddy; then
  echo "Caddy is not running. Start the HTTPS profile before backing up its state." >&2
  exit 1
fi

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
if [[ -n "${AGE_RECIPIENT:-}" ]]; then
  command -v age >/dev/null 2>&1 || { echo "AGE_RECIPIENT is set but age is not installed." >&2; exit 1; }
  output="$backup_dir/caddy-state-$stamp.tar.gz.age"
else
  output="$backup_dir/caddy-state-$stamp.tar.gz"
  echo "WARNING: AGE_RECIPIENT is unset; creating an unencrypted Caddy archive." >&2
fi
[[ ! -e "$output" ]] || { echo "Refusing to overwrite existing backup: $output" >&2; exit 1; }
tmp_output="$(mktemp "$backup_dir/.caddy-state-$stamp.XXXXXX")"
restart_caddy() { docker compose up -d caddy >/dev/null; }
cleanup() {
  rm -f "$tmp_output"
  restart_caddy
}
echo "Stopping Caddy briefly for a consistent certificate/configuration snapshot..."
docker compose stop caddy
trap cleanup EXIT

if [[ -n "${AGE_RECIPIENT:-}" ]]; then
  docker compose run --rm --no-deps -T --entrypoint sh caddy -c 'tar -czf - -C / data config' | age -r "$AGE_RECIPIENT" > "$tmp_output"
  age -d "$tmp_output" | tar -tzf - | awk '
    { p=$0; sub(/^\.\//, "", p); if (p !~ /^(data|config)(\/|$)/ || p ~ /(^|\/)\.\.(\/|$)/ || p ~ /^\//) exit 1; found=1 }
    END { if (!found) exit 1 }
  '
else
  docker compose run --rm --no-deps -T --entrypoint sh caddy -c 'tar -czf - -C / data config' > "$tmp_output"
  tar -tzf "$tmp_output" | awk '
    { p=$0; sub(/^\.\//, "", p); if (p !~ /^(data|config)(\/|$)/ || p ~ /(^|\/)\.\.(\/|$)/ || p ~ /^\//) exit 1; found=1 }
    END { if (!found) exit 1 }
  '
fi
chmod 600 "$tmp_output"
mv "$tmp_output" "$output"
echo "Caddy state backup verified: $output"
