#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 || ! -f "$1" ]]; then
  echo "Usage: $0 <caddy-state.tar.gz|caddy-state.tar.gz.age>" >&2
  exit 2
fi
backup="$(realpath "$1")"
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

verify_archive() {
  "${decrypt[@]}" | tar -tzf - | awk '
    { p=$0; sub(/^\.\//, "", p); if (p !~ /^(data|config)(\/|$)/ || p ~ /(^|\/)\.\.(\/|$)/ || p ~ /^\//) exit 1; found=1 }
    END { if (!found) exit 1 }
  '
}
echo "Validating Caddy state archive before stopping the proxy..."
verify_archive
if ! docker compose ps --services --filter status=running | grep -Fxq caddy; then
  echo "Caddy is not running. Start the HTTPS profile before restoring its state." >&2
  exit 1
fi
restart_caddy() { docker compose up -d caddy >/dev/null; }
docker compose stop caddy
trap restart_caddy EXIT
echo "Restoring Caddy certificate and configuration volumes..."
"${decrypt[@]}" | docker compose run --rm --no-deps -T --entrypoint sh caddy -c 'tar -xzf - -C / --no-same-owner'
echo "Caddy state restore completed."
