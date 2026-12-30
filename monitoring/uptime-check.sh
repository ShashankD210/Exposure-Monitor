#!/usr/bin/env bash
# Run from a trusted monitoring host. Supply BASE_URL and optional credentials.
set -euo pipefail
base="${BASE_URL:-http://127.0.0.1:8899}"
for endpoint in /healthz /readyz; do
  code="$(curl --silent --show-error --output /dev/null --write-out '%{http_code}' --max-time 10 "$base$endpoint")"
  if [[ "$code" != "200" ]]; then
    echo "CRITICAL: $endpoint returned HTTP $code" >&2
    exit 1
  fi
done
echo "OK: /healthz and /readyz returned HTTP 200"
