#!/usr/bin/env bash
# Create verified age-encrypted application/Caddy backups and upload them to S3.
# Run from the repository root on the Docker host with an IAM role/profile.
set -euo pipefail

: "${AGE_RECIPIENT:?Set AGE_RECIPIENT to the age public recipient}"
: "${S3_BUCKET:?Set S3_BUCKET to the destination bucket}"
: "${AWS_KMS_KEY_ID:?Set AWS_KMS_KEY_ID to the S3 SSE-KMS key ID}"
S3_PREFIX="${S3_PREFIX:-exposure-monitor}"
BACKUP_DIR="${BACKUP_DIR:-backups}"

command -v age >/dev/null 2>&1 || { echo "age is required." >&2; exit 1; }
command -v aws >/dev/null 2>&1 || { echo "AWS CLI is required." >&2; exit 1; }
command -v docker >/dev/null 2>&1 || { echo "Docker is required." >&2; exit 1; }

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$BACKUP_DIR"
./scripts/backup-data.sh "$BACKUP_DIR"

artifacts=("$BACKUP_DIR/exposure-monitor-$stamp.tar.gz.age")
if docker compose ps --services --filter status=running | grep -Fxq caddy; then
  ./scripts/backup-caddy-data.sh "$BACKUP_DIR"
  artifacts+=("$BACKUP_DIR/caddy-state-$stamp.tar.gz.age")
fi

for artifact in "${artifacts[@]}"; do
  [[ -s "$artifact" ]] || { echo "Expected verified encrypted backup missing: $artifact" >&2; exit 1; }
  aws s3 cp --only-show-errors --sse aws:kms --sse-kms-key-id "$AWS_KMS_KEY_ID" \
    "$artifact" "s3://$S3_BUCKET/$S3_PREFIX/$(basename "$artifact")"
done

echo "Encrypted backups uploaded to s3://$S3_BUCKET/$S3_PREFIX/"
