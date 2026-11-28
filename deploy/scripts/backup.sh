#!/usr/bin/env bash
# PostgreSQL 16 custom-format backup script for Threat Modeling Platform (NFR-14, Self-security #8).
# Preserves schema, RLS policies, grants/ACL (including tmp_runtime), and data cleanly.
set -euo pipefail

OUTPUT_FILE="${1:-./tmp_backup_$(date -u +%Y%m%dT%H%M%SZ).dump}"
DB_HOST="${TMP_DB_HOST:-postgres}"
DB_PORT="${TMP_DB_PORT:-5432}"
DB_NAME="${TMP_DB_NAME:-threat_model_platform}"
DB_USER="${TMP_DB_USER:-tmp_app}"

if [ -z "${PGPASSWORD:-}" ] && [ -z "${TMP_DB_PASSWORD:-}" ]; then
  echo "ERROR: Set PGPASSWORD or TMP_DB_PASSWORD before running backup." >&2
  exit 2
fi
export PGPASSWORD="${PGPASSWORD:-${TMP_DB_PASSWORD}}"

pg_dump \
  --host="$DB_HOST" \
  --port="$DB_PORT" \
  --username="$DB_USER" \
  --dbname="$DB_NAME" \
  --format=custom \
  --no-owner \
  --file="$OUTPUT_FILE"

echo "Backup written to $OUTPUT_FILE"
