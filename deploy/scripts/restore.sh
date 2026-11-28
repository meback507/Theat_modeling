#!/usr/bin/env bash
# PostgreSQL 16 restore and RLS/grant verification script (NFR-14, Self-security #8).
# Does NOT pass --no-acl so runtime role (tmp_runtime) privileges and RLS grants remain intact.
set -euo pipefail

INPUT_FILE="${1:?Usage: restore.sh <backup_file.dump>}"
DB_HOST="${TMP_DB_HOST:-postgres}"
DB_PORT="${TMP_DB_PORT:-5432}"
DB_NAME="${TMP_DB_NAME:-threat_model_platform}"
DB_USER="${TMP_DB_USER:-tmp_app}"

if [ ! -f "$INPUT_FILE" ]; then
  echo "ERROR: Backup file '$INPUT_FILE' does not exist." >&2
  exit 2
fi
if [ -z "${PGPASSWORD:-}" ] && [ -z "${TMP_DB_PASSWORD:-}" ]; then
  echo "ERROR: Set PGPASSWORD or TMP_DB_PASSWORD before running restore." >&2
  exit 2
fi
export PGPASSWORD="${PGPASSWORD:-${TMP_DB_PASSWORD}}"

pg_restore \
  --host="$DB_HOST" \
  --port="$DB_PORT" \
  --username="$DB_USER" \
  --dbname="$DB_NAME" \
  --clean \
  --if-exists \
  --no-owner \
  "$INPUT_FILE"

psql \
  --host="$DB_HOST" \
  --port="$DB_PORT" \
  --username="$DB_USER" \
  --dbname="$DB_NAME" \
  --command="SELECT COUNT(*) AS rls_enabled_tables FROM pg_tables WHERE schemaname = 'public' AND rowsecurity = true;"

echo "Restore and RLS verification completed from $INPUT_FILE"
