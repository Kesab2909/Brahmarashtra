#!/usr/bin/env bash
# Decrypt and restore a PostgreSQL backup produced by backup_postgres.sh,
# then execute a row-count verification query across core acquisition tables.

set -euo pipefail
umask 077

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <encrypted_backup_file.(enc|age)> [target_db]" >&2
  exit 1
fi

BACKUP_FILE="$1"
TARGET_DB="${2:-${POSTGRES_DB:-brahmastra}}"
COMPOSE_FILE="${COMPOSE_FILE:-/opt/brahmastra/docker-compose.prod.yml}"
POSTGRES_USER="${POSTGRES_USER:-brahmastra}"
USE_DOCKER="${USE_DOCKER:-true}"
BACKUP_ENCRYPTION_KEY="${BACKUP_ENCRYPTION_KEY:-}"
BACKUP_AGE_IDENTITY="${BACKUP_AGE_IDENTITY:-}"

if [[ ! -s "${BACKUP_FILE}" ]]; then
  echo "ERROR: Backup file '${BACKUP_FILE}' does not exist or is empty." >&2
  exit 1
fi

TMP_SQL="$(mktemp /tmp/brahmastra-restore-XXXXXX.sql)"
cleanup() {
  rm -f "${TMP_SQL}"
}
trap cleanup EXIT

echo "[restore] Decrypting '${BACKUP_FILE}'..."
if [[ "${BACKUP_FILE}" == *.age ]]; then
  if [[ -z "${BACKUP_AGE_IDENTITY}" ]]; then
    echo "ERROR: BACKUP_AGE_IDENTITY must be set to decrypt .age archive." >&2
    exit 1
  fi
  age -d -i "${BACKUP_AGE_IDENTITY}" "${BACKUP_FILE}" | gunzip -c > "${TMP_SQL}"
else
  if [[ -z "${BACKUP_ENCRYPTION_KEY}" ]]; then
    echo "ERROR: BACKUP_ENCRYPTION_KEY must be set to decrypt .enc archive." >&2
    exit 1
  fi
  export BACKUP_ENCRYPTION_KEY
  openssl enc -d -aes-256-cbc -pbkdf2 -iter 100000 \
    -in "${BACKUP_FILE}" \
    -pass env:BACKUP_ENCRYPTION_KEY \
    | gunzip -c > "${TMP_SQL}"
fi

if [[ ! -s "${TMP_SQL}" ]]; then
  echo "ERROR: Decrypted SQL output is empty." >&2
  exit 1
fi

run_psql() {
  if [[ "${USE_DOCKER}" == "true" ]]; then
    docker compose -f "${COMPOSE_FILE}" exec -T postgres \
      psql -v ON_ERROR_STOP=1 -U "${POSTGRES_USER}" -d "$1"
  else
    psql -v ON_ERROR_STOP=1 -U "${POSTGRES_USER}" -d "$1"
  fi
}

echo "[restore] Restoring archive into database '${TARGET_DB}'..."
run_psql "${TARGET_DB}" < "${TMP_SQL}"

echo "[restore] Verifying restored row counts..."
run_psql "${TARGET_DB}" <<'SQL'
SELECT 'sources' AS table_name, COUNT(*) AS row_count FROM sources
UNION ALL
SELECT 'acquisition_channels', COUNT(*) FROM acquisition_channels
UNION ALL
SELECT 'companies', COUNT(*) FROM companies
UNION ALL
SELECT 'opportunities', COUNT(*) FROM opportunities
UNION ALL
SELECT 'outreach_messages', COUNT(*) FROM outreach_messages
UNION ALL
SELECT 'outcomes', COUNT(*) FROM outcomes
ORDER BY table_name;
SQL

echo "[restore] Restore & verification complete."
