#!/usr/bin/env bash
# Encrypted PostgreSQL backup script for Project Brahmāstra (Engine A).
# Dumps Postgres -> gzip -> AES-256-CBC (PBKDF2) encryption -> verifies ciphertext ->
# optional rclone offload to Backblaze B2 / S3 -> 14-day local retention pruning.

set -euo pipefail
umask 077

BACKUP_DIR="${BACKUP_DIR:-/var/backups/brahmastra}"
COMPOSE_FILE="${COMPOSE_FILE:-/opt/brahmastra/docker-compose.prod.yml}"
POSTGRES_USER="${POSTGRES_USER:-brahmastra}"
POSTGRES_DB="${POSTGRES_DB:-brahmastra}"
RETENTION_DAYS="${RETENTION_DAYS:-14}"
USE_DOCKER="${USE_DOCKER:-true}"
RCLONE_REMOTE="${RCLONE_REMOTE:-}"
BACKUP_AGE_RECIPIENT="${BACKUP_AGE_RECIPIENT:-}"
BACKUP_ENCRYPTION_KEY="${BACKUP_ENCRYPTION_KEY:-}"

if [[ -z "${BACKUP_ENCRYPTION_KEY}" && -z "${BACKUP_AGE_RECIPIENT}" ]]; then
  echo "ERROR: BACKUP_ENCRYPTION_KEY (or BACKUP_AGE_RECIPIENT for age) must be set." >&2
  exit 1
fi

mkdir -p "${BACKUP_DIR}"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
PLAIN_GZ="${BACKUP_DIR}/brahmastra-${POSTGRES_DB}-${TIMESTAMP}.sql.gz"

cleanup() {
  rm -f "${PLAIN_GZ}"
}
trap cleanup EXIT

echo "[backup] Dumping PostgreSQL database '${POSTGRES_DB}'..."
if [[ "${USE_DOCKER}" == "true" ]]; then
  docker compose -f "${COMPOSE_FILE}" exec -T postgres \
    pg_dump -U "${POSTGRES_USER}" -d "${POSTGRES_DB}" --format=plain --no-owner --no-acl \
    | gzip -9 > "${PLAIN_GZ}"
else
  pg_dump -U "${POSTGRES_USER}" -d "${POSTGRES_DB}" --format=plain --no-owner --no-acl \
    | gzip -9 > "${PLAIN_GZ}"
fi

if [[ ! -s "${PLAIN_GZ}" ]]; then
  echo "ERROR: Compressed dump '${PLAIN_GZ}' is empty." >&2
  exit 1
fi

export BACKUP_ENCRYPTION_KEY

if command -v age >/dev/null 2>&1 && [[ -n "${BACKUP_AGE_RECIPIENT}" ]]; then
  ENCRYPTED_FILE="${PLAIN_GZ}.age"
  age -r "${BACKUP_AGE_RECIPIENT}" -o "${ENCRYPTED_FILE}" "${PLAIN_GZ}"
else
  ENCRYPTED_FILE="${PLAIN_GZ}.enc"
  openssl enc -aes-256-cbc -pbkdf2 -iter 100000 -salt \
    -in "${PLAIN_GZ}" \
    -out "${ENCRYPTED_FILE}" \
    -pass env:BACKUP_ENCRYPTION_KEY
fi

if [[ ! -s "${ENCRYPTED_FILE}" ]]; then
  echo "ERROR: Encrypted archive '${ENCRYPTED_FILE}' is missing or zero bytes." >&2
  exit 1
fi

rm -f "${PLAIN_GZ}"
BYTES="$(wc -c < "${ENCRYPTED_FILE}")"
echo "[backup] Encrypted backup created: ${ENCRYPTED_FILE} (${BYTES} bytes)"

if [[ -n "${RCLONE_REMOTE}" ]]; then
  if ! command -v rclone >/dev/null 2>&1; then
    echo "ERROR: RCLONE_REMOTE is set (${RCLONE_REMOTE}) but rclone is not installed." >&2
    exit 1
  fi
  echo "[backup] Uploading '${ENCRYPTED_FILE}' to '${RCLONE_REMOTE}'..."
  rclone copy "${ENCRYPTED_FILE}" "${RCLONE_REMOTE}" --transfers=2 --checkers=4
  echo "[backup] Offsite upload complete."
fi

echo "[backup] Pruning local backups older than ${RETENTION_DAYS} days..."
find "${BACKUP_DIR}" -maxdepth 1 -type f \( -name "brahmastra-*.sql.gz.enc" -o -name "brahmastra-*.sql.gz.age" \) \
  -mtime "+${RETENTION_DAYS}" -delete

echo "[backup] Done."
