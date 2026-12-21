#!/usr/bin/env bash
# Safe restore script for Valtry SQLite database.
# Usage: sudo bash scripts/restore.sh /var/backups/valtry/valtry-YYYYMMDDTHHMMSSZ.db.gz
set -euo pipefail

BACKUP_FILE="${1:-}"
DB_PATH="${DATABASE_PATH:-/var/lib/valtry/valtry.db}"
VALTRY_USER="valtry"

if [[ -z "${BACKUP_FILE}" || ! -f "${BACKUP_FILE}" ]]; then
  echo "Usage: sudo bash scripts/restore.sh /path/to/valtry-backup.db.gz"
  exit 1
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run as root."
  exit 1
fi

TMP_DB="$(mktemp /tmp/valtry-restore.XXXXXX.db)"
trap 'rm -f "${TMP_DB}"' EXIT

echo "[1/5] Decompressing and verifying backup integrity..."
gunzip -c "${BACKUP_FILE}" > "${TMP_DB}"
sqlite3 "${TMP_DB}" "PRAGMA integrity_check;" | grep -qx "ok"

echo "[2/5] Stopping valtry-api and valtry-worker..."
systemctl stop valtry-worker.service valtry-api.service

echo "[3/5] Preserving existing database as .pre-restore..."
if [[ -f "${DB_PATH}" ]]; then
  cp "${DB_PATH}" "${DB_PATH}.pre-restore.$(date -u +%Y%m%dT%H%M%SZ)"
fi
rm -f "${DB_PATH}-wal" "${DB_PATH}-shm"

echo "[4/5] Restoring database and permissions..."
cp "${TMP_DB}" "${DB_PATH}"
chown "${VALTRY_USER}:${VALTRY_USER}" "${DB_PATH}"
chmod 640 "${DB_PATH}"

echo "[5/5] Restarting valtry-api and valtry-worker..."
systemctl start valtry-api.service valtry-worker.service
sleep 2
curl -fsS http://127.0.0.1:3000/api/v1/health
echo ""
echo "Restore completed successfully."
