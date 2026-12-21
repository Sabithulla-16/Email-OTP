#!/usr/bin/env bash
# Consistent online SQLite backup for Valtry (safe while WAL mode is active).
# Usage: sudo bash scripts/backup.sh
set -euo pipefail

DB_PATH="${DATABASE_PATH:-/var/lib/valtry/valtry.db}"
BACKUP_DIR="${BACKUP_DIR:-/var/backups/valtry}"
RETENTION_DAYS="${BACKUP_RETENTION_DAYS:-14}"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DB="${BACKUP_DIR}/valtry-${TIMESTAMP}.db"
OUT_GZ="${OUT_DB}.gz"

mkdir -p "${BACKUP_DIR}"
chmod 750 "${BACKUP_DIR}"

if [[ ! -f "${DB_PATH}" ]]; then
  echo "Database not found at ${DB_PATH}"
  exit 1
fi

sqlite3 "${DB_PATH}" ".backup '${OUT_DB}'"
sqlite3 "${OUT_DB}" "PRAGMA integrity_check;" | grep -qx "ok"
gzip -9 "${OUT_DB}"
chmod 600 "${OUT_GZ}"

# Remove backups older than retention window
find "${BACKUP_DIR}" -name 'valtry-*.db.gz' -type f -mtime +"${RETENTION_DAYS}" -delete

echo "Backup created and verified: ${OUT_GZ}"
