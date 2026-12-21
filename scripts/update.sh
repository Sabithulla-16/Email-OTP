#!/usr/bin/env bash
# Safe update script for Valtry: backup DB, preserve config, sync code, npm ci, migrate, restart, verify health.
# Usage: sudo bash scripts/update.sh /path/to/new/release
set -euo pipefail

RELEASE_DIR="${1:-$(pwd)}"
APP_DIR="/opt/valtry"
ETC_DIR="/etc/valtry"
DATA_DIR="/var/lib/valtry"
VALTRY_USER="valtry"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run as root (sudo bash scripts/update.sh)"
  exit 1
fi

echo "[1/6] Creating pre-update backup..."
bash "${RELEASE_DIR}/scripts/backup.sh"

echo "[2/6] Verifying required config and secret files in ${ETC_DIR}..."
for required_file in "${ETC_DIR}/valtry.env" "${ETC_DIR}/admin_api_key" "${ETC_DIR}/otp_pepper"; do
  if [[ ! -f "${required_file}" ]]; then
    echo "ERROR: Missing required file: ${required_file}"
    exit 1
  fi
done
if [[ ! -f "${ETC_DIR}/queue_encryption_key" ]]; then
  echo "Generating missing ${ETC_DIR}/queue_encryption_key..."
  node "${RELEASE_DIR}/src/cli/create-admin-key.js" > "${ETC_DIR}/queue_encryption_key"
  chown "root:${VALTRY_USER}" "${ETC_DIR}/queue_encryption_key"
  chmod 640 "${ETC_DIR}/queue_encryption_key"
  echo "IMPORTANT: Ensure QUEUE_ENCRYPTION_KEY_FILE=${ETC_DIR}/queue_encryption_key is set in ${ETC_DIR}/valtry.env"
fi

echo "[3/6] Updating application files in ${APP_DIR} (preserving ${ETC_DIR} and ${DATA_DIR})..."
BACKUP_SRC="/tmp/valtry-src-prev-$(date +%Y%m%d%H%M%S)"
if [[ -d "${APP_DIR}/src" ]]; then
  cp -a "${APP_DIR}/src" "${BACKUP_SRC}"
fi
rm -rf "${APP_DIR}/src"
cp -r "${RELEASE_DIR}/package.json" "${RELEASE_DIR}/package-lock.json" "${RELEASE_DIR}/src" "${APP_DIR}/"
chown -R root:"${VALTRY_USER}" "${APP_DIR}"
chmod -R g+rX "${APP_DIR}"

echo "[4/6] Installing pinned production dependencies..."
cd "${APP_DIR}"
npm ci --omit=dev --no-audit --no-fund

echo "[5/6] Running database migrations and integrity check..."
chown "${VALTRY_USER}:${VALTRY_USER}" "${DATA_DIR}"
chmod 750 "${DATA_DIR}"
su -s /bin/bash "${VALTRY_USER}" -c "set -a; source ${ETC_DIR}/valtry.env; set +a; cd ${APP_DIR} && node src/cli/migrate.js --integrity-check"

echo "[6/6] Restarting Valtry services and checking readiness..."
systemctl restart valtry-api.service valtry-worker.service
sleep 2
systemctl is-active valtry-api.service
systemctl is-active valtry-worker.service
curl -fsS http://127.0.0.1:3000/api/v1/health
echo ""
curl -fsS http://127.0.0.1:3000/api/v1/health/ready
echo ""
echo "Update completed successfully. Previous src backup retained temporarily at ${BACKUP_SRC} for rollback."
