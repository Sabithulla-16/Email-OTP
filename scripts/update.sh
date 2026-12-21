#!/usr/bin/env bash
# Safe update script for Valtry: backup DB, sync code, npm ci, migrate, restart, verify health.
# Usage: sudo bash scripts/update.sh /path/to/new/release
set -euo pipefail

RELEASE_DIR="${1:-$(pwd)}"
APP_DIR="/opt/valtry"
ETC_DIR="/etc/valtry"
VALTRY_USER="valtry"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run as root (sudo bash scripts/update.sh)"
  exit 1
fi

echo "[1/5] Creating pre-update backup..."
bash "${RELEASE_DIR}/scripts/backup.sh"

echo "[2/5] Updating application files in ${APP_DIR}..."
rm -rf "${APP_DIR}/src"
cp -r "${RELEASE_DIR}/package.json" "${RELEASE_DIR}/package-lock.json" "${RELEASE_DIR}/src" "${APP_DIR}/"
chown -R root:"${VALTRY_USER}" "${APP_DIR}"
chmod -R g+rX "${APP_DIR}"

echo "[3/5] Installing pinned production dependencies..."
cd "${APP_DIR}"
npm ci --omit=dev --no-audit --no-fund

echo "[4/5] Running database migrations..."
su -s /bin/bash "${VALTRY_USER}" -c "set -a; source ${ETC_DIR}/valtry.env; set +a; cd ${APP_DIR} && node src/cli/migrate.js"

echo "[5/5] Restarting Valtry services and checking health..."
systemctl restart valtry-api.service valtry-worker.service
sleep 2
systemctl is-active valtry-api.service
systemctl is-active valtry-worker.service
curl -fsS http://127.0.0.1:3000/api/v1/health
echo ""
echo "Update completed successfully."
