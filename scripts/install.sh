#!/usr/bin/env bash
# Valtry installation script for Ubuntu Server 24.04 LTS (1 GB+ RAM VM on any cloud/VPS provider).
# Usage: sudo DOMAIN=example.com bash scripts/install.sh
set -euo pipefail

APP_DIR="/opt/valtry"
DATA_DIR="/var/lib/valtry"
ETC_DIR="/etc/valtry"
BACKUP_DIR="/var/backups/valtry"
LOG_DIR="/var/log/valtry"
VALTRY_USER="valtry"
DOMAIN="${DOMAIN:-example.com}"
MAIL_HOST="mail.${DOMAIN}"
API_HOST="api.${DOMAIN}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run as root (e.g. sudo bash scripts/install.sh)"
  exit 1
fi

echo "[1/9] Installing system packages (Postfix, OpenDKIM, Nginx, Certbot, SQLite3, UFW, unattended-upgrades)..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y --no-install-recommends \
  ca-certificates curl gnupg jq dnsutils sqlite3 \
  nginx certbot python3-certbot-nginx \
  postfix opendkim opendkim-tools \
  ufw unattended-upgrades logrotate

echo "[2/9] Installing Node.js 22 LTS if not already installed..."
if ! command -v node >/dev/null 2>&1 || [[ "$(node -v | sed 's/v//' | cut -d. -f1)" -lt 22 ]]; then
  mkdir -p /etc/apt/keyrings
  curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key | gpg --dearmor -o /etc/apt/keyrings/nodesource.gpg
  echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_22.x nodistro main" > /etc/apt/sources.list.d/nodesource.list
  apt-get update -y
  apt-get install -y nodejs
fi
echo "Node.js version: $(node -v)"

echo "[3/9] Configuring swapfile (1 GB) for safety margin on 1 GB RAM VM..."
if [[ ! -f /swapfile ]] && ! swapon --show | grep -q '/swapfile'; then
  fallocate -l 1G /swapfile
  chmod 600 /swapfile
  mkswap /swapfile
  swapon /swapfile
  echo '/swapfile none swap sw 0 0' >> /etc/fstab
  sysctl -w vm.swappiness=10 >/dev/null
  echo 'vm.swappiness=10' > /etc/sysctl.d/99-valtry-swap.conf
fi

echo "[4/9] Setting hostname to ${MAIL_HOST}..."
hostnamectl set-hostname "${MAIL_HOST}"

echo "[5/9] Creating dedicated non-root user '${VALTRY_USER}' and directories..."
if ! id "${VALTRY_USER}" >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin "${VALTRY_USER}"
fi

mkdir -p "${APP_DIR}" "${DATA_DIR}" "${ETC_DIR}" "${BACKUP_DIR}" "${LOG_DIR}"
chmod 750 "${DATA_DIR}" "${BACKUP_DIR}" "${LOG_DIR}"
chmod 750 "${ETC_DIR}"
chown -R "${VALTRY_USER}:${VALTRY_USER}" "${DATA_DIR}" "${BACKUP_DIR}" "${LOG_DIR}"
chown "root:${VALTRY_USER}" "${ETC_DIR}"

echo "[6/9] Copying application files to ${APP_DIR} and installing production dependencies..."
cp -r "${SCRIPT_DIR}/package.json" "${SCRIPT_DIR}/package-lock.json" "${SCRIPT_DIR}/src" "${APP_DIR}/"
chown -R root:"${VALTRY_USER}" "${APP_DIR}"
chmod -R g+rX "${APP_DIR}"
cd "${APP_DIR}"
npm ci --omit=dev --no-audit --no-fund

echo "[7/9] Generating secret files (if not already present)..."
if [[ ! -f "${ETC_DIR}/admin_api_key" ]]; then
  node "${APP_DIR}/src/cli/create-admin-key.js" > "${ETC_DIR}/admin_api_key"
  chown "root:${VALTRY_USER}" "${ETC_DIR}/admin_api_key"
  chmod 640 "${ETC_DIR}/admin_api_key"
  echo "Generated ${ETC_DIR}/admin_api_key (read it locally with sudo cat; do NOT paste into logs or chat)."
fi

if [[ ! -f "${ETC_DIR}/otp_pepper" ]]; then
  node "${APP_DIR}/src/cli/create-admin-key.js" > "${ETC_DIR}/otp_pepper"
  chown "root:${VALTRY_USER}" "${ETC_DIR}/otp_pepper"
  chmod 640 "${ETC_DIR}/otp_pepper"
  echo "Generated ${ETC_DIR}/otp_pepper."
fi

if [[ ! -f "${ETC_DIR}/queue_encryption_key" ]]; then
  node "${APP_DIR}/src/cli/create-admin-key.js" > "${ETC_DIR}/queue_encryption_key"
  chown "root:${VALTRY_USER}" "${ETC_DIR}/queue_encryption_key"
  chmod 640 "${ETC_DIR}/queue_encryption_key"
  echo "Generated ${ETC_DIR}/queue_encryption_key."
fi

if [[ ! -f "${ETC_DIR}/valtry.env" ]]; then
  cp "${SCRIPT_DIR}/.env.example" "${ETC_DIR}/valtry.env"
  chown "root:${VALTRY_USER}" "${ETC_DIR}/valtry.env"
  chmod 640 "${ETC_DIR}/valtry.env"
fi

echo "[8/9] Running database migrations and integrity check..."
chown "${VALTRY_USER}:${VALTRY_USER}" "${DATA_DIR}"
chmod 750 "${DATA_DIR}"
su -s /bin/bash "${VALTRY_USER}" -c "set -a; source ${ETC_DIR}/valtry.env; set +a; cd ${APP_DIR} && node src/cli/migrate.js --integrity-check"

echo "[9/9] Installing and validating Postfix, OpenDKIM, systemd, and logrotate configs..."
cp "${SCRIPT_DIR}/deploy/postfix/main.cf" /etc/postfix/main.cf
postfix check
cp "${SCRIPT_DIR}/deploy/opendkim/opendkim.conf" /etc/opendkim.conf
if command -v opendkim >/dev/null 2>&1 && [[ -f /etc/opendkim/KeyTable ]]; then
  opendkim -n -x /etc/opendkim.conf
fi
cp "${SCRIPT_DIR}/deploy/systemd/valtry-api.service" /etc/systemd/system/
cp "${SCRIPT_DIR}/deploy/systemd/valtry-worker.service" /etc/systemd/system/
cp "${SCRIPT_DIR}/deploy/systemd/valtry-cleanup.service" /etc/systemd/system/
cp "${SCRIPT_DIR}/deploy/systemd/valtry-cleanup.timer" /etc/systemd/system/
cp "${SCRIPT_DIR}/deploy/logrotate/valtry" /etc/logrotate.d/valtry

if command -v systemd-analyze >/dev/null 2>&1; then
  systemd-analyze verify \
    /etc/systemd/system/valtry-api.service \
    /etc/systemd/system/valtry-worker.service \
    /etc/systemd/system/valtry-cleanup.service \
    /etc/systemd/system/valtry-cleanup.timer || true
fi

systemctl daemon-reload
systemctl enable --now valtry-api.service valtry-worker.service valtry-cleanup.timer

echo ""
echo "Installation complete!"
echo "Next steps:"
echo "  1. Run: sudo bash ${SCRIPT_DIR}/scripts/generate-dkim.sh ${DOMAIN} valtry"
echo "  2. Publish the printed DNS records with your DNS provider (preserve existing TXT records)."
echo "  3. Set up PTR/rDNS with your cloud/VPS provider for your static IP -> ${MAIL_HOST}."
echo "  4. Copy deploy/nginx/api.example.com.conf to /etc/nginx/sites-available/${API_HOST}, replace example.com with ${DOMAIN}, enable it, and run certbot --nginx -d ${API_HOST}."
echo "  5. Review and run deploy/ufw/firewall-setup.sh."
