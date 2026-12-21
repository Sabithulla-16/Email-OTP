#!/usr/bin/env bash
# Phase 1: Read-only preflight inspection script for Ubuntu 24.04 servers (OCI, DigitalOcean, Hetzner, AWS, etc.).
# Does NOT modify any files or services.
set -euo pipefail

DOMAIN="${1:-example.com}"
API_HOST="api.${DOMAIN}"
MAIL_HOST="mail.${DOMAIN}"

echo "=== OS & Kernel ==="
lsb_release -a 2>/dev/null || cat /etc/os-release
uname -a

echo ""
echo "=== CPU, RAM & Disk ==="
nproc
free -h
swapon --show || true
df -h /

echo ""
echo "=== Hostname & FQDN ==="
hostnamectl 2>/dev/null || hostname
hostname -f 2>/dev/null || true

echo ""
echo "=== Network & Public IP ==="
ip -4 addr show scope global
PUBLIC_IP="$(curl -4 -sS --max-time 5 https://api.ipify.org || echo 'unavailable')"
echo "Detected public IPv4: ${PUBLIC_IP}"

echo ""
echo "=== Listening Ports ==="
ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null || true

echo ""
echo "=== DNS Checks (${DOMAIN}) ==="
for rec in "NS ${DOMAIN}" "A ${DOMAIN}" "A ${API_HOST}" "A ${MAIL_HOST}" "TXT ${DOMAIN}" "TXT _dmarc.${DOMAIN}" "MX ${DOMAIN}"; do
  type="${rec%% *}"
  name="${rec#* }"
  echo "-- ${type} ${name} --"
  dig +short "${type}" "${name}" || true
done

if [[ "${PUBLIC_IP}" != "unavailable" ]]; then
  echo "-- PTR ${PUBLIC_IP} --"
  dig +short -x "${PUBLIC_IP}" || true
fi

echo ""
echo "=== Outbound TCP Port 25 Reachability Check ==="
echo "Testing TCP connection to gmail-smtp-in.l.google.com:25 (timeout 6s)..."
if command -v timeout >/dev/null 2>&1 && timeout 6 bash -c '</dev/tcp/gmail-smtp-in.l.google.com/25' 2>/dev/null; then
  echo "RESULT: Outbound TCP port 25 appears OPEN."
else
  echo "RESULT: Outbound TCP port 25 appears BLOCKED or unreachable."
  echo "If your cloud provider (e.g. Oracle Cloud, AWS, Azure, GCP) blocks outbound port 25, request removal via official support or use an SMTP relay (587/465)."
  echo "Do NOT attempt to bypass provider restrictions."
fi

echo ""
echo "=== Installed Runtime Versions ==="
for cmd in node npm nginx postfix opendkim certbot sqlite3; do
  if command -v "$cmd" >/dev/null 2>&1; then
    echo "  $cmd: $(command -v "$cmd")"
  else
    echo "  $cmd: NOT INSTALLED"
  fi
done
