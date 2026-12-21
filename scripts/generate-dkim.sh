#!/usr/bin/env bash
# Generates an OpenDKIM 2048-bit RSA keypair and prints exact DNS records to publish.
# Usage: sudo bash scripts/generate-dkim.sh <your-domain.com> [selector]
set -euo pipefail

DOMAIN="${1:-}"
SELECTOR="${2:-valtry}"
if [[ -z "${DOMAIN}" ]]; then
  echo "Usage: sudo bash scripts/generate-dkim.sh <your-domain.com> [selector]"
  exit 1
fi
KEY_DIR="/etc/opendkim/keys/${DOMAIN}"
PUBLIC_IP="$(curl -4 -sS --max-time 5 https://api.ipify.org || echo '<YOUR_STATIC_PUBLIC_IP>')"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run as root (sudo bash scripts/generate-dkim.sh ${DOMAIN} ${SELECTOR})"
  exit 1
fi

mkdir -p "${KEY_DIR}"
if [[ -f "${KEY_DIR}/${SELECTOR}.private" ]]; then
  echo "DKIM key already exists at ${KEY_DIR}/${SELECTOR}.private — refusing to overwrite."
  echo "Inspect existing public record at ${KEY_DIR}/${SELECTOR}.txt"
else
  opendkim-genkey -b 2048 -s "${SELECTOR}" -d "${DOMAIN}" -D "${KEY_DIR}"
  chown -R opendkim:opendkim /etc/opendkim/keys
  chmod 600 "${KEY_DIR}/${SELECTOR}.private"
  chmod 644 "${KEY_DIR}/${SELECTOR}.txt"
fi

cat > /etc/opendkim/KeyTable <<EOF
${SELECTOR}._domainkey.${DOMAIN} ${DOMAIN}:${SELECTOR}:${KEY_DIR}/${SELECTOR}.private
EOF

cat > /etc/opendkim/SigningTable <<EOF
*@${DOMAIN} ${SELECTOR}._domainkey.${DOMAIN}
EOF

cat > /etc/opendkim/TrustedHosts <<EOF
127.0.0.1
localhost
mail.${DOMAIN}
${DOMAIN}
EOF

chown opendkim:opendkim /etc/opendkim/KeyTable /etc/opendkim/SigningTable /etc/opendkim/TrustedHosts
chmod 640 /etc/opendkim/KeyTable /etc/opendkim/SigningTable /etc/opendkim/TrustedHosts

systemctl enable --now opendkim
systemctl restart opendkim postfix

echo ""
echo "=== EXACT DNS RECORDS TO PUBLISH (at your authoritative DNS provider) ==="
echo "IMPORTANT: Keep any existing TXT verification records (e.g. google-site-verification=...) intact."
echo ""
echo "1. A record (DNS only / unproxied):"
echo "   Name: mail   Value: ${PUBLIC_IP}   TTL: 300"
echo ""
echo "2. A record for HTTPS API (DNS only recommended initially for Certbot):"
echo "   Name: api    Value: ${PUBLIC_IP}   TTL: 300"
echo ""
echo "3. SPF TXT record (on root ${DOMAIN}):"
echo "   Name: @      Value: \"v=spf1 ip4:${PUBLIC_IP} -all\"   TTL: 300"
echo ""
echo "4. DKIM TXT record (generated key):"
cat "${KEY_DIR}/${SELECTOR}.txt"
echo ""
echo "5. DMARC TXT record (start with monitoring policy p=none):"
echo "   Name: _dmarc Value: \"v=DMARC1; p=none; adkim=s; aspf=s; fo=1\"   TTL: 300"
echo ""
echo "6. Reverse DNS (PTR) — configure with your cloud/VPS provider (e.g. OCI, Hetzner, DigitalOcean):"
echo "   ${PUBLIC_IP} -> mail.${DOMAIN}"
echo ""
echo "Note: No MX record is required for an outgoing-only email service."
