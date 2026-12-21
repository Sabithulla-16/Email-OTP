#!/usr/bin/env bash
# Verifies DNS, PTR, SPF, DKIM, DMARC, TLS, and local SMTP readiness for Valtry.
# Usage: bash scripts/verify-dns.sh <your-domain.com> [selector]
set -euo pipefail

DOMAIN="${1:-}"
SELECTOR="${2:-valtry}"
if [[ -z "${DOMAIN}" ]]; then
  echo "Usage: bash scripts/verify-dns.sh <your-domain.com> [selector]"
  exit 1
fi
API_HOST="api.${DOMAIN}"
MAIL_HOST="mail.${DOMAIN}"
PUBLIC_IP="$(curl -4 -sS --max-time 5 https://api.ipify.org || echo 'unavailable')"

echo "=== Detected Public IPv4: ${PUBLIC_IP} ==="
echo ""
echo "1. A record (${API_HOST}):"
dig +short A "${API_HOST}"
echo ""
echo "2. A record (${MAIL_HOST}):"
dig +short A "${MAIL_HOST}"
echo ""
echo "3. PTR / Reverse DNS (${PUBLIC_IP}):"
if [[ "${PUBLIC_IP}" != "unavailable" ]]; then
  dig +short -x "${PUBLIC_IP}"
fi
echo ""
echo "4. SPF / TXT records (${DOMAIN}):"
dig +short TXT "${DOMAIN}"
echo ""
echo "5. DKIM TXT record (${SELECTOR}._domainkey.${DOMAIN}):"
dig +short TXT "${SELECTOR}._domainkey.${DOMAIN}"
echo ""
echo "6. DMARC TXT record (_dmarc.${DOMAIN}):"
dig +short TXT "_dmarc.${DOMAIN}"
echo ""
echo "7. Local Postfix listener (should be 127.0.0.1:25 only):"
ss -tlnp 2>/dev/null | grep ':25 ' || echo "Port 25 not listening locally"
echo ""
echo "8. Local OpenDKIM listener (should be 127.0.0.1:8891 only):"
ss -tlnp 2>/dev/null | grep ':8891 ' || echo "Port 8891 not listening locally"
echo ""
echo "9. HTTPS API health check (${API_HOST}):"
curl -sS --max-time 10 "https://${API_HOST}/api/v1/health" || echo "HTTPS health check failed"
echo ""
