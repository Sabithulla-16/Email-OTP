#!/usr/bin/env bash
# Copy-paste-ready curl examples for Valtry API

BASE_URL="${VALTRY_BASE_URL:-https://api.example.com}"
ADMIN_KEY="${VALTRY_ADMIN_KEY:?Set VALTRY_ADMIN_KEY}"
CLIENT_KEY="${VALTRY_API_KEY:?Set VALTRY_API_KEY}"

# 1. Health check (public)
curl -sS "${BASE_URL}/api/v1/health"

# 2. Send OTP (client key)
curl -sS -X POST "${BASE_URL}/api/v1/otp/send" \
  -H "Content-Type: application/json" \
  -H "X-API-Key: ${CLIENT_KEY}" \
  -d '{"email":"user@example.com","purpose":"signup"}'

# 3. Verify OTP (client key)
curl -sS -X POST "${BASE_URL}/api/v1/otp/verify" \
  -H "Content-Type: application/json" \
  -H "X-API-Key: ${CLIENT_KEY}" \
  -d '{"requestId":"<opaque-request-id>","code":"123456"}'

# 4. Resend OTP (client key)
curl -sS -X POST "${BASE_URL}/api/v1/otp/resend" \
  -H "Content-Type: application/json" \
  -H "X-API-Key: ${CLIENT_KEY}" \
  -d '{"requestId":"<opaque-request-id>"}'

# 5. Get config (admin key)
curl -sS "${BASE_URL}/api/v1/admin/config" \
  -H "X-Admin-Key: ${ADMIN_KEY}"

# 6. Update config (admin key)
curl -sS -X PATCH "${BASE_URL}/api/v1/admin/config" \
  -H "Content-Type: application/json" \
  -H "X-Admin-Key: ${ADMIN_KEY}" \
  -d '{"senderName":"Valtry Verification","senderEmail":"otp@example.com","dailyQuota":500,"otpExpirySeconds":300}'

# 7. Create API client (admin key)
curl -sS -X POST "${BASE_URL}/api/v1/admin/clients" \
  -H "Content-Type: application/json" \
  -H "X-Admin-Key: ${ADMIN_KEY}" \
  -d '{"name":"Main Web App"}'

# 8. Check daily usage & queue summary (admin key)
curl -sS "${BASE_URL}/api/v1/admin/usage" \
  -H "X-Admin-Key: ${ADMIN_KEY}"

# 9. Inspect an email job (admin key)
curl -sS "${BASE_URL}/api/v1/admin/email-jobs/<job-id>" \
  -H "X-Admin-Key: ${ADMIN_KEY}"
