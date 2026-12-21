import crypto from 'node:crypto';

export function generateOtp(length = 6) {
  const max = 10 ** length;
  const num = crypto.randomInt(0, max);
  return String(num).padStart(length, '0');
}

export function generateOpaqueId(bytes = 24) {
  return crypto.randomBytes(bytes).toString('base64url');
}

export function generateApiKey(prefix = 'vlt_live_') {
  const raw = crypto.randomBytes(32).toString('base64url');
  return `${prefix}${raw}`;
}

export function getApiKeyPrefix(apiKey) {
  return apiKey.slice(0, 14);
}

export function hmacSha256(pepper, value) {
  return crypto.createHmac('sha256', pepper).update(String(value), 'utf8').digest('hex');
}

export function hashOtp(pepper, requestId, otpCode) {
  // Bind OTP hash to requestId to prevent cross-request rainbow/replay comparison
  return hmacSha256(pepper, `${requestId}:${otpCode}`);
}

export function hashApiKey(pepper, apiKey) {
  return hmacSha256(pepper, `apikey:${apiKey}`);
}

export function hashIdentifier(pepper, kind, value) {
  return hmacSha256(pepper, `${kind}:${String(value).trim().toLowerCase()}`);
}

export function timingSafeEqualHex(aHex, bHex) {
  if (typeof aHex !== 'string' || typeof bHex !== 'string') return false;
  if (aHex.length !== bHex.length || aHex.length === 0) return false;
  try {
    const a = Buffer.from(aHex, 'hex');
    const b = Buffer.from(bHex, 'hex');
    if (a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

export function timingSafeEqualString(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const aHash = crypto.createHash('sha256').update(a, 'utf8').digest();
  const bHash = crypto.createHash('sha256').update(b, 'utf8').digest();
  return crypto.timingSafeEqual(aHash, bHash);
}
