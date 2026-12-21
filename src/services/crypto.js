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
  // Legacy v1 binding (kept for migrated in-flight OTP records)
  return hmacSha256(pepper, `${requestId}:${otpCode}`);
}

export function hashOtpV2(pepper, requestId, generation, otpCode) {
  // Bind OTP hash to requestId AND generation version to prevent cross-resend/replay collisions
  return hmacSha256(pepper, `${requestId}:v${generation}:${otpCode}`);
}

export function deriveQueueKeyBytes(rawKey) {
  const str = String(rawKey || '').trim();
  if (!str) {
    throw new Error('Missing queue encryption key');
  }
  // If exact 64-char hex (32 bytes), decode directly; otherwise derive via HKDF-SHA256
  if (/^[0-9a-fA-F]{64}$/.test(str)) {
    return Buffer.from(str, 'hex');
  }
  return Buffer.from(
    crypto.hkdfSync(
      'sha256',
      Buffer.from(str, 'utf8'),
      Buffer.from('valtry-email-queue-salt-v1', 'utf8'),
      Buffer.from('valtry-email-queue-aes256gcm', 'utf8'),
      32
    )
  );
}

export function createQueueCipher(env) {
  const activeVersion = env.queueEncryptionKeyVersion || 1;
  const keyRing = new Map();
  keyRing.set(activeVersion, deriveQueueKeyBytes(env.queueEncryptionKey));

  const prev = env.queueEncryptionPreviousKeys || {};
  for (const [ver, keyStr] of Object.entries(prev)) {
    const vNum = Number.parseInt(ver, 10);
    if (Number.isInteger(vNum) && vNum >= 1 && !keyRing.has(vNum)) {
      keyRing.set(vNum, deriveQueueKeyBytes(keyStr));
    }
  }

  function encrypt(plaintext, aad = '') {
    const key = keyRing.get(activeVersion);
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    if (aad) {
      cipher.setAAD(Buffer.from(String(aad), 'utf8'));
    }
    const encrypted = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return {
      version: activeVersion,
      ciphertext: `v${activeVersion}:${iv.toString('base64url')}:${authTag.toString('base64url')}:${encrypted.toString('base64url')}`,
    };
  }

  function decrypt(encoded, expectedVersion = null, aad = '') {
    if (typeof encoded !== 'string' || !encoded.startsWith('v')) {
      throw new Error('Malformed encrypted queue payload');
    }
    const parts = encoded.split(':');
    if (parts.length !== 4) {
      throw new Error('Malformed encrypted queue payload');
    }
    const versionNum = Number.parseInt(parts[0].slice(1), 10);
    if (!Number.isInteger(versionNum) || versionNum < 1) {
      throw new Error('Invalid encryption version in payload');
    }
    if (expectedVersion !== null && versionNum !== expectedVersion) {
      throw new Error('Payload encryption version mismatch');
    }
    const key = keyRing.get(versionNum);
    if (!key) {
      throw new Error(`Missing decryption key for payload version ${versionNum}`);
    }
    const iv = Buffer.from(parts[1], 'base64url');
    const authTag = Buffer.from(parts[2], 'base64url');
    const ciphertext = Buffer.from(parts[3], 'base64url');
    if (iv.length !== 12 || authTag.length !== 16) {
      throw new Error('Invalid IV or authentication tag length');
    }
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(authTag);
    if (aad) {
      decipher.setAAD(Buffer.from(String(aad), 'utf8'));
    }
    const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return decrypted.toString('utf8');
  }

  return { activeVersion, encrypt, decrypt };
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
