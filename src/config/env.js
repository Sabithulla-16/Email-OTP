import fs from 'node:fs';
import path from 'node:path';

function readSecret({ value, filePath, name, required = true, minLength = 24 }) {
  let secret = value ? String(value).trim() : '';

  if (!secret && filePath) {
    if (!fs.existsSync(filePath)) {
      if (required) {
        throw new Error(`Secret file for ${name} not found at configured path: ${filePath}`);
      }
      return '';
    }
    secret = fs.readFileSync(filePath, 'utf8').trim();
  }

  if (!secret) {
    if (required) {
      throw new Error(`Missing required secret: ${name} (or ${name}_FILE)`);
    }
    return '';
  }

  if (secret.length < minLength) {
    throw new Error(`Secret ${name} must be at least ${minLength} characters long`);
  }

  return secret;
}

function toInt(value, fallback, { min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
  if (value === undefined || value === null || value === '') return fallback;
  const parsed = Number.parseInt(String(value), 10);
  if (!Number.isFinite(parsed) || parsed < min || parsed > max) {
    return fallback;
  }
  return parsed;
}

function toBool(value, fallback = false) {
  if (value === undefined || value === null || value === '') return fallback;
  const normalized = String(value).trim().toLowerCase();
  if (['true', '1', 'yes', 'on'].includes(normalized)) return true;
  if (['false', '0', 'no', 'off'].includes(normalized)) return false;
  return fallback;
}

export function loadEnv(overrides = {}) {
  const src = { ...process.env, ...overrides };
  const nodeEnv = src.NODE_ENV || 'development';
  const mailTransport = (src.MAIL_TRANSPORT || 'smtp').trim().toLowerCase();

  if (!['smtp', 'test'].includes(mailTransport)) {
    throw new Error(`Invalid MAIL_TRANSPORT "${mailTransport}". Expected "smtp" or "test".`);
  }

  const adminApiKey = readSecret({
    value: src.ADMIN_API_KEY,
    filePath: src.ADMIN_API_KEY_FILE,
    name: 'ADMIN_API_KEY',
    required: true,
    minLength: 24,
  });

  const otpPepper = readSecret({
    value: src.OTP_PEPPER,
    filePath: src.OTP_PEPPER_FILE,
    name: 'OTP_PEPPER',
    required: true,
    minLength: 24,
  });

  const databasePath = path.resolve(src.DATABASE_PATH || './valtry.db');

  return Object.freeze({
    nodeEnv,
    isProduction: nodeEnv === 'production',
    host: src.HOST || '127.0.0.1',
    port: toInt(src.PORT, 3000, { min: 1, max: 65535 }),
    trustProxy: src.TRUST_PROXY === 'true' ? true : toInt(src.TRUST_PROXY, 1, { min: 0, max: 5 }),
    databasePath,
    adminApiKey,
    otpPepper,
    mailTransport,
    smtpHost: src.SMTP_HOST || '127.0.0.1',
    smtpPort: toInt(src.SMTP_PORT, 25, { min: 1, max: 65535 }),
    smtpSecure: toBool(src.SMTP_SECURE, false),
    smtpIgnoreTls: toBool(src.SMTP_IGNORE_TLS, false),
    smtpTimeoutMs: toInt(src.SMTP_TIMEOUT_MS, 15000, { min: 1000, max: 60000 }),
    smtpEhloName: src.SMTP_EHLO_NAME || 'mail.valtry.dev',
    smtpUser: src.SMTP_USER || '',
    smtpPass: src.SMTP_PASS || '',
    workerPollIntervalMs: toInt(src.WORKER_POLL_INTERVAL_MS, 2000, { min: 100, max: 60000 }),
    workerBatchSize: toInt(src.WORKER_BATCH_SIZE, 10, { min: 1, max: 100 }),
    workerMaxAttempts: toInt(src.WORKER_MAX_ATTEMPTS, 5, { min: 1, max: 10 }),
    workerLockTimeoutMs: toInt(src.WORKER_LOCK_TIMEOUT_MS, 60000, { min: 5000, max: 600000 }),
    defaultDailyQuota: toInt(src.DEFAULT_DAILY_QUOTA, 500, { min: 1, max: 100000 }),
    rateLimitIpPerMinute: toInt(src.RATE_LIMIT_IP_PER_MINUTE, 10, { min: 1, max: 10000 }),
    rateLimitIpPerHour: toInt(src.RATE_LIMIT_IP_PER_HOUR, 60, { min: 1, max: 100000 }),
    rateLimitEmailPerHour: toInt(src.RATE_LIMIT_EMAIL_PER_HOUR, 5, { min: 1, max: 1000 }),
    rateLimitEmailPerDay: toInt(src.RATE_LIMIT_EMAIL_PER_DAY, 10, { min: 1, max: 10000 }),
    requestBodyLimit: src.REQUEST_BODY_LIMIT || '16kb',
    serverRequestTimeoutMs: toInt(src.SERVER_REQUEST_TIMEOUT_MS, 15000, { min: 1000, max: 120000 }),
    retentionOtpDays: toInt(src.RETENTION_OTP_DAYS, 7, { min: 1, max: 365 }),
    retentionEmailJobsDays: toInt(src.RETENTION_EMAIL_JOBS_DAYS, 30, { min: 1, max: 365 }),
    retentionAuditDays: toInt(src.RETENTION_AUDIT_DAYS, 90, { min: 1, max: 3650 }),
    retentionRateLimitDays: toInt(src.RETENTION_RATE_LIMIT_DAYS, 2, { min: 1, max: 30 }),
    logLevel: (src.LOG_LEVEL || 'info').toLowerCase(),
  });
}
