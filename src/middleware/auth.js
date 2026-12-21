import { hashApiKey, hashIdentifier, timingSafeEqualString } from '../services/crypto.js';
import { recordAuditEvent } from '../services/auditService.js';
import { countRecentEvents, recordRateLimitEvent } from '../services/rateLimiter.js';

const MINUTE_MS = 60 * 1000;

function extractBearerToken(req) {
  const header = req.headers.authorization;
  if (!header || typeof header !== 'string') return '';
  const match = header.match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : '';
}

function getClientIpHash(req, env) {
  const ip = req.clientIp || req.ip || req.socket?.remoteAddress || '';
  return ip ? hashIdentifier(env.otpPepper, 'ip', ip) : 'unknown';
}

export function requireAdminAuth(env, db = null, { nowFn = () => Date.now() } = {}) {
  return function adminAuthMiddleware(req, res, next) {
    const now = nowFn();
    const ipHash = getClientIpHash(req, env);
    const maxFailures = env.adminMaxFailedAttempts || 5;
    const windowMs = (env.adminFailureWindowSeconds || 900) * 1000;
    const lockoutMs = (env.adminLockoutSeconds || 900) * 1000;
    const adminRatePerMin = env.adminRateLimitPerMinute || 60;

    if (db) {
      // 1. Check active persistent lockout for this IP
      const failureRow = db
        .prepare('SELECT failed_count, first_failed_at, locked_until FROM admin_auth_failures WHERE ip_hash = ?')
        .get(ipHash);

      if (failureRow?.locked_until && failureRow.locked_until > now) {
        const retryAfter = Math.max(1, Math.ceil((failureRow.locked_until - now) / 1000));
        res.set('Retry-After', String(retryAfter));
        return res.status(429).json({
          success: false,
          error: {
            code: 'ADMIN_LOCKED_OUT',
            message: 'Too many failed authentication attempts. Please try again later.',
            retryAfterSeconds: retryAfter,
          },
        });
      }

      // 2. IP-based admin endpoint rate limit
      const recentAdminReqs = countRecentEvents(db, 'admin_req', ipHash, MINUTE_MS, now);
      if (recentAdminReqs >= adminRatePerMin) {
        res.set('Retry-After', '60');
        return res.status(429).json({
          success: false,
          error: {
            code: 'RATE_LIMIT_EXCEEDED',
            message: 'Too many admin requests. Please try again later.',
            retryAfterSeconds: 60,
          },
        });
      }
      recordRateLimitEvent(db, 'admin_req', ipHash, now);
    }

    const token =
      (typeof req.headers['x-admin-key'] === 'string' && req.headers['x-admin-key'].trim()) ||
      extractBearerToken(req);

    const valid = Boolean(token) && timingSafeEqualString(token, env.adminApiKey);

    if (!valid) {
      let lockedNow = false;
      let retryAfterSeconds = null;

      if (db) {
        const tx = db.transaction(() => {
          const existing = db
            .prepare('SELECT failed_count, first_failed_at, locked_until FROM admin_auth_failures WHERE ip_hash = ?')
            .get(ipHash);

          const windowExpired = !existing || now - existing.first_failed_at > windowMs;
          const nextCount = windowExpired ? 1 : existing.failed_count + 1;
          const firstFailedAt = windowExpired ? now : existing.first_failed_at;
          const lockedUntil = nextCount >= maxFailures ? now + lockoutMs : null;

          db.prepare(
            `INSERT INTO admin_auth_failures
              (ip_hash, failed_count, first_failed_at, last_failed_at, locked_until, updated_at)
             VALUES (?, ?, ?, ?, ?, ?)
             ON CONFLICT(ip_hash) DO UPDATE SET
               failed_count = excluded.failed_count,
               first_failed_at = excluded.first_failed_at,
               last_failed_at = excluded.last_failed_at,
               locked_until = excluded.locked_until,
               updated_at = excluded.updated_at`
          ).run(ipHash, nextCount, firstFailedAt, now, lockedUntil, now);

          recordAuditEvent(db, {
            actorType: 'system',
            actorId: 'admin_auth',
            action: lockedUntil ? 'admin.auth_locked' : 'admin.auth_failed',
            targetType: 'admin_endpoint',
            targetId: req.path,
            metadata: { failedCount: nextCount, requestId: req.requestId || null },
            ipHash,
          });

          if (lockedUntil) {
            lockedNow = true;
            retryAfterSeconds = Math.ceil(lockoutMs / 1000);
          }
        });
        tx.immediate();
      }

      if (lockedNow) {
        res.set('Retry-After', String(retryAfterSeconds));
        return res.status(429).json({
          success: false,
          error: {
            code: 'ADMIN_LOCKED_OUT',
            message: 'Too many failed authentication attempts. Please try again later.',
            retryAfterSeconds,
          },
        });
      }

      return res.status(401).json({
        success: false,
        error: {
          code: 'UNAUTHORIZED',
          message: 'Valid admin credentials are required',
        },
      });
    }

    if (db) {
      try {
        const tx = db.transaction(() => {
          db.prepare('DELETE FROM admin_auth_failures WHERE ip_hash = ?').run(ipHash);
          recordAuditEvent(db, {
            actorType: 'admin',
            actorId: 'admin',
            action: 'admin.auth_succeeded',
            targetType: 'admin_endpoint',
            targetId: req.path,
            metadata: { method: req.method, requestId: req.requestId || null },
            ipHash,
          });
        });
        tx();
      } catch {
        // Do not block a legitimate authenticated admin call on transient audit write lock
      }
    }

    req.admin = { id: 'admin' };
    return next();
  };
}

export function requireClientAuth(db, env) {
  return function clientAuthMiddleware(req, res, next) {
    const token =
      (typeof req.headers['x-api-key'] === 'string' && req.headers['x-api-key'].trim()) ||
      extractBearerToken(req);

    if (!token || !token.startsWith('vlt_')) {
      return res.status(401).json({
        success: false,
        error: {
          code: 'UNAUTHORIZED',
          message: 'Valid API key is required',
        },
      });
    }

    const keyHash = hashApiKey(env.otpPepper, token);
    const client = db
      .prepare(
        `SELECT id, name, key_prefix, status, daily_limit_override
         FROM api_clients
         WHERE key_hash = ?`
      )
      .get(keyHash);

    if (!client || client.status !== 'active') {
      return res.status(401).json({
        success: false,
        error: {
          code: 'UNAUTHORIZED',
          message: 'Valid API key is required',
        },
      });
    }

    // Best-effort last_used_at update (non-blocking for auth outcome)
    try {
      db.prepare('UPDATE api_clients SET last_used_at = ? WHERE id = ?').run(Date.now(), client.id);
    } catch {
      // Ignore transient lock error on telemetry timestamp
    }

    req.client = client;
    return next();
  };
}
