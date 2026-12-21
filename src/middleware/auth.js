import { hashApiKey, timingSafeEqualString } from '../services/crypto.js';

function extractBearerToken(req) {
  const header = req.headers.authorization;
  if (!header || typeof header !== 'string') return '';
  const match = header.match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : '';
}

export function requireAdminAuth(env) {
  return function adminAuthMiddleware(req, res, next) {
    const token =
      (typeof req.headers['x-admin-key'] === 'string' && req.headers['x-admin-key'].trim()) ||
      extractBearerToken(req);

    if (!token || !timingSafeEqualString(token, env.adminApiKey)) {
      return res.status(401).json({
        success: false,
        error: {
          code: 'UNAUTHORIZED',
          message: 'Valid admin credentials are required',
        },
      });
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
