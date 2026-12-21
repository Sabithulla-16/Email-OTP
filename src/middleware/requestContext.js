import { generateOpaqueId } from '../services/crypto.js';

const LEVELS = { error: 0, warn: 1, info: 2, debug: 3 };
const SENSITIVE_KEY_RE =
  /^(otp|code|apikey|api_key|adminkey|admin_key|secret|password|pass|authorization|cookie|set-cookie|pepper|encryptionkey|encryption_key|htmlbody|textbody|html_body|text_body|html_body_enc|text_body_enc|token)$/i;

function redactString(value) {
  return value
    .replace(/Bearer\s+[A-Za-z0-9._~+/-]+=*/gi, 'Bearer [REDACTED]')
    .replace(/vlt_[A-Za-z0-9_-]+/g, 'vlt_[REDACTED]');
}

export function redactSensitive(value, depth = 0) {
  if (depth > 4) return '[TRUNCATED]';
  if (typeof value === 'string') return redactString(value);
  if (value === null || value === undefined || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map((item) => redactSensitive(item, depth + 1));

  const out = {};
  for (const [k, v] of Object.entries(value)) {
    if (SENSITIVE_KEY_RE.test(k)) {
      out[k] = '[REDACTED]';
    } else {
      out[k] = redactSensitive(v, depth + 1);
    }
  }
  return out;
}

export function createLogger(level = 'info') {
  const threshold = LEVELS[level] ?? LEVELS.info;

  function emit(lvl, message, meta = {}) {
    if ((LEVELS[lvl] ?? 99) > threshold) return;
    const safeMeta = redactSensitive(meta);
    const entry = {
      ts: new Date().toISOString(),
      level: lvl,
      msg: typeof message === 'string' ? redactString(message) : message,
      ...safeMeta,
    };
    const line = JSON.stringify(entry);
    if (lvl === 'error') {
      console.error(line);
    } else {
      console.log(line);
    }
  }

  return {
    error: (msg, meta) => emit('error', msg, meta),
    warn: (msg, meta) => emit('warn', msg, meta),
    info: (msg, meta) => emit('info', msg, meta),
    debug: (msg, meta) => emit('debug', msg, meta),
  };
}

export function requestContext(logger) {
  return function contextMiddleware(req, res, next) {
    const incomingId = req.headers['x-request-id'];
    req.requestId =
      typeof incomingId === 'string' && /^[A-Za-z0-9_-]{8,64}$/.test(incomingId.trim())
        ? incomingId.trim()
        : generateOpaqueId(10);
    req.logger = logger;
    req.clientIp = req.ip || req.socket?.remoteAddress || '';
    res.set('X-Request-Id', req.requestId);

    const start = Date.now();
    res.on('finish', () => {
      // Never log query strings with sensitive data, request bodies, auth headers, or OTP codes
      logger.info('http_request', {
        requestId: req.requestId,
        method: req.method,
        path: req.path,
        status: res.statusCode,
        durationMs: Date.now() - start,
      });
    });

    next();
  };
}
