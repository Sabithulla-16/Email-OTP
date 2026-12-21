import { generateOpaqueId } from '../services/crypto.js';

const LEVELS = { error: 0, warn: 1, info: 2, debug: 3 };

export function createLogger(level = 'info') {
  const threshold = LEVELS[level] ?? LEVELS.info;

  function emit(lvl, message, meta = {}) {
    if ((LEVELS[lvl] ?? 99) > threshold) return;
    const entry = {
      ts: new Date().toISOString(),
      level: lvl,
      msg: message,
      ...meta,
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
    req.requestId = generateOpaqueId(10);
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
