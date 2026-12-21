const MINUTE_MS = 60 * 1000;
const HOUR_MS = 60 * MINUTE_MS;
const DAY_MS = 24 * HOUR_MS;

export function getUtcDayKey(timestampMs = Date.now()) {
  return new Date(timestampMs).toISOString().slice(0, 10);
}

export function countRecentEvents(db, bucket, keyHash, windowMs, now = Date.now()) {
  const since = now - windowMs;
  const row = db
    .prepare(
      `SELECT COUNT(*) AS cnt FROM rate_limit_events
       WHERE bucket = ? AND key_hash = ? AND created_at >= ?`
    )
    .get(bucket, keyHash, since);
  return row ? row.cnt : 0;
}

export function recordRateLimitEvent(db, bucket, keyHash, now = Date.now()) {
  db.prepare(
    'INSERT INTO rate_limit_events (bucket, key_hash, created_at) VALUES (?, ?, ?)'
  ).run(bucket, keyHash, now);
}

export function getUsageCount(db, day, scope, scopeKey, metric) {
  const row = db
    .prepare(
      `SELECT count FROM usage_counters
       WHERE day = ? AND scope = ? AND scope_key = ? AND metric = ?`
    )
    .get(day, scope, scopeKey, metric);
  return row ? row.count : 0;
}

export function incrementUsageCount(db, day, scope, scopeKey, metric, now = Date.now()) {
  db.prepare(
    `INSERT INTO usage_counters (day, scope, scope_key, metric, count, updated_at)
     VALUES (?, ?, ?, ?, 1, ?)
     ON CONFLICT(day, scope, scope_key, metric) DO UPDATE SET
       count = count + 1,
       updated_at = excluded.updated_at`
  ).run(day, scope, scopeKey, metric, now);
}

export function checkSendLimits(db, { ipHash, emailHash, client, config, env, now = Date.now() }) {
  const day = getUtcDayKey(now);

  // 1. Global daily quota
  const globalSent = getUsageCount(db, day, 'global', 'all', 'otp_email_queued');
  if (globalSent >= config.dailyQuota) {
    return {
      allowed: false,
      status: 429,
      code: 'DAILY_QUOTA_EXCEEDED',
      message: 'Daily sending quota has been reached',
      retryAfterSeconds: 3600,
    };
  }

  // 2. Per-client daily quota override (optional)
  if (client.daily_limit_override) {
    const clientSent = getUsageCount(db, day, 'client', client.id, 'otp_email_queued');
    if (clientSent >= client.daily_limit_override) {
      return {
        allowed: false,
        status: 429,
        code: 'CLIENT_QUOTA_EXCEEDED',
        message: 'Client daily quota has been reached',
        retryAfterSeconds: 3600,
      };
    }
  }

  // 3. Per-IP limits (minute, hour, day)
  if (ipHash) {
    const ipMin = countRecentEvents(db, 'ip_send', ipHash, MINUTE_MS, now);
    if (ipMin >= env.rateLimitIpPerMinute) {
      return {
        allowed: false,
        status: 429,
        code: 'RATE_LIMIT_EXCEEDED',
        message: 'Too many requests. Please try again later.',
        retryAfterSeconds: 60,
      };
    }
    const ipHour = countRecentEvents(db, 'ip_send', ipHash, HOUR_MS, now);
    if (ipHour >= env.rateLimitIpPerHour) {
      return {
        allowed: false,
        status: 429,
        code: 'RATE_LIMIT_EXCEEDED',
        message: 'Too many requests. Please try again later.',
        retryAfterSeconds: 600,
      };
    }
    if (env.rateLimitIpPerDay) {
      const ipDay = countRecentEvents(db, 'ip_send', ipHash, DAY_MS, now);
      if (ipDay >= env.rateLimitIpPerDay) {
        return {
          allowed: false,
          status: 429,
          code: 'RATE_LIMIT_EXCEEDED',
          message: 'Too many requests. Please try again later.',
          retryAfterSeconds: 3600,
        };
      }
    }
  }

  // 4. Per-recipient limits (hour & day)
  const emailHour = countRecentEvents(db, 'email_send', emailHash, HOUR_MS, now);
  if (emailHour >= config.perRecipientHourlyLimit) {
    return {
      allowed: false,
      status: 429,
      code: 'RATE_LIMIT_EXCEEDED',
      message: 'Too many requests. Please try again later.',
      retryAfterSeconds: 600,
    };
  }

  const emailDay = countRecentEvents(db, 'email_send', emailHash, DAY_MS, now);
  if (emailDay >= config.perRecipientDailyLimit) {
    return {
      allowed: false,
      status: 429,
      code: 'RATE_LIMIT_EXCEEDED',
      message: 'Too many requests. Please try again later.',
      retryAfterSeconds: 3600,
    };
  }

  return { allowed: true };
}

export function checkVerifyRateLimit(db, { ipHash, emailHash = null, env, now = Date.now() }) {
  if (ipHash) {
    // Allow 3x send IP limit for verification attempts to avoid locking out legitimate retries
    const maxPerMin = Math.max(20, env.rateLimitIpPerMinute * 3);
    const ipMin = countRecentEvents(db, 'ip_verify', ipHash, MINUTE_MS, now);
    if (ipMin >= maxPerMin) {
      return {
        allowed: false,
        status: 429,
        code: 'RATE_LIMIT_EXCEEDED',
        message: 'Too many verification attempts. Please try again later.',
        retryAfterSeconds: 60,
      };
    }
  }

  if (emailHash && env.rateLimitVerifyEmailPerHour) {
    const emailVerifies = countRecentEvents(db, 'email_verify', emailHash, HOUR_MS, now);
    if (emailVerifies >= env.rateLimitVerifyEmailPerHour) {
      return {
        allowed: false,
        status: 429,
        code: 'RATE_LIMIT_EXCEEDED',
        message: 'Too many verification attempts. Please try again later.',
        retryAfterSeconds: 600,
      };
    }
  }

  return { allowed: true };
}

export function detectSuspiciousActivity(db, { ipHash, emailHash, now = Date.now() }) {
  if (ipHash) {
    const recentVerifyFails = countRecentEvents(db, 'ip_verify_fail', ipHash, 10 * MINUTE_MS, now);
    if (recentVerifyFails >= 15) {
      return { flagged: true, reason: 'high_verify_failure_rate_from_ip' };
    }
    const recentSends = countRecentEvents(db, 'ip_send', ipHash, 5 * MINUTE_MS, now);
    if (recentSends >= 30) {
      return { flagged: true, reason: 'rapid_send_burst_from_ip' };
    }
  }
  if (emailHash) {
    const recentEmailSends = countRecentEvents(db, 'email_send', emailHash, 5 * MINUTE_MS, now);
    if (recentEmailSends >= 10) {
      return { flagged: true, reason: 'rapid_send_burst_to_recipient' };
    }
  }
  return { flagged: false, reason: null };
}
