import {
  createQueueCipher,
  generateOpaqueId,
  generateOtp,
  hashIdentifier,
  hashOtp,
  hashOtpV2,
  timingSafeEqualHex,
} from './crypto.js';
import {
  checkSendLimits,
  checkVerifyRateLimit,
  detectSuspiciousActivity,
  getUtcDayKey,
  incrementUsageCount,
  recordRateLimitEvent,
} from './rateLimiter.js';
import { recordAuditEvent } from './auditService.js';
import { buildOtpEmail } from './templateService.js';

function httpError(status, code, message, extra = {}) {
  const err = new Error(message);
  err.status = status;
  err.code = code;
  Object.assign(err, extra);
  return err;
}

function computeOtpHash(env, row, code) {
  if (row.hash_version && row.hash_version >= 2) {
    return hashOtpV2(env.otpPepper, row.id, row.generation || 1, code);
  }
  return hashOtp(env.otpPepper, row.id, code);
}

export function createOtpService(db, env, configService, { nowFn = () => Date.now() } = {}) {
  const queueCipher = createQueueCipher(env);

  function supersedePendingJobsForRequests(requestIds, now, reason) {
    if (!requestIds || requestIds.length === 0) return 0;
    const placeholders = requestIds.map(() => '?').join(',');
    const info = db
      .prepare(
        `UPDATE email_jobs
         SET status = 'superseded',
             html_body = '',
             text_body = '',
             html_body_enc = NULL,
             text_body_enc = NULL,
             payload_cleared_at = ?,
             last_error = ?,
             completed_at = ?,
             updated_at = ?
         WHERE otp_request_id IN (${placeholders})
           AND status IN ('queued', 'retry_scheduled')`
      )
      .run(now, reason, now, now, ...requestIds);
    return info.changes;
  }

  function insertEncryptedEmailJob({
    jobId,
    requestId,
    generation,
    clientId,
    recipientEmail,
    emailPayload,
    correlationId,
    now,
  }) {
    const htmlEnc = queueCipher.encrypt(emailPayload.htmlBody, `${jobId}:${requestId}:v${generation}:html`);
    const textEnc = queueCipher.encrypt(emailPayload.textBody, `${jobId}:${requestId}:v${generation}:text`);

    db.prepare(
      `INSERT INTO email_jobs
        (id, otp_request_id, otp_generation, client_id, recipient_email, sender_name, sender_email,
         subject, html_body, text_body, html_body_enc, text_body_enc, payload_enc_version,
         status, attempts, max_attempts, next_run_at, correlation_id, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, '', '', ?, ?, ?, 'queued', 0, ?, ?, ?, ?, ?)`
    ).run(
      jobId,
      requestId,
      generation,
      clientId,
      recipientEmail,
      emailPayload.senderName,
      emailPayload.senderEmail,
      emailPayload.subject,
      htmlEnc.ciphertext,
      textEnc.ciphertext,
      htmlEnc.version,
      env.workerMaxAttempts,
      now,
      correlationId || null,
      now,
      now
    );
  }

  function sendOtp({ client, email, purpose, ip, correlationId = null }) {
    const now = nowFn();
    const config = configService.getConfig();
    const normalizedEmail = email.trim().toLowerCase();
    const normalizedPurpose = purpose.trim().toLowerCase();

    if (!config.allowedPurposes.includes(normalizedPurpose)) {
      throw httpError(400, 'INVALID_PURPOSE', 'The requested OTP purpose is not allowed');
    }

    const emailHash = hashIdentifier(env.otpPepper, 'email', normalizedEmail);
    const ipHash = ip ? hashIdentifier(env.otpPepper, 'ip', ip) : null;

    const tx = db.transaction(() => {
      const limit = checkSendLimits(db, { ipHash, emailHash, client, config, env, now });
      if (!limit.allowed) {
        throw httpError(limit.status, limit.code, limit.message, {
          retryAfterSeconds: limit.retryAfterSeconds,
        });
      }

      // Find and supersede any existing pending OTPs for the same client/email/purpose
      const oldPending = db
        .prepare(
          `SELECT id FROM otp_requests
           WHERE client_id = ? AND email_hash = ? AND purpose = ? AND status = 'pending'`
        )
        .all(client.id, emailHash, normalizedPurpose);

      const oldIds = oldPending.map((r) => r.id);
      if (oldIds.length > 0) {
        const placeholders = oldIds.map(() => '?').join(',');
        db.prepare(
          `UPDATE otp_requests
           SET status = 'superseded', updated_at = ?
           WHERE id IN (${placeholders}) AND status = 'pending'`
        ).run(now, ...oldIds);

        const cancelledJobs = supersedePendingJobsForRequests(
          oldIds,
          now,
          'Superseded by newer OTP request'
        );
        if (cancelledJobs > 0) {
          const dayKey = getUtcDayKey(now);
          for (let i = 0; i < cancelledJobs; i++) {
            incrementUsageCount(db, dayKey, 'global', 'all', 'email_superseded', now);
          }
        }
      }

      const requestId = generateOpaqueId(24);
      const generation = 1;
      const otpCode = generateOtp(config.otpLength);
      const otpHash = hashOtpV2(env.otpPepper, requestId, generation, otpCode);
      const maxQueueExpiresAt = now + (config.otpExpirySeconds + env.otpMaxQueueAgeSeconds) * 1000;

      // expires_at starts at the absolute queue ceiling; once SMTP accepts the email,
      // the worker activates the OTP and narrows expires_at to min(acceptedAt + otpExpirySeconds, maxQueueExpiresAt).
      db.prepare(
        `INSERT INTO otp_requests
          (id, client_id, email, email_hash, purpose, otp_hash, otp_length, generation, hash_version,
           otp_expiry_seconds, activated_at, max_queue_expires_at, attempts, max_attempts, resend_count,
           status, requester_ip_hash, correlation_id, expires_at, last_sent_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 2, ?, NULL, ?, 0, ?, 0, 'pending', ?, ?, ?, ?, ?, ?)`
      ).run(
        requestId,
        client.id,
        normalizedEmail,
        emailHash,
        normalizedPurpose,
        otpHash,
        config.otpLength,
        generation,
        config.otpExpirySeconds,
        maxQueueExpiresAt,
        config.maxVerifyAttempts,
        ipHash,
        correlationId,
        maxQueueExpiresAt,
        now,
        now,
        now
      );

      const emailPayload = buildOtpEmail({
        config,
        otp: otpCode,
        purpose: normalizedPurpose,
        expirySeconds: config.otpExpirySeconds,
      });

      const jobId = generateOpaqueId(18);
      insertEncryptedEmailJob({
        jobId,
        requestId,
        generation,
        clientId: client.id,
        recipientEmail: normalizedEmail,
        emailPayload,
        correlationId,
        now,
      });

      const day = getUtcDayKey(now);
      if (ipHash) recordRateLimitEvent(db, 'ip_send', ipHash, now);
      recordRateLimitEvent(db, 'email_send', emailHash, now);
      incrementUsageCount(db, day, 'global', 'all', 'otp_requests_total', now);
      incrementUsageCount(db, day, 'client', client.id, 'otp_requests_total', now);
      incrementUsageCount(db, day, 'global', 'all', 'otp_email_queued', now);
      incrementUsageCount(db, day, 'client', client.id, 'otp_email_queued', now);

      const suspicious = detectSuspiciousActivity(db, { ipHash, emailHash, now });
      if (suspicious.flagged) {
        recordAuditEvent(db, {
          actorType: 'system',
          actorId: 'rate_limiter',
          action: 'security.suspicious_activity',
          targetType: 'otp_request',
          targetId: requestId,
          metadata: { reason: suspicious.reason, clientId: client.id, correlationId },
          ipHash,
        });
      }

      return {
        success: true,
        requestId,
        expiresIn: config.otpExpirySeconds,
      };
    });

    return tx.immediate();
  }

  function verifyOtp({ client, requestId, code, ip, correlationId = null }) {
    const now = nowFn();
    const ipHash = ip ? hashIdentifier(env.otpPepper, 'ip', ip) : null;

    const tx = db.transaction(() => {
      const row = db
        .prepare('SELECT * FROM otp_requests WHERE id = ? AND client_id = ?')
        .get(requestId, client.id);

      const rateLimit = checkVerifyRateLimit(db, {
        ipHash,
        emailHash: row?.email_hash || null,
        env,
        now,
      });
      if (!rateLimit.allowed) {
        return {
          ok: false,
          error: httpError(rateLimit.status, rateLimit.code, rateLimit.message, {
            retryAfterSeconds: rateLimit.retryAfterSeconds,
          }),
        };
      }

      if (ipHash) {
        recordRateLimitEvent(db, 'ip_verify', ipHash, now);
      }
      if (row?.email_hash) {
        recordRateLimitEvent(db, 'email_verify', row.email_hash, now);
      }

      const day = getUtcDayKey(now);

      // Generic error for missing / wrong client to prevent enumeration
      if (!row || row.status === 'superseded' || row.status === 'verified') {
        incrementUsageCount(db, day, 'global', 'all', 'otp_verify_failed', now);
        incrementUsageCount(db, day, 'client', client.id, 'otp_verify_failed', now);
        return {
          ok: false,
          error: httpError(400, 'INVALID_OR_EXPIRED_OTP', 'Invalid or expired verification code'),
        };
      }

      const effectiveExpiry = row.activated_at
        ? row.expires_at
        : row.max_queue_expires_at || row.expires_at;

      if (now >= effectiveExpiry) {
        db.prepare(
          `UPDATE otp_requests SET status = 'expired', updated_at = ? WHERE id = ? AND status = 'pending'`
        ).run(now, row.id);
        incrementUsageCount(db, day, 'global', 'all', 'otp_verify_failed', now);
        incrementUsageCount(db, day, 'client', client.id, 'otp_verify_failed', now);
        return {
          ok: false,
          error: httpError(400, 'OTP_EXPIRED', 'Verification code has expired'),
        };
      }

      if (row.status === 'exhausted' || row.attempts >= row.max_attempts) {
        db.prepare(
          `UPDATE otp_requests SET status = 'exhausted', updated_at = ? WHERE id = ? AND status = 'pending'`
        ).run(now, row.id);
        incrementUsageCount(db, day, 'global', 'all', 'otp_verify_failed', now);
        incrementUsageCount(db, day, 'client', client.id, 'otp_verify_failed', now);
        return {
          ok: false,
          error: httpError(429, 'MAX_ATTEMPTS_EXCEEDED', 'Maximum verification attempts exceeded'),
        };
      }

      const candidateHash = computeOtpHash(env, row, code);
      const matches = timingSafeEqualHex(row.otp_hash, candidateHash);

      if (!matches) {
        const nextAttempts = row.attempts + 1;
        const exhausted = nextAttempts >= row.max_attempts;
        db.prepare(
          `UPDATE otp_requests
           SET attempts = ?,
               status = ?,
               updated_at = ?
           WHERE id = ? AND status = 'pending'`
        ).run(nextAttempts, exhausted ? 'exhausted' : 'pending', now, row.id);

        incrementUsageCount(db, day, 'global', 'all', 'otp_verify_failed', now);
        incrementUsageCount(db, day, 'client', client.id, 'otp_verify_failed', now);
        if (ipHash) recordRateLimitEvent(db, 'ip_verify_fail', ipHash, now);

        const suspicious = detectSuspiciousActivity(db, { ipHash, emailHash: row.email_hash, now });
        if (suspicious.flagged) {
          recordAuditEvent(db, {
            actorType: 'system',
            actorId: 'rate_limiter',
            action: 'security.suspicious_activity',
            targetType: 'otp_request',
            targetId: row.id,
            metadata: { reason: suspicious.reason, clientId: client.id, correlationId },
            ipHash,
          });
        }

        if (exhausted) {
          return {
            ok: false,
            error: httpError(429, 'MAX_ATTEMPTS_EXCEEDED', 'Maximum verification attempts exceeded'),
          };
        }
        return {
          ok: false,
          error: httpError(400, 'INVALID_OTP', 'Invalid verification code', {
            attemptsRemaining: row.max_attempts - nextAttempts,
          }),
        };
      }

      // Atomic consumption check ensures concurrent requests cannot both succeed
      const consumed = db
        .prepare(
          `UPDATE otp_requests
           SET status = 'verified',
               attempts = attempts + 1,
               verified_at = ?,
               updated_at = ?
           WHERE id = ?
             AND status = 'pending'
             AND generation = ?
             AND (CASE WHEN activated_at IS NOT NULL THEN expires_at ELSE COALESCE(max_queue_expires_at, expires_at) END) > ?
             AND attempts < max_attempts`
        )
        .run(now, now, row.id, row.generation || 1, now);

      if (consumed.changes !== 1) {
        incrementUsageCount(db, day, 'global', 'all', 'otp_verify_failed', now);
        incrementUsageCount(db, day, 'client', client.id, 'otp_verify_failed', now);
        return {
          ok: false,
          error: httpError(400, 'INVALID_OR_EXPIRED_OTP', 'Invalid or expired verification code'),
        };
      }

      incrementUsageCount(db, day, 'global', 'all', 'otp_verified', now);
      incrementUsageCount(db, day, 'client', client.id, 'otp_verified', now);

      return {
        ok: true,
        result: {
          success: true,
          verified: true,
        },
      };
    });

    const outcome = tx.immediate();
    if (!outcome.ok) {
      throw outcome.error;
    }
    return outcome.result;
  }

  function resendOtp({ client, requestId, ip, correlationId = null }) {
    const now = nowFn();
    const config = configService.getConfig();
    const ipHash = ip ? hashIdentifier(env.otpPepper, 'ip', ip) : null;

    const tx = db.transaction(() => {
      const row = db
        .prepare('SELECT * FROM otp_requests WHERE id = ? AND client_id = ?')
        .get(requestId, client.id);

      if (!row || row.status === 'verified' || row.status === 'superseded') {
        throw httpError(400, 'RESEND_NOT_ALLOWED', 'Cannot resend verification code for this request');
      }

      const elapsedSeconds = Math.floor((now - row.last_sent_at) / 1000);
      if (elapsedSeconds < config.resendCooldownSeconds) {
        const retryAfterSeconds = config.resendCooldownSeconds - elapsedSeconds;
        throw httpError(429, 'RESEND_COOLDOWN', 'Please wait before requesting another code', {
          retryAfterSeconds,
        });
      }

      const limit = checkSendLimits(db, {
        ipHash,
        emailHash: row.email_hash,
        client,
        config,
        env,
        now,
      });
      if (!limit.allowed) {
        throw httpError(limit.status, limit.code, limit.message, {
          retryAfterSeconds: limit.retryAfterSeconds,
        });
      }

      const nextGeneration = (row.generation || 1) + 1;
      const newOtp = generateOtp(config.otpLength);
      const newOtpHash = hashOtpV2(env.otpPepper, row.id, nextGeneration, newOtp);
      const maxQueueExpiresAt = now + (config.otpExpirySeconds + env.otpMaxQueueAgeSeconds) * 1000;

      // Cancel any older queued/retry_scheduled email jobs for this request before enqueueing the new generation
      const cancelledJobs = supersedePendingJobsForRequests(
        [row.id],
        now,
        `Superseded by OTP resend (generation ${nextGeneration})`
      );

      db.prepare(
        `UPDATE otp_requests
         SET otp_hash = ?,
             otp_length = ?,
             generation = ?,
             hash_version = 2,
             otp_expiry_seconds = ?,
             activated_at = NULL,
             max_queue_expires_at = ?,
             attempts = 0,
             max_attempts = ?,
             resend_count = resend_count + 1,
             status = 'pending',
             correlation_id = COALESCE(?, correlation_id),
             expires_at = ?,
             last_sent_at = ?,
             updated_at = ?
         WHERE id = ? AND status NOT IN ('verified', 'superseded')`
      ).run(
        newOtpHash,
        config.otpLength,
        nextGeneration,
        config.otpExpirySeconds,
        maxQueueExpiresAt,
        config.maxVerifyAttempts,
        correlationId,
        maxQueueExpiresAt,
        now,
        now,
        row.id
      );

      const emailPayload = buildOtpEmail({
        config,
        otp: newOtp,
        purpose: row.purpose,
        expirySeconds: config.otpExpirySeconds,
      });

      const jobId = generateOpaqueId(18);
      insertEncryptedEmailJob({
        jobId,
        requestId: row.id,
        generation: nextGeneration,
        clientId: client.id,
        recipientEmail: row.email,
        emailPayload,
        correlationId: correlationId || row.correlation_id,
        now,
      });

      const day = getUtcDayKey(now);
      if (ipHash) recordRateLimitEvent(db, 'ip_send', ipHash, now);
      recordRateLimitEvent(db, 'email_send', row.email_hash, now);
      incrementUsageCount(db, day, 'global', 'all', 'otp_resends', now);
      incrementUsageCount(db, day, 'client', client.id, 'otp_resends', now);
      incrementUsageCount(db, day, 'global', 'all', 'otp_email_queued', now);
      incrementUsageCount(db, day, 'client', client.id, 'otp_email_queued', now);
      if (cancelledJobs > 0) {
        for (let i = 0; i < cancelledJobs; i++) {
          incrementUsageCount(db, day, 'global', 'all', 'email_superseded', now);
        }
      }

      return {
        success: true,
        requestId: row.id,
        expiresIn: config.otpExpirySeconds,
      };
    });

    return tx.immediate();
  }

  return { sendOtp, verifyOtp, resendOtp };
}
