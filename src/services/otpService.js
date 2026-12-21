import {
  generateOpaqueId,
  generateOtp,
  hashIdentifier,
  hashOtp,
  timingSafeEqualHex,
} from './crypto.js';
import {
  checkSendLimits,
  checkVerifyRateLimit,
  getUtcDayKey,
  incrementUsageCount,
  recordRateLimitEvent,
} from './rateLimiter.js';
import { buildOtpEmail } from './templateService.js';

function httpError(status, code, message, extra = {}) {
  const err = new Error(message);
  err.status = status;
  err.code = code;
  Object.assign(err, extra);
  return err;
}

export function createOtpService(db, env, configService, { nowFn = () => Date.now() } = {}) {
  function sendOtp({ client, email, purpose, ip }) {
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

      // Supersede any existing pending OTPs for the same client/email/purpose
      db.prepare(
        `UPDATE otp_requests
         SET status = 'superseded', updated_at = ?
         WHERE client_id = ? AND email_hash = ? AND purpose = ? AND status = 'pending'`
      ).run(now, client.id, emailHash, normalizedPurpose);

      const requestId = generateOpaqueId(24);
      const otpCode = generateOtp(config.otpLength);
      const otpHash = hashOtp(env.otpPepper, requestId, otpCode);
      const expiresAt = now + config.otpExpirySeconds * 1000;

      db.prepare(
        `INSERT INTO otp_requests
          (id, client_id, email, email_hash, purpose, otp_hash, otp_length, attempts, max_attempts, resend_count, status, requester_ip_hash, expires_at, last_sent_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, 0, 'pending', ?, ?, ?, ?, ?)`
      ).run(
        requestId,
        client.id,
        normalizedEmail,
        emailHash,
        normalizedPurpose,
        otpHash,
        config.otpLength,
        config.maxVerifyAttempts,
        ipHash,
        expiresAt,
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
      db.prepare(
        `INSERT INTO email_jobs
          (id, otp_request_id, client_id, recipient_email, sender_name, sender_email, subject, html_body, text_body, status, attempts, max_attempts, next_run_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', 0, ?, ?, ?, ?)`
      ).run(
        jobId,
        requestId,
        client.id,
        normalizedEmail,
        emailPayload.senderName,
        emailPayload.senderEmail,
        emailPayload.subject,
        emailPayload.htmlBody,
        emailPayload.textBody,
        env.workerMaxAttempts,
        now,
        now,
        now
      );

      const day = getUtcDayKey(now);
      if (ipHash) recordRateLimitEvent(db, 'ip_send', ipHash, now);
      recordRateLimitEvent(db, 'email_send', emailHash, now);
      incrementUsageCount(db, day, 'global', 'all', 'otp_email_queued', now);
      incrementUsageCount(db, day, 'client', client.id, 'otp_email_queued', now);

      return {
        success: true,
        requestId,
        expiresIn: config.otpExpirySeconds,
      };
    });

    return tx.immediate();
  }

  function verifyOtp({ client, requestId, code, ip }) {
    const now = nowFn();
    const ipHash = ip ? hashIdentifier(env.otpPepper, 'ip', ip) : null;

    const tx = db.transaction(() => {
      const rateLimit = checkVerifyRateLimit(db, { ipHash, env, now });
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

      const row = db
        .prepare('SELECT * FROM otp_requests WHERE id = ? AND client_id = ?')
        .get(requestId, client.id);

      // Generic error for missing / wrong client to prevent enumeration
      if (!row || row.status === 'superseded' || row.status === 'verified') {
        return {
          ok: false,
          error: httpError(400, 'INVALID_OR_EXPIRED_OTP', 'Invalid or expired verification code'),
        };
      }

      if (now >= row.expires_at) {
        db.prepare(
          `UPDATE otp_requests SET status = 'expired', updated_at = ? WHERE id = ? AND status = 'pending'`
        ).run(now, row.id);
        return {
          ok: false,
          error: httpError(400, 'OTP_EXPIRED', 'Verification code has expired'),
        };
      }

      if (row.status === 'exhausted' || row.attempts >= row.max_attempts) {
        db.prepare(
          `UPDATE otp_requests SET status = 'exhausted', updated_at = ? WHERE id = ? AND status = 'pending'`
        ).run(now, row.id);
        return {
          ok: false,
          error: httpError(429, 'MAX_ATTEMPTS_EXCEEDED', 'Maximum verification attempts exceeded'),
        };
      }

      const candidateHash = hashOtp(env.otpPepper, row.id, code);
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
           WHERE id = ? AND status = 'pending' AND expires_at > ? AND attempts < max_attempts`
        )
        .run(now, now, row.id, now);

      if (consumed.changes !== 1) {
        return {
          ok: false,
          error: httpError(400, 'INVALID_OR_EXPIRED_OTP', 'Invalid or expired verification code'),
        };
      }

      const day = getUtcDayKey(now);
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

  function resendOtp({ client, requestId, ip }) {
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

      const newOtp = generateOtp(config.otpLength);
      const newOtpHash = hashOtp(env.otpPepper, row.id, newOtp);
      const expiresAt = now + config.otpExpirySeconds * 1000;

      db.prepare(
        `UPDATE otp_requests
         SET otp_hash = ?,
             otp_length = ?,
             attempts = 0,
             max_attempts = ?,
             resend_count = resend_count + 1,
             status = 'pending',
             expires_at = ?,
             last_sent_at = ?,
             updated_at = ?
         WHERE id = ?`
      ).run(
        newOtpHash,
        config.otpLength,
        config.maxVerifyAttempts,
        expiresAt,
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
      db.prepare(
        `INSERT INTO email_jobs
          (id, otp_request_id, client_id, recipient_email, sender_name, sender_email, subject, html_body, text_body, status, attempts, max_attempts, next_run_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', 0, ?, ?, ?, ?)`
      ).run(
        jobId,
        row.id,
        client.id,
        row.email,
        emailPayload.senderName,
        emailPayload.senderEmail,
        emailPayload.subject,
        emailPayload.htmlBody,
        emailPayload.textBody,
        env.workerMaxAttempts,
        now,
        now,
        now
      );

      const day = getUtcDayKey(now);
      if (ipHash) recordRateLimitEvent(db, 'ip_send', ipHash, now);
      recordRateLimitEvent(db, 'email_send', row.email_hash, now);
      incrementUsageCount(db, day, 'global', 'all', 'otp_email_queued', now);
      incrementUsageCount(db, day, 'client', client.id, 'otp_email_queued', now);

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
