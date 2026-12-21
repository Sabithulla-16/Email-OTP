import { incrementUsageCount, getUtcDayKey } from './rateLimiter.js';
import { createQueueCipher } from './crypto.js';

const DEFAULT_BASE_DELAY_MS = 15000;
const DEFAULT_MAX_DELAY_MS = 1800000;

export function computeNextRetryAt(
  attemptNumber,
  now = Date.now(),
  {
    baseDelayMs = DEFAULT_BASE_DELAY_MS,
    maxDelayMs = DEFAULT_MAX_DELAY_MS,
    jitterRatio = 0.2,
    randomFn = Math.random,
  } = {}
) {
  const exp = Math.max(0, attemptNumber - 1);
  const rawDelay = Math.min(baseDelayMs * 2 ** exp, maxDelayMs);
  const jitterFactor = jitterRatio > 0 ? 1 + (randomFn() * 2 - 1) * jitterRatio : 1;
  const finalDelay = Math.max(1000, Math.round(rawDelay * jitterFactor));
  return now + finalDelay;
}

export function classifySmtpError(err) {
  if (!err) {
    return { category: 'unknown', permanent: false };
  }

  if (err.code === 'DECRYPTION_ERROR') {
    return { category: 'decryption', permanent: true };
  }

  const code = String(err.code || '').toUpperCase();
  const responseCode = Number(err.responseCode);
  const message = String(err.message || '').toLowerCase();

  if (code === 'EAUTH' || [530, 534, 535].includes(responseCode)) {
    return { category: 'auth', permanent: true };
  }

  if (Number.isInteger(responseCode) && responseCode >= 500 && responseCode < 600) {
    return { category: 'perm_reject', permanent: true };
  }

  if (Number.isInteger(responseCode) && responseCode >= 400 && responseCode < 500) {
    return { category: 'temp_reject', permanent: false };
  }

  if (
    code === 'ETIMEDOUT' ||
    code === 'ESOCKET' ||
    message.includes('timeout') ||
    message.includes('timed out')
  ) {
    return { category: 'timeout', permanent: false };
  }

  if (
    [
      'ECONNREFUSED',
      'ECONNRESET',
      'EHOSTUNREACH',
      'ENETUNREACH',
      'EAI_AGAIN',
      'ENOTFOUND',
      'EPIPE',
      'ECONNECTION',
    ].includes(code) ||
    message.includes('connection refused') ||
    message.includes('connection reset') ||
    message.includes('socket hang up')
  ) {
    return { category: 'connection', permanent: false };
  }

  return { category: 'unknown', permanent: false };
}

export function sanitizeErrorMessage(err) {
  const raw = err?.message ? String(err.message) : 'Unknown mail transport error';
  return raw
    .replace(/Bearer\s+[A-Za-z0-9._~+/-]+=*/gi, 'Bearer [REDACTED]')
    .replace(/vlt_[A-Za-z0-9_-]+/g, 'vlt_[REDACTED]')
    .replace(/[\r\n]+/g, ' ')
    .slice(0, 500);
}

export function recoverStuckJobs(db, lockTimeoutMs, now = Date.now()) {
  const staleCutoff = now - lockTimeoutMs;
  const info = db
    .prepare(
      `UPDATE email_jobs
       SET status = 'retry_scheduled',
           next_run_at = ?,
           locked_at = NULL,
           locked_by = NULL,
           lease_expires_at = NULL,
           last_error = 'Recovered from expired worker lease',
           failure_category = 'lease_expired',
           updated_at = ?
       WHERE status = 'processing'
         AND (
           (lease_expires_at IS NOT NULL AND lease_expires_at < ?)
           OR (lease_expires_at IS NULL AND locked_at < ?)
         )`
    )
    .run(now, now, now, staleCutoff);
  return info.changes;
}

export function renewJobLease(db, { jobId, workerId, lockTimeoutMs, now = Date.now() }) {
  const nextLease = now + lockTimeoutMs;
  const info = db
    .prepare(
      `UPDATE email_jobs
       SET lease_expires_at = ?,
           updated_at = ?
       WHERE id = ? AND status = 'processing' AND locked_by = ?`
    )
    .run(nextLease, now, jobId, workerId);
  return info.changes === 1;
}

export function releaseClaimedJobs(db, { workerId, jobIds, now = Date.now() }) {
  if (!jobIds || jobIds.length === 0) return 0;
  const placeholders = jobIds.map(() => '?').join(',');
  const info = db
    .prepare(
      `UPDATE email_jobs
       SET status = 'queued',
           locked_at = NULL,
           locked_by = NULL,
           lease_expires_at = NULL,
           updated_at = ?
       WHERE id IN (${placeholders})
         AND status = 'processing'
         AND locked_by = ?`
    )
    .run(now, ...jobIds, workerId);
  return info.changes;
}

export function claimDueJobs(db, { workerId, batchSize = 10, lockTimeoutMs = 60000, now = Date.now() }) {
  const leaseExpiresAt = now + lockTimeoutMs;

  const claim = db.transaction(() => {
    const candidates = db
      .prepare(
        `SELECT id FROM email_jobs
         WHERE status IN ('queued', 'retry_scheduled') AND next_run_at <= ?
         ORDER BY next_run_at ASC, created_at ASC
         LIMIT ?`
      )
      .all(now, batchSize);

    if (candidates.length === 0) return [];

    const markProcessing = db.prepare(
      `UPDATE email_jobs
       SET status = 'processing',
           attempts = attempts + 1,
           locked_at = ?,
           locked_by = ?,
           lease_expires_at = ?,
           updated_at = ?
       WHERE id = ? AND status IN ('queued', 'retry_scheduled')`
    );

    const claimedIds = [];
    for (const row of candidates) {
      const result = markProcessing.run(now, workerId, leaseExpiresAt, now, row.id);
      if (result.changes === 1) {
        claimedIds.push(row.id);
      }
    }

    if (claimedIds.length === 0) return [];

    const placeholders = claimedIds.map(() => '?').join(',');
    return db.prepare(`SELECT * FROM email_jobs WHERE id IN (${placeholders})`).all(...claimedIds);
  });

  return claim.immediate();
}

export function upsertWorkerHeartbeat(
  db,
  { workerId, startedAt, status = 'running', processedDelta = 0, failedDelta = 0, lastError = null, now = Date.now() }
) {
  db.prepare(
    `INSERT INTO worker_heartbeats
      (worker_id, started_at, last_heartbeat_at, processed_count, failed_count, status, last_error)
     VALUES (?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(worker_id) DO UPDATE SET
       last_heartbeat_at = excluded.last_heartbeat_at,
       processed_count = worker_heartbeats.processed_count + excluded.processed_count,
       failed_count = worker_heartbeats.failed_count + excluded.failed_count,
       status = excluded.status,
       last_error = excluded.last_error`
  ).run(workerId, startedAt, now, processedDelta, failedDelta, status, lastError);
}

function decryptJobPayload(job, queueCipher) {
  if (job.payload_enc_version !== null && job.payload_enc_version !== undefined) {
    if (!queueCipher) {
      const err = new Error('Queue encryption key is not configured for encrypted job payload');
      err.code = 'DECRYPTION_ERROR';
      throw err;
    }
    try {
      const gen = job.otp_generation || 1;
      const htmlBody = job.html_body_enc
        ? queueCipher.decrypt(
            job.html_body_enc,
            job.payload_enc_version,
            `${job.id}:${job.otp_request_id}:v${gen}:html`
          )
        : '';
      const textBody = job.text_body_enc
        ? queueCipher.decrypt(
            job.text_body_enc,
            job.payload_enc_version,
            `${job.id}:${job.otp_request_id}:v${gen}:text`
          )
        : '';
      return { htmlBody, textBody };
    } catch {
      const err = new Error('Failed to decrypt queued email payload');
      err.code = 'DECRYPTION_ERROR';
      throw err;
    }
  }

  // Backward compatibility for legacy unencrypted jobs created before migration 002
  return {
    htmlBody: job.html_body || '',
    textBody: job.text_body || '',
  };
}

function markJobSupersededIfOwned(db, { job, workerId, reason, now }) {
  const tx = db.transaction(() => {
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
             locked_at = NULL,
             locked_by = NULL,
             lease_expires_at = NULL,
             completed_at = ?,
             updated_at = ?
         WHERE id = ? AND status = 'processing' AND locked_by = ?`
      )
      .run(now, reason, now, now, job.id, workerId);

    if (info.changes === 1) {
      const day = getUtcDayKey(now);
      incrementUsageCount(db, day, 'global', 'all', 'email_superseded', now);
      return true;
    }
    return false;
  });
  return tx.immediate();
}

export async function processEmailJob(
  db,
  job,
  mailer,
  {
    workerId = job.locked_by || 'default-worker',
    lockTimeoutMs = 60000,
    leaseRenewIntervalMs = 0,
    env = null,
    queueCipher = env ? createQueueCipher(env) : null,
    nowFn = () => Date.now(),
    logger = null,
    retryOptions = {},
  } = {}
) {
  const startTime = nowFn();
  const day = getUtcDayKey(startTime);

  // 1. Pre-flight ownership and OTP generation validity check inside a transaction
  const preCheck = db.transaction(() => {
    const currentJob = db
      .prepare('SELECT id, status, locked_by, otp_request_id, otp_generation FROM email_jobs WHERE id = ?')
      .get(job.id);

    if (!currentJob || currentJob.status !== 'processing' || currentJob.locked_by !== workerId) {
      return { ok: false, status: 'lease_lost' };
    }

    const otpReq = db
      .prepare(
        `SELECT id, status, generation, max_queue_expires_at, expires_at, otp_expiry_seconds
         FROM otp_requests WHERE id = ?`
      )
      .get(job.otp_request_id);

    if (!otpReq) {
      return { ok: false, status: 'superseded', reason: 'Associated OTP request no longer exists' };
    }

    if (otpReq.status !== 'pending') {
      return { ok: false, status: 'superseded', reason: `Associated OTP request is ${otpReq.status}` };
    }

    const jobGen = job.otp_generation || 1;
    const reqGen = otpReq.generation || 1;
    if (jobGen !== reqGen) {
      return { ok: false, status: 'superseded', reason: `Superseded by newer OTP generation (${reqGen})` };
    }

    const queueCeiling = otpReq.max_queue_expires_at || otpReq.expires_at;
    if (startTime >= queueCeiling) {
      db.prepare(
        `UPDATE otp_requests SET status = 'expired', updated_at = ?
         WHERE id = ? AND status = 'pending' AND generation = ?`
      ).run(startTime, otpReq.id, reqGen);
      return { ok: false, status: 'superseded', reason: 'OTP exceeded maximum queue age before SMTP submission' };
    }

    // Renew lease right before decrypting / submitting to SMTP
    const nextLease = startTime + lockTimeoutMs;
    db.prepare(
      `UPDATE email_jobs SET lease_expires_at = ?, updated_at = ?
       WHERE id = ? AND status = 'processing' AND locked_by = ?`
    ).run(nextLease, startTime, job.id, workerId);

    return { ok: true, otpReq };
  }).immediate();

  if (!preCheck.ok) {
    if (preCheck.status === 'superseded') {
      const updated = markJobSupersededIfOwned(db, {
        job,
        workerId,
        reason: preCheck.reason,
        now: startTime,
      });
      return { status: updated ? 'superseded' : 'lease_lost', reason: preCheck.reason };
    }
    return { status: 'lease_lost' };
  }

  // 2. Decrypt email payload just-in-time in memory
  let decryptedPayload;
  try {
    decryptedPayload = decryptJobPayload(job, queueCipher);
  } catch (err) {
    const errorMessage = sanitizeErrorMessage(err);
    const now = nowFn();
    const tx = db.transaction(() => {
      const info = db
        .prepare(
          `UPDATE email_jobs
           SET status = 'failed',
               failure_category = 'decryption',
               last_error = ?,
               html_body = '',
               text_body = '',
               html_body_enc = NULL,
               text_body_enc = NULL,
               payload_cleared_at = ?,
               locked_at = NULL,
               locked_by = NULL,
               lease_expires_at = NULL,
               completed_at = ?,
               updated_at = ?
           WHERE id = ? AND status = 'processing' AND locked_by = ?`
        )
        .run(errorMessage, now, now, now, job.id, workerId);

      if (info.changes === 1) {
        incrementUsageCount(db, day, 'global', 'all', 'email_failed', now);
        incrementUsageCount(db, day, 'client', job.client_id, 'email_failed', now);
        incrementUsageCount(db, day, 'global', 'all', 'email_failed_permanent', now);
      }
      return info.changes === 1;
    });
    const owned = tx.immediate();
    if (logger) {
      logger.error('email_job_decrypt_failed', {
        jobId: job.id,
        otpRequestId: job.otp_request_id,
        correlationId: job.correlation_id || null,
        workerId,
        errorMessage,
      });
    }
    return { status: owned ? 'failed' : 'lease_lost', failureCategory: 'decryption', error: errorMessage };
  }

  const jobForMailer = {
    ...job,
    html_body: decryptedPayload.htmlBody,
    text_body: decryptedPayload.textBody,
  };

  // 3. Optional periodic lease renewal during SMTP submission
  let renewTimer = null;
  if (leaseRenewIntervalMs > 0) {
    renewTimer = setInterval(() => {
      try {
        renewJobLease(db, { jobId: job.id, workerId, lockTimeoutMs, now: nowFn() });
      } catch {
        // Best-effort heartbeat; completion update still checks ownership conditionally
      }
    }, leaseRenewIntervalMs);
    if (typeof renewTimer.unref === 'function') {
      renewTimer.unref();
    }
  }

  let smtpResult;
  try {
    smtpResult = await mailer.sendMail(jobForMailer);
  } catch (err) {
    if (renewTimer) clearInterval(renewTimer);
    const now = nowFn();
    const { category, permanent } = classifySmtpError(err);
    const errorMessage = sanitizeErrorMessage(err);
    const exhausted = permanent || job.attempts >= job.max_attempts;
    const nextStatus = exhausted ? 'failed' : 'retry_scheduled';
    const nextRunAt = exhausted
      ? now
      : computeNextRetryAt(job.attempts, now, {
          baseDelayMs: env?.workerRetryBaseDelayMs ?? DEFAULT_BASE_DELAY_MS,
          maxDelayMs: env?.workerRetryMaxDelayMs ?? DEFAULT_MAX_DELAY_MS,
          ...retryOptions,
        });
    const processingMs = Math.max(0, now - startTime);

    const tx = db.transaction(() => {
      const info = db
        .prepare(
          `UPDATE email_jobs
           SET status = ?,
               next_run_at = ?,
               failure_category = ?,
               last_error = ?,
               processing_ms = ?,
               html_body = CASE WHEN ? = 1 THEN '' ELSE html_body END,
               text_body = CASE WHEN ? = 1 THEN '' ELSE text_body END,
               html_body_enc = CASE WHEN ? = 1 THEN NULL ELSE html_body_enc END,
               text_body_enc = CASE WHEN ? = 1 THEN NULL ELSE text_body_enc END,
               payload_cleared_at = CASE WHEN ? = 1 THEN ? ELSE payload_cleared_at END,
               locked_at = NULL,
               locked_by = NULL,
               lease_expires_at = NULL,
               completed_at = ?,
               updated_at = ?
           WHERE id = ? AND status = 'processing' AND locked_by = ?`
        )
        .run(
          nextStatus,
          nextRunAt,
          category,
          errorMessage,
          processingMs,
          exhausted ? 1 : 0,
          exhausted ? 1 : 0,
          exhausted ? 1 : 0,
          exhausted ? 1 : 0,
          exhausted ? 1 : 0,
          now,
          exhausted ? now : null,
          now,
          job.id,
          workerId
        );

      if (info.changes === 1) {
        if (exhausted) {
          incrementUsageCount(db, day, 'global', 'all', 'email_failed', now);
          incrementUsageCount(db, day, 'client', job.client_id, 'email_failed', now);
          if (permanent) {
            incrementUsageCount(db, day, 'global', 'all', 'email_failed_permanent', now);
          }
        } else {
          incrementUsageCount(db, day, 'global', 'all', 'email_retried', now);
        }
      }
      return info.changes === 1;
    });

    const owned = tx.immediate();
    if (logger) {
      logger.warn('email_job_delivery_failed', {
        jobId: job.id,
        otpRequestId: job.otp_request_id,
        correlationId: job.correlation_id || null,
        workerId,
        status: owned ? nextStatus : 'lease_lost',
        failureCategory: category,
        permanent,
        attempt: job.attempts,
        errorMessage,
      });
    }
    return {
      status: owned ? nextStatus : 'lease_lost',
      failureCategory: category,
      permanent,
      error: errorMessage,
    };
  } finally {
    if (renewTimer) clearInterval(renewTimer);
  }

  // 4. SMTP accepted the message — record completion and activate OTP atomically (if still latest generation).
  // Note: If the DB write fails here after SMTP acceptance, duplicate delivery is possible on recovery (at-least-once).
  const acceptedAt = nowFn();
  const queueWaitMs = Math.max(0, startTime - (job.created_at || startTime));
  const processingMs = Math.max(0, acceptedAt - startTime);

  try {
    const outcome = db.transaction(() => {
      const updatedJob = db
        .prepare(
          `UPDATE email_jobs
           SET status = 'accepted_by_local_smtp',
               smtp_message_id = ?,
               smtp_response = ?,
               failure_category = NULL,
               last_error = NULL,
               html_body = '',
               text_body = '',
               html_body_enc = NULL,
               text_body_enc = NULL,
               payload_cleared_at = ?,
               queue_wait_ms = ?,
               processing_ms = ?,
               locked_at = NULL,
               locked_by = NULL,
               lease_expires_at = NULL,
               completed_at = ?,
               updated_at = ?
           WHERE id = ? AND status = 'processing' AND locked_by = ?`
        )
        .run(
          smtpResult.messageId || null,
          smtpResult.response || null,
          acceptedAt,
          queueWaitMs,
          processingMs,
          acceptedAt,
          acceptedAt,
          job.id,
          workerId
        );

      if (updatedJob.changes !== 1) {
        return { leaseLost: true, otpActivated: false };
      }

      // Activate OTP only if this job still corresponds to the active, pending generation.
      // If a resend occurred while SMTP submission was in-flight, the newer OTP stays untouched.
      const otpRow = db
        .prepare(
          `SELECT otp_expiry_seconds, max_queue_expires_at, expires_at
           FROM otp_requests WHERE id = ?`
        )
        .get(job.otp_request_id);

      let otpActivated = false;
      if (otpRow) {
        const ceiling = otpRow.max_queue_expires_at || otpRow.expires_at;
        const expirySeconds = otpRow.otp_expiry_seconds || 300;
        const activatedExpiresAt = Math.min(acceptedAt + expirySeconds * 1000, ceiling);
        const activateInfo = db
          .prepare(
            `UPDATE otp_requests
             SET activated_at = ?,
                 expires_at = ?,
                 updated_at = ?
             WHERE id = ?
               AND status = 'pending'
               AND generation = ?
               AND activated_at IS NULL`
          )
          .run(acceptedAt, activatedExpiresAt, acceptedAt, job.otp_request_id, job.otp_generation || 1);
        otpActivated = activateInfo.changes === 1;
      }

      incrementUsageCount(db, day, 'global', 'all', 'email_accepted_local_smtp', acceptedAt);
      incrementUsageCount(db, day, 'client', job.client_id, 'email_accepted_local_smtp', acceptedAt);
      return { leaseLost: false, otpActivated };
    }).immediate();

    if (outcome.leaseLost) {
      if (logger) {
        logger.warn('email_job_lease_lost_after_smtp', {
          jobId: job.id,
          otpRequestId: job.otp_request_id,
          correlationId: job.correlation_id || null,
          workerId,
          smtpMessageId: smtpResult.messageId || null,
        });
      }
      return { status: 'lease_lost', messageId: smtpResult.messageId };
    }

    return {
      status: 'accepted_by_local_smtp',
      messageId: smtpResult.messageId,
      otpActivated: outcome.otpActivated,
    };
  } catch (dbErr) {
    if (logger) {
      logger.error('smtp_accepted_db_commit_failed', {
        jobId: job.id,
        otpRequestId: job.otp_request_id,
        correlationId: job.correlation_id || null,
        workerId,
        smtpMessageId: smtpResult.messageId || null,
        errorMessage: sanitizeErrorMessage(dbErr),
      });
    }
    throw dbErr;
  }
}

export async function processQueueBatch(
  db,
  mailer,
  {
    workerId,
    batchSize,
    lockTimeoutMs,
    leaseRenewIntervalMs = 0,
    env = null,
    queueCipher = env ? createQueueCipher(env) : null,
    nowFn = () => Date.now(),
    logger = null,
    shouldStopFn = () => false,
    retryOptions = {},
  }
) {
  const now = nowFn();
  const recovered = recoverStuckJobs(db, lockTimeoutMs, now);
  const jobs = claimDueJobs(db, { workerId, batchSize, lockTimeoutMs, now });
  const results = [];

  for (let i = 0; i < jobs.length; i++) {
    if (shouldStopFn()) {
      const remainingIds = jobs.slice(i).map((j) => j.id);
      releaseClaimedJobs(db, { workerId, jobIds: remainingIds, now: nowFn() });
      break;
    }
    const job = jobs[i];
    try {
      const outcome = await processEmailJob(db, job, mailer, {
        workerId,
        lockTimeoutMs,
        leaseRenewIntervalMs,
        env,
        queueCipher,
        nowFn,
        logger,
        retryOptions,
      });
      results.push({ id: job.id, ...outcome });
    } catch (err) {
      results.push({ id: job.id, status: 'db_error_after_smtp', error: sanitizeErrorMessage(err) });
    }
  }

  return { recovered, processed: results.length, results };
}
