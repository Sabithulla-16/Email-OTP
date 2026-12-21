import { incrementUsageCount, getUtcDayKey } from './rateLimiter.js';

const RETRY_BACKOFF_SECONDS = [15, 60, 180, 600, 1800];

export function computeNextRetryAt(attemptNumber, now = Date.now()) {
  const idx = Math.min(Math.max(0, attemptNumber - 1), RETRY_BACKOFF_SECONDS.length - 1);
  return now + RETRY_BACKOFF_SECONDS[idx] * 1000;
}

export function recoverStuckJobs(db, lockTimeoutMs, now = Date.now()) {
  const cutoff = now - lockTimeoutMs;
  const info = db
    .prepare(
      `UPDATE email_jobs
       SET status = 'retry_scheduled',
           next_run_at = ?,
           locked_at = NULL,
           locked_by = NULL,
           last_error = 'Recovered from stale processing lock',
           updated_at = ?
       WHERE status = 'processing' AND locked_at < ?`
    )
    .run(now, now, cutoff);
  return info.changes;
}

export function claimDueJobs(db, { workerId, batchSize = 10, now = Date.now() }) {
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
           updated_at = ?
       WHERE id = ? AND status IN ('queued', 'retry_scheduled')`
    );

    const claimedIds = [];
    for (const row of candidates) {
      const result = markProcessing.run(now, workerId, now, row.id);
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

function sanitizeErrorMessage(err) {
  const raw = err?.message ? String(err.message) : 'Unknown mail transport error';
  return raw.replace(/[\r\n]+/g, ' ').slice(0, 500);
}

export async function processEmailJob(db, job, mailer, { nowFn = () => Date.now() } = {}) {
  const now = nowFn();
  const day = getUtcDayKey(now);

  try {
    const result = await mailer.sendMail(job);
    const tx = db.transaction(() => {
      db.prepare(
        `UPDATE email_jobs
         SET status = 'accepted_by_local_smtp',
             smtp_message_id = ?,
             smtp_response = ?,
             last_error = NULL,
             locked_at = NULL,
             locked_by = NULL,
             completed_at = ?,
             updated_at = ?
         WHERE id = ?`
      ).run(result.messageId || null, result.response || null, now, now, job.id);

      incrementUsageCount(db, day, 'global', 'all', 'email_accepted_local_smtp', now);
      incrementUsageCount(db, day, 'client', job.client_id, 'email_accepted_local_smtp', now);
    });
    tx();
    return { status: 'accepted_by_local_smtp', messageId: result.messageId };
  } catch (err) {
    const errorMessage = sanitizeErrorMessage(err);
    const exhausted = job.attempts >= job.max_attempts;
    const nextStatus = exhausted ? 'failed' : 'retry_scheduled';
    const nextRunAt = exhausted ? now : computeNextRetryAt(job.attempts, now);

    const tx = db.transaction(() => {
      db.prepare(
        `UPDATE email_jobs
         SET status = ?,
             next_run_at = ?,
             last_error = ?,
             locked_at = NULL,
             locked_by = NULL,
             completed_at = ?,
             updated_at = ?
         WHERE id = ?`
      ).run(nextStatus, nextRunAt, errorMessage, exhausted ? now : null, now, job.id);

      if (exhausted) {
        incrementUsageCount(db, day, 'global', 'all', 'email_failed', now);
        incrementUsageCount(db, day, 'client', job.client_id, 'email_failed', now);
      } else {
        incrementUsageCount(db, day, 'global', 'all', 'email_retried', now);
      }
    });
    tx();
    return { status: nextStatus, error: errorMessage };
  }
}

export async function processQueueBatch(db, mailer, { workerId, batchSize, lockTimeoutMs, nowFn = () => Date.now() }) {
  const now = nowFn();
  const recovered = recoverStuckJobs(db, lockTimeoutMs, now);
  const jobs = claimDueJobs(db, { workerId, batchSize, now });
  const results = [];

  for (const job of jobs) {
    const outcome = await processEmailJob(db, job, mailer, { nowFn });
    results.push({ id: job.id, ...outcome });
  }

  return { recovered, processed: results.length, results };
}
