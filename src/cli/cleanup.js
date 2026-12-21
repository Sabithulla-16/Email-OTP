import { loadEnv } from '../config/env.js';
import { checkDatabaseIntegrity, openDatabase } from '../db/index.js';
import { runMigrations } from '../db/migrate.js';

const DAY_MS = 24 * 60 * 60 * 1000;

export function runRetentionCleanup(db, env, now = Date.now()) {
  const otpCutoff = now - env.retentionOtpDays * DAY_MS;
  const jobsCutoff = now - env.retentionEmailJobsDays * DAY_MS;
  const auditCutoff = now - env.retentionAuditDays * DAY_MS;
  const rateLimitCutoff = now - env.retentionRateLimitDays * DAY_MS;
  const adminWindowCutoff = now - (env.adminFailureWindowSeconds || 900) * 1000;

  const tx = db.transaction(() => {
    const expiredMarked = db
      .prepare(
        `UPDATE otp_requests SET status = 'expired', updated_at = ?
         WHERE status = 'pending' AND expires_at <= ?`
      )
      .run(now, now).changes;

    const deletedJobs = db
      .prepare(
        `DELETE FROM email_jobs
         WHERE status IN ('accepted_by_local_smtp', 'failed', 'superseded') AND updated_at < ?`
      )
      .run(jobsCutoff).changes;

    const deletedOtps = db
      .prepare(
        `DELETE FROM otp_requests
         WHERE (status IN ('verified', 'exhausted', 'superseded') AND updated_at < ?)
            OR (status = 'expired' AND expires_at < ?)`
      )
      .run(otpCutoff, otpCutoff).changes;

    const deletedRateLimits = db
      .prepare('DELETE FROM rate_limit_events WHERE created_at < ?')
      .run(rateLimitCutoff).changes;

    const deletedAudits = db
      .prepare('DELETE FROM audit_events WHERE created_at < ?')
      .run(auditCutoff).changes;

    // Only delete expired admin auth failures (never active lockouts)
    const deletedAdminAuthFailures = db
      .prepare(
        `DELETE FROM admin_auth_failures
         WHERE (locked_until IS NULL OR locked_until < ?)
           AND last_failed_at < ?`
      )
      .run(now, adminWindowCutoff).changes;

    const deletedStaleWorkers = db
      .prepare(
        `DELETE FROM worker_heartbeats
         WHERE status IN ('stopped', 'error') AND last_heartbeat_at < ?`
      )
      .run(jobsCutoff).changes;

    return {
      expiredMarked,
      deletedJobs,
      deletedOtps,
      deletedRateLimits,
      deletedAudits,
      deletedAdminAuthFailures,
      deletedStaleWorkers,
    };
  });

  return tx();
}

const isMain = process.argv[1] && process.argv[1].endsWith('cleanup.js');
if (isMain) {
  const env = loadEnv();
  const db = openDatabase(env.databasePath);
  runMigrations(db);
  const summary = runRetentionCleanup(db, env);
  const integrity = process.argv.includes('--integrity-check') ? checkDatabaseIntegrity(db) : null;
  console.log(JSON.stringify({ success: true, ...summary, ...(integrity ? { integrity } : {}) }));
  db.close();
}
