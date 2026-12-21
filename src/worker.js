import os from 'node:os';
import crypto from 'node:crypto';
import { loadEnv } from './config/env.js';
import { openDatabase } from './db/index.js';
import { runMigrations } from './db/migrate.js';
import { createMailer } from './services/mailer.js';
import { createQueueCipher } from './services/crypto.js';
import { processQueueBatch, upsertWorkerHeartbeat } from './services/queueService.js';
import { createLogger } from './middleware/requestContext.js';

const once = process.argv.includes('--once');
const env = loadEnv();
const logger = createLogger(env.logLevel);
const db = openDatabase(env.databasePath);
runMigrations(db);

const mailer = createMailer(env);
const queueCipher = createQueueCipher(env);
const workerId = `${os.hostname()}-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
const startedAt = Date.now();
let stopping = false;

async function runCycle() {
  const outcome = await processQueueBatch(db, mailer, {
    workerId,
    batchSize: env.workerBatchSize,
    lockTimeoutMs: env.workerLockTimeoutMs,
    leaseRenewIntervalMs: env.workerLeaseRenewIntervalMs,
    env,
    queueCipher,
    logger,
    shouldStopFn: () => stopping,
  });

  const acceptedCount = outcome.results.filter((r) => r.status === 'accepted_by_local_smtp').length;
  const retriedCount = outcome.results.filter((r) => r.status === 'retry_scheduled').length;
  const failedCount = outcome.results.filter((r) => r.status === 'failed').length;
  const supersededCount = outcome.results.filter((r) => r.status === 'superseded').length;

  upsertWorkerHeartbeat(db, {
    workerId,
    startedAt,
    status: stopping ? 'stopping' : 'running',
    processedDelta: outcome.processed,
    failedDelta: failedCount,
    now: Date.now(),
  });

  if (outcome.recovered > 0 || outcome.processed > 0) {
    logger.info('worker_batch_completed', {
      workerId,
      recovered: outcome.recovered,
      processed: outcome.processed,
      accepted: acceptedCount,
      retried: retriedCount,
      failed: failedCount,
      superseded: supersededCount,
    });
  }
}

async function main() {
  upsertWorkerHeartbeat(db, {
    workerId,
    startedAt,
    status: 'running',
    now: startedAt,
  });

  logger.info('valtry_worker_started', {
    workerId,
    mode: once ? 'once' : 'daemon',
    mailTransport: env.mailTransport,
    pollIntervalMs: env.workerPollIntervalMs,
    batchSize: env.workerBatchSize,
    lockTimeoutMs: env.workerLockTimeoutMs,
    leaseRenewIntervalMs: env.workerLeaseRenewIntervalMs,
    smtpTimeoutMs: env.smtpTimeoutMs,
    queueEncryptionVersion: queueCipher.activeVersion,
    queueEncryptionExplicit: env.queueEncryptionKeyExplicit,
  });

  if (once) {
    await runCycle();
    upsertWorkerHeartbeat(db, { workerId, startedAt, status: 'stopped', now: Date.now() });
    mailer.close();
    db.close();
    return;
  }

  while (!stopping) {
    try {
      await runCycle();
    } catch (err) {
      const msg = err?.message || 'Unknown error';
      logger.error('worker_cycle_error', { workerId, errorMessage: msg });
      try {
        upsertWorkerHeartbeat(db, { workerId, startedAt, status: 'error', lastError: msg, now: Date.now() });
      } catch {
        // Ignore heartbeat error during transient DB failure
      }
    }
    if (!stopping) {
      await new Promise((resolve) => setTimeout(resolve, env.workerPollIntervalMs));
    }
  }

  try {
    upsertWorkerHeartbeat(db, { workerId, startedAt, status: 'stopped', now: Date.now() });
  } catch {
    // Ignore close-time heartbeat error
  }
  mailer.close();
  db.close();
  logger.info('valtry_worker_stopped', { workerId });
}

function shutdown(signal) {
  logger.info('valtry_worker_shutting_down', { workerId, signal });
  stopping = true;
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('unhandledRejection', (err) => {
  logger.error('valtry_worker_unhandled_rejection', {
    workerId,
    errorMessage: err?.message || String(err),
  });
});

main().catch((err) => {
  logger.error('valtry_worker_fatal', { workerId, errorMessage: err?.message || 'Fatal error' });
  try {
    db.close();
  } catch {
    // ignore
  }
  process.exit(1);
});
