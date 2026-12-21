import os from 'node:os';
import { loadEnv } from './config/env.js';
import { openDatabase } from './db/index.js';
import { runMigrations } from './db/migrate.js';
import { createMailer } from './services/mailer.js';
import { processQueueBatch } from './services/queueService.js';
import { createLogger } from './middleware/requestContext.js';

const once = process.argv.includes('--once');
const env = loadEnv();
const logger = createLogger(env.logLevel);
const db = openDatabase(env.databasePath);
runMigrations(db);

const mailer = createMailer(env);
const workerId = `${os.hostname()}-${process.pid}`;
let stopping = false;

async function runCycle() {
  const outcome = await processQueueBatch(db, mailer, {
    workerId,
    batchSize: env.workerBatchSize,
    lockTimeoutMs: env.workerLockTimeoutMs,
  });

  if (outcome.recovered > 0 || outcome.processed > 0) {
    logger.info('worker_batch_completed', {
      workerId,
      recovered: outcome.recovered,
      processed: outcome.processed,
      accepted: outcome.results.filter((r) => r.status === 'accepted_by_local_smtp').length,
      retried: outcome.results.filter((r) => r.status === 'retry_scheduled').length,
      failed: outcome.results.filter((r) => r.status === 'failed').length,
    });
  }
}

async function main() {
  logger.info('valtry_worker_started', {
    workerId,
    mode: once ? 'once' : 'daemon',
    mailTransport: env.mailTransport,
    pollIntervalMs: env.workerPollIntervalMs,
  });

  if (once) {
    await runCycle();
    mailer.close();
    db.close();
    return;
  }

  while (!stopping) {
    try {
      await runCycle();
    } catch (err) {
      logger.error('worker_cycle_error', { errorMessage: err?.message || 'Unknown error' });
    }
    if (!stopping) {
      await new Promise((resolve) => setTimeout(resolve, env.workerPollIntervalMs));
    }
  }

  mailer.close();
  db.close();
  logger.info('valtry_worker_stopped', { workerId });
}

function shutdown(signal) {
  logger.info('valtry_worker_shutting_down', { signal });
  stopping = true;
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));

main().catch((err) => {
  logger.error('valtry_worker_fatal', { errorMessage: err?.message || 'Fatal error' });
  process.exit(1);
});
