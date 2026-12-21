import http from 'node:http';
import crypto from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { loadEnv } from '../src/config/env.js';
import { openDatabase } from '../src/db/index.js';
import { runMigrations } from '../src/db/migrate.js';
import { createApp } from '../src/app.js';
import { createMailer } from '../src/services/mailer.js';
import { processQueueBatch } from '../src/services/queueService.js';

// Load test runs strictly in MAIL_TRANSPORT=test mode. Zero real emails are sent.

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
  return Number(sorted[idx].toFixed(2));
}

async function main() {
  const env = loadEnv({
    NODE_ENV: 'test',
    HOST: '127.0.0.1',
    PORT: '0',
    DATABASE_PATH: ':memory:',
    ADMIN_API_KEY: 'adm_load_' + crypto.randomBytes(24).toString('base64url'),
    OTP_PEPPER: 'pep_load_' + crypto.randomBytes(24).toString('base64url'),
    QUEUE_ENCRYPTION_KEY: crypto.randomBytes(32).toString('hex'),
    MAIL_TRANSPORT: 'test',
    DEFAULT_DAILY_QUOTA: '1000',
    RATE_LIMIT_IP_PER_MINUTE: '1000',
    RATE_LIMIT_IP_PER_HOUR: '5000',
    RATE_LIMIT_IP_PER_DAY: '5000',
    RATE_LIMIT_EMAIL_PER_HOUR: '10',
    RATE_LIMIT_EMAIL_PER_DAY: '20',
    LOG_LEVEL: 'error',
  });

  const db = openDatabase(':memory:');
  runMigrations(db);
  const mailer = createMailer(env);
  const silentLogger = { error() {}, warn() {}, info() {}, debug() {} };
  const { app } = createApp({ db, env, logger: silentLogger });

  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  const clientRes = await fetch(`${baseUrl}/api/v1/admin/clients`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Admin-Key': env.adminApiKey },
    body: JSON.stringify({ name: 'LoadTest Client' }),
  });
  const { apiKey } = await clientRes.json();

  // 1. Short burst test (25 concurrent OTP requests)
  const burstLatencies = [];
  const burstStart = performance.now();
  const burstResults = await Promise.all(
    Array.from({ length: 25 }, async (_, i) => {
      const t0 = performance.now();
      const res = await fetch(`${baseUrl}/api/v1/otp/send`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey },
        body: JSON.stringify({ email: `burst-${i}@example.com`, purpose: 'login' }),
      });
      burstLatencies.push(performance.now() - t0);
      return res.status;
    })
  );
  const burstElapsedMs = performance.now() - burstStart;
  burstLatencies.sort((a, b) => a - b);

  // 2. Full 500-email daily target simulation (sequential + small concurrency, test mode)
  const totalTarget = 500;
  const remaining = totalTarget - 25;
  const dailyLatencies = [];
  const dailyStart = performance.now();
  let accepted202 = burstResults.filter((s) => s === 202).length;
  let errors = burstResults.filter((s) => s !== 202).length;

  for (let i = 0; i < remaining; i++) {
    const t0 = performance.now();
    const res = await fetch(`${baseUrl}/api/v1/otp/send`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey },
      body: JSON.stringify({ email: `daily-${i}@example.com`, purpose: 'signup' }),
    });
    dailyLatencies.push(performance.now() - t0);
    if (res.status === 202) accepted202++;
    else errors++;
  }
  const dailyElapsedMs = performance.now() - dailyStart;
  dailyLatencies.sort((a, b) => a - b);

  // Drain entire SQLite email queue in batches (simulating worker)
  const workerStart = performance.now();
  let processedTotal = 0;
  while (true) {
    const batch = await processQueueBatch(db, mailer, {
      workerId: 'load-worker',
      batchSize: 50,
      lockTimeoutMs: 60000,
      env,
    });
    processedTotal += batch.processed;
    if (batch.processed === 0) break;
  }
  const workerElapsedMs = performance.now() - workerStart;
  const mem = process.memoryUsage();

  console.log(
    JSON.stringify(
      {
        mode: 'MAIL_TRANSPORT=test (no real emails sent)',
        totalRequested: totalTarget,
        accepted202,
        errors,
        burst25: {
          elapsedMs: Number(burstElapsedMs.toFixed(2)),
          p50Ms: percentile(burstLatencies, 50),
          p95Ms: percentile(burstLatencies, 95),
          p99Ms: percentile(burstLatencies, 99),
        },
        sequential475: {
          elapsedMs: Number(dailyElapsedMs.toFixed(2)),
          p50Ms: percentile(dailyLatencies, 50),
          p95Ms: percentile(dailyLatencies, 95),
          p99Ms: percentile(dailyLatencies, 99),
        },
        queueDrain: {
          processedJobs: processedTotal,
          elapsedMs: Number(workerElapsedMs.toFixed(2)),
        },
        memoryMB: {
          rss: Number((mem.rss / 1024 / 1024).toFixed(2)),
          heapUsed: Number((mem.heapUsed / 1024 / 1024).toFixed(2)),
        },
      },
      null,
      2
    )
  );

  await new Promise((resolve) => server.close(resolve));
  mailer.close();
  db.close();

  if (accepted202 !== totalTarget || processedTotal !== totalTarget || errors > 0) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
