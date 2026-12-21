import { describe, it, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import Database from 'better-sqlite3';
import { loadEnv } from '../src/config/env.js';
import { checkDatabaseIntegrity, openDatabase } from '../src/db/index.js';
import { runMigrations } from '../src/db/migrate.js';
import { createApp } from '../src/app.js';
import { createMailer } from '../src/services/mailer.js';
import { createQueueCipher } from '../src/services/crypto.js';
import {
  claimDueJobs,
  classifySmtpError,
  computeNextRetryAt,
  processEmailJob,
  processQueueBatch,
  recoverStuckJobs,
  renewJobLease,
} from '../src/services/queueService.js';
import { runRetentionCleanup } from '../src/cli/cleanup.js';
import { redactSensitive } from '../src/middleware/requestContext.js';

function createTestEnv(overrides = {}) {
  return loadEnv({
    NODE_ENV: 'test',
    HOST: '127.0.0.1',
    PORT: '0',
    DATABASE_PATH: ':memory:',
    ADMIN_API_KEY: 'adm_test_' + crypto.randomBytes(24).toString('base64url'),
    OTP_PEPPER: 'pep_test_' + crypto.randomBytes(24).toString('base64url'),
    QUEUE_ENCRYPTION_KEY: crypto.randomBytes(32).toString('hex'),
    MAIL_TRANSPORT: 'test',
    DEFAULT_DAILY_QUOTA: '500',
    RATE_LIMIT_IP_PER_MINUTE: '50',
    RATE_LIMIT_IP_PER_HOUR: '200',
    RATE_LIMIT_IP_PER_DAY: '500',
    RATE_LIMIT_EMAIL_PER_HOUR: '10',
    RATE_LIMIT_EMAIL_PER_DAY: '20',
    RATE_LIMIT_VERIFY_EMAIL_PER_HOUR: '20',
    WORKER_MAX_ATTEMPTS: '3',
    ADMIN_MAX_FAILED_ATTEMPTS: '3',
    ADMIN_LOCKOUT_SECONDS: '300',
    ADMIN_FAILURE_WINDOW_SECONDS: '300',
    OTP_MAX_QUEUE_AGE_SECONDS: '600',
    LOG_LEVEL: 'error',
    ...overrides,
  });
}

async function startTestServer(envOverrides = {}) {
  const env = createTestEnv(envOverrides);
  const db = openDatabase(':memory:');
  runMigrations(db);
  const queueCipher = createQueueCipher(env);

  let currentTime = Date.UTC(2026, 11, 21, 10, 0, 0);
  const nowFn = () => currentTime;
  const advanceTime = (ms) => {
    currentTime += ms;
  };

  const sentEmails = [];
  const mailer = createMailer(env, {
    testSink: async (job) => {
      sentEmails.push(job);
    },
  });

  const logs = [];
  const captureLogger = {
    error: (msg, meta) => logs.push({ level: 'error', msg, meta }),
    warn: (msg, meta) => logs.push({ level: 'warn', msg, meta }),
    info: (msg, meta) => logs.push({ level: 'info', msg, meta }),
    debug: (msg, meta) => logs.push({ level: 'debug', msg, meta }),
  };

  const { app } = createApp({ db, env, nowFn, logger: captureLogger });
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  async function req(method, urlPath, { body, headers = {} } = {}) {
    const res = await fetch(`${baseUrl}${urlPath}`, {
      method,
      headers: {
        ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
        ...headers,
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const json = await res.json();
    return { status: res.status, headers: res.headers, body: json };
  }

  async function createClient(name = 'PR Test App') {
    const r = await req('POST', '/api/v1/admin/clients', {
      headers: { 'X-Admin-Key': env.adminApiKey },
      body: { name },
    });
    assert.equal(r.status, 201);
    return { client: r.body.client, apiKey: r.body.apiKey };
  }

  function extractOtp(job) {
    const gen = job.otp_generation || 1;
    const text = queueCipher.decrypt(
      job.text_body_enc,
      job.payload_enc_version,
      `${job.id}:${job.otp_request_id}:v${gen}:text`
    );
    const match = text.match(/\b(\d{4,10})\b/);
    assert.ok(match, 'Expected OTP in decrypted text body');
    return match[1];
  }

  async function close() {
    await new Promise((resolve) => server.close(resolve));
    mailer.close();
    db.close();
  }

  return {
    env,
    db,
    mailer,
    queueCipher,
    sentEmails,
    logs,
    req,
    createClient,
    extractOtp,
    nowFn,
    advanceTime,
    close,
  };
}

describe('OTP Resend, Stale Jobs & Expiry Lifecycle (P0)', () => {
  let ctx;

  beforeEach(async () => {
    ctx = await startTestServer();
  });

  afterEach(async () => {
    await ctx.close();
  });

  it('resend cancels older queued email job and clears its encrypted payload', async () => {
    const { apiKey } = await ctx.createClient();
    const sendRes = await ctx.req('POST', '/api/v1/otp/send', {
      headers: { 'X-API-Key': apiKey },
      body: { email: 'stale@example.com', purpose: 'login' },
    });
    const { requestId } = sendRes.body;

    const job1 = ctx.db
      .prepare('SELECT * FROM email_jobs WHERE otp_request_id = ?')
      .get(requestId);
    const code1 = ctx.extractOtp(job1);

    ctx.advanceTime(61 * 1000);
    const resendRes = await ctx.req('POST', '/api/v1/otp/resend', {
      headers: { 'X-API-Key': apiKey },
      body: { requestId },
    });
    assert.equal(resendRes.status, 202);

    const job1After = ctx.db.prepare('SELECT * FROM email_jobs WHERE id = ?').get(job1.id);
    assert.equal(job1After.status, 'superseded');
    assert.equal(job1After.html_body_enc, null);
    assert.equal(job1After.text_body_enc, null);
    assert.ok(job1After.payload_cleared_at !== null);

    const job2 = ctx.db
      .prepare('SELECT * FROM email_jobs WHERE otp_request_id = ? AND id != ?')
      .get(requestId, job1.id);
    assert.equal(job2.status, 'queued');
    assert.equal(job2.otp_generation, 2);
    const code2 = ctx.extractOtp(job2);

    // Worker sends ONLY job2
    const batch = await processQueueBatch(ctx.db, ctx.mailer, {
      workerId: 'w1',
      batchSize: 10,
      lockTimeoutMs: 60000,
      env: ctx.env,
      nowFn: ctx.nowFn,
    });
    assert.equal(batch.processed, 1);
    assert.equal(batch.results[0].id, job2.id);
    assert.equal(ctx.sentEmails.length, 1);

    // Old OTP cannot verify (unless randomly identical)
    if (code1 !== code2) {
      const badVerify = await ctx.req('POST', '/api/v1/otp/verify', {
        headers: { 'X-API-Key': apiKey },
        body: { requestId, code: code1 },
      });
      assert.equal(badVerify.status, 400);
    }

    const okVerify = await ctx.req('POST', '/api/v1/otp/verify', {
      headers: { 'X-API-Key': apiKey },
      body: { requestId, code: code2 },
    });
    assert.equal(okVerify.status, 200);
    assert.equal(okVerify.body.verified, true);
  });

  it('new send request supersedes older pending OTP request AND its queued job', async () => {
    const { apiKey } = await ctx.createClient();
    const r1 = await ctx.req('POST', '/api/v1/otp/send', {
      headers: { 'X-API-Key': apiKey },
      body: { email: 'dupe@example.com', purpose: 'signup' },
    });
    const r2 = await ctx.req('POST', '/api/v1/otp/send', {
      headers: { 'X-API-Key': apiKey },
      body: { email: 'dupe@example.com', purpose: 'signup' },
    });

    const job1 = ctx.db.prepare('SELECT * FROM email_jobs WHERE otp_request_id = ?').get(r1.body.requestId);
    const job2 = ctx.db.prepare('SELECT * FROM email_jobs WHERE otp_request_id = ?').get(r2.body.requestId);
    assert.equal(job1.status, 'superseded');
    assert.equal(job2.status, 'queued');

    const batch = await processQueueBatch(ctx.db, ctx.mailer, {
      workerId: 'w1',
      batchSize: 10,
      lockTimeoutMs: 60000,
      env: ctx.env,
      nowFn: ctx.nowFn,
    });
    assert.equal(batch.processed, 1);
    assert.equal(batch.results[0].id, job2.id);
    assert.equal(ctx.sentEmails.length, 1);
  });

  it('worker rejects stale job if resend happened after claim but before SMTP send', async () => {
    const { apiKey } = await ctx.createClient();
    const sendRes = await ctx.req('POST', '/api/v1/otp/send', {
      headers: { 'X-API-Key': apiKey },
      body: { email: 'race-resend@example.com', purpose: 'login' },
    });
    const { requestId } = sendRes.body;

    // Worker claims gen-1 job
    const [claimedJob1] = claimDueJobs(ctx.db, {
      workerId: 'worker-A',
      batchSize: 1,
      lockTimeoutMs: 60000,
      now: ctx.nowFn(),
    });
    assert.equal(claimedJob1.otp_generation, 1);

    // Resend happens while job1 is already claimed/processing
    ctx.advanceTime(61 * 1000);
    await ctx.req('POST', '/api/v1/otp/resend', {
      headers: { 'X-API-Key': apiKey },
      body: { requestId },
    });

    // Now worker-A tries to execute processEmailJob for claimedJob1
    const outcome = await processEmailJob(ctx.db, claimedJob1, ctx.mailer, {
      workerId: 'worker-A',
      lockTimeoutMs: 60000,
      env: ctx.env,
      nowFn: ctx.nowFn,
    });
    assert.equal(outcome.status, 'superseded');
    assert.equal(ctx.sentEmails.length, 0);
  });

  it('resend during in-flight SMTP send does not reactivate old OTP generation', async () => {
    const { apiKey } = await ctx.createClient();
    const sendRes = await ctx.req('POST', '/api/v1/otp/send', {
      headers: { 'X-API-Key': apiKey },
      body: { email: 'inflight@example.com', purpose: 'login' },
    });
    const { requestId } = sendRes.body;
    const [job1] = claimDueJobs(ctx.db, {
      workerId: 'worker-A',
      batchSize: 1,
      lockTimeoutMs: 60000,
      now: ctx.nowFn(),
    });

    const slowMailer = {
      async sendMail() {
        // Simulate resend occurring while SMTP is actively transmitting job1
        ctx.advanceTime(61 * 1000);
        await ctx.req('POST', '/api/v1/otp/resend', {
          headers: { 'X-API-Key': apiKey },
          body: { requestId },
        });
        return { messageId: '<old@local>', response: '250 OK' };
      },
    };

    const outcome = await processEmailJob(ctx.db, job1, slowMailer, {
      workerId: 'worker-A',
      lockTimeoutMs: 60000,
      env: ctx.env,
      nowFn: ctx.nowFn,
    });
    assert.equal(outcome.status, 'accepted_by_local_smtp');
    assert.equal(outcome.otpActivated, false);

    // Ensure generation 2 in otp_requests is still unactivated (pending SMTP for gen 2)
    const reqRow = ctx.db.prepare('SELECT generation, activated_at, status FROM otp_requests WHERE id = ?').get(requestId);
    assert.equal(reqRow.generation, 2);
    assert.equal(reqRow.activated_at, null);
    assert.equal(reqRow.status, 'pending');
  });

  it('delayed queue processing preserves full OTP validity window after SMTP acceptance', async () => {
    const { apiKey } = await ctx.createClient();
    const sendRes = await ctx.req('POST', '/api/v1/otp/send', {
      headers: { 'X-API-Key': apiKey },
      body: { email: 'delayed@example.com', purpose: 'login' },
    });
    const { requestId } = sendRes.body;
    const job = ctx.db.prepare('SELECT * FROM email_jobs WHERE otp_request_id = ?').get(requestId);
    const code = ctx.extractOtp(job);

    // Queue is delayed by 4 minutes (240s) before worker runs
    ctx.advanceTime(240 * 1000);
    await processQueueBatch(ctx.db, ctx.mailer, {
      workerId: 'w1',
      batchSize: 5,
      lockTimeoutMs: 60000,
      env: ctx.env,
      nowFn: ctx.nowFn,
    });

    // Advance another 250s (total 490s since creation, but only 250s since SMTP acceptance)
    ctx.advanceTime(250 * 1000);
    const okVerify = await ctx.req('POST', '/api/v1/otp/verify', {
      headers: { 'X-API-Key': apiKey },
      body: { requestId, code },
    });
    assert.equal(okVerify.status, 200);
    assert.equal(okVerify.body.verified, true);
  });

  it('OTP exceeding max queue age is expired by worker and never sent', async () => {
    const { apiKey } = await ctx.createClient();
    const sendRes = await ctx.req('POST', '/api/v1/otp/send', {
      headers: { 'X-API-Key': apiKey },
      body: { email: 'ancient@example.com', purpose: 'login' },
    });
    const { requestId } = sendRes.body;

    // Advance past otpExpirySeconds (300) + otpMaxQueueAgeSeconds (600) = 900s
    ctx.advanceTime(950 * 1000);
    const batch = await processQueueBatch(ctx.db, ctx.mailer, {
      workerId: 'w1',
      batchSize: 5,
      lockTimeoutMs: 60000,
      env: ctx.env,
      nowFn: ctx.nowFn,
    });
    assert.equal(batch.results[0].status, 'superseded');
    assert.equal(ctx.sentEmails.length, 0);

    const reqRow = ctx.db.prepare('SELECT status FROM otp_requests WHERE id = ?').get(requestId);
    assert.equal(reqRow.status, 'expired');
  });
});

describe('Worker Leases, Concurrency & SMTP Failure Handling (P0/P1)', () => {
  let ctx;

  beforeEach(async () => {
    ctx = await startTestServer();
  });

  afterEach(async () => {
    await ctx.close();
  });

  it('recovers ONLY genuinely expired leases and never steals active leases', async () => {
    const { apiKey } = await ctx.createClient();
    await ctx.req('POST', '/api/v1/otp/send', {
      headers: { 'X-API-Key': apiKey },
      body: { email: 'lease1@example.com', purpose: 'signup' },
    });
    const [job] = claimDueJobs(ctx.db, {
      workerId: 'worker-A',
      batchSize: 1,
      lockTimeoutMs: 60000,
      now: ctx.nowFn(),
    });

    // Not yet expired (30s elapsed < 60s lease)
    ctx.advanceTime(30000);
    assert.equal(recoverStuckJobs(ctx.db, 60000, ctx.nowFn()), 0);

    // Renew lease for worker-A
    const renewed = renewJobLease(ctx.db, {
      jobId: job.id,
      workerId: 'worker-A',
      lockTimeoutMs: 60000,
      now: ctx.nowFn(),
    });
    assert.equal(renewed, true);

    // Wrong worker cannot renew
    const wrongRenew = renewJobLease(ctx.db, {
      jobId: job.id,
      workerId: 'worker-B',
      lockTimeoutMs: 60000,
      now: ctx.nowFn(),
    });
    assert.equal(wrongRenew, false);

    // Advance 45s (still within renewed 60s lease)
    ctx.advanceTime(45000);
    assert.equal(recoverStuckJobs(ctx.db, 60000, ctx.nowFn()), 0);

    // Advance past renewed lease
    ctx.advanceTime(20000);
    assert.equal(recoverStuckJobs(ctx.db, 60000, ctx.nowFn()), 1);

    const recovered = ctx.db.prepare('SELECT status, locked_by, failure_category FROM email_jobs WHERE id = ?').get(job.id);
    assert.equal(recovered.status, 'retry_scheduled');
    assert.equal(recovered.locked_by, null);
    assert.equal(recovered.failure_category, 'lease_expired');
  });

  it('worker cannot complete a job owned by another worker', async () => {
    const { apiKey } = await ctx.createClient();
    await ctx.req('POST', '/api/v1/otp/send', {
      headers: { 'X-API-Key': apiKey },
      body: { email: 'owner@example.com', purpose: 'signup' },
    });
    const [job] = claimDueJobs(ctx.db, {
      workerId: 'worker-A',
      batchSize: 1,
      lockTimeoutMs: 60000,
      now: ctx.nowFn(),
    });

    const outcome = await processEmailJob(ctx.db, job, ctx.mailer, {
      workerId: 'worker-B',
      lockTimeoutMs: 60000,
      env: ctx.env,
      nowFn: ctx.nowFn,
    });
    assert.equal(outcome.status, 'lease_lost');
    assert.equal(ctx.sentEmails.length, 0);
  });

  it('multiple workers claiming concurrently never process the same job twice', async () => {
    const { apiKey } = await ctx.createClient();
    for (let i = 0; i < 6; i++) {
      await ctx.req('POST', '/api/v1/otp/send', {
        headers: { 'X-API-Key': apiKey },
        body: { email: `multi-${i}@example.com`, purpose: 'login' },
      });
    }

    const [b1, b2] = await Promise.all([
      processQueueBatch(ctx.db, ctx.mailer, {
        workerId: 'w1',
        batchSize: 3,
        lockTimeoutMs: 60000,
        env: ctx.env,
        nowFn: ctx.nowFn,
      }),
      processQueueBatch(ctx.db, ctx.mailer, {
        workerId: 'w2',
        batchSize: 3,
        lockTimeoutMs: 60000,
        env: ctx.env,
        nowFn: ctx.nowFn,
      }),
    ]);

    const ids = [...b1.results, ...b2.results].map((r) => r.id);
    assert.equal(ids.length, 6);
    assert.equal(new Set(ids).size, 6);
    assert.equal(ctx.sentEmails.length, 6);
  });

  it('classifies SMTP errors and fails permanent rejections immediately without retrying', async () => {
    assert.deepEqual(classifySmtpError({ code: 'ETIMEDOUT', message: 'timeout' }), {
      category: 'timeout',
      permanent: false,
    });
    assert.deepEqual(classifySmtpError({ responseCode: 451, message: 'try again' }), {
      category: 'temp_reject',
      permanent: false,
    });
    assert.deepEqual(classifySmtpError({ responseCode: 550, message: 'user unknown' }), {
      category: 'perm_reject',
      permanent: true,
    });
    assert.deepEqual(classifySmtpError({ code: 'EAUTH', responseCode: 535, message: 'auth failed' }), {
      category: 'auth',
      permanent: true,
    });

    const { apiKey } = await ctx.createClient();
    const sendRes = await ctx.req('POST', '/api/v1/otp/send', {
      headers: { 'X-API-Key': apiKey },
      body: { email: 'bounce@example.com', purpose: 'signup' },
    });
    const job = ctx.db.prepare('SELECT * FROM email_jobs WHERE otp_request_id = ?').get(sendRes.body.requestId);

    const permFailMailer = {
      async sendMail() {
        const e = new Error('550 5.1.1 User unknown');
        e.responseCode = 550;
        throw e;
      },
    };

    const batch = await processQueueBatch(ctx.db, permFailMailer, {
      workerId: 'w1',
      batchSize: 5,
      lockTimeoutMs: 60000,
      env: ctx.env,
      nowFn: ctx.nowFn,
    });
    assert.equal(batch.results[0].status, 'failed');
    assert.equal(batch.results[0].failureCategory, 'perm_reject');
    assert.equal(batch.results[0].permanent, true);

    const row = ctx.db.prepare('SELECT status, attempts, failure_category, html_body_enc FROM email_jobs WHERE id = ?').get(job.id);
    assert.equal(row.status, 'failed');
    assert.equal(row.attempts, 1);
    assert.equal(row.failure_category, 'perm_reject');
    assert.equal(row.html_body_enc, null);
  });

  it('computes exponential backoff with bounded jitter', () => {
    const now = 1000000;
    const t1 = computeNextRetryAt(1, now, { baseDelayMs: 10000, maxDelayMs: 60000, jitterRatio: 0 });
    const t2 = computeNextRetryAt(2, now, { baseDelayMs: 10000, maxDelayMs: 60000, jitterRatio: 0 });
    const t4 = computeNextRetryAt(4, now, { baseDelayMs: 10000, maxDelayMs: 60000, jitterRatio: 0 });
    assert.equal(t1 - now, 10000);
    assert.equal(t2 - now, 20000);
    assert.equal(t4 - now, 60000);

    const low = computeNextRetryAt(1, now, { baseDelayMs: 10000, jitterRatio: 0.2, randomFn: () => 0 });
    const high = computeNextRetryAt(1, now, { baseDelayMs: 10000, jitterRatio: 0.2, randomFn: () => 1 });
    assert.equal(low - now, 8000);
    assert.equal(high - now, 12000);
  });
});

describe('Encryption, Key Rotation, Admin Auth Lockout, Redaction & Observability (P1)', () => {
  it('encrypts queued payloads at rest, clears after send, and supports key rotation', async () => {
    const keyV1 = crypto.randomBytes(32).toString('hex');
    const keyV2 = crypto.randomBytes(32).toString('hex');
    const ctx = await startTestServer({
      QUEUE_ENCRYPTION_KEY: keyV1,
      QUEUE_ENCRYPTION_KEY_VERSION: '1',
    });

    try {
      const { apiKey } = await ctx.createClient();
      const sendRes = await ctx.req('POST', '/api/v1/otp/send', {
        headers: { 'X-API-Key': apiKey },
        body: { email: 'enc@example.com', purpose: 'signup' },
      });
      const job = ctx.db.prepare('SELECT * FROM email_jobs WHERE otp_request_id = ?').get(sendRes.body.requestId);
      assert.equal(job.html_body, '');
      assert.equal(job.text_body, '');
      assert.equal(job.payload_enc_version, 1);
      assert.ok(job.html_body_enc.startsWith('v1:'));
      assert.ok(job.text_body_enc.startsWith('v1:'));

      // Wrong key fails safely with permanent decryption category
      const wrongEnv = createTestEnv({
        QUEUE_ENCRYPTION_KEY: crypto.randomBytes(32).toString('hex'),
        QUEUE_ENCRYPTION_KEY_VERSION: '1',
      });
      const wrongCipher = createQueueCipher(wrongEnv);
      assert.throws(() => wrongCipher.decrypt(job.text_body_enc, 1, `${job.id}:${job.otp_request_id}:v1:text`));

      // Key rotation: decrypt v1 job using v2 active key + previous v1 key
      const rotatedEnv = createTestEnv({
        QUEUE_ENCRYPTION_KEY: keyV2,
        QUEUE_ENCRYPTION_KEY_VERSION: '2',
        QUEUE_ENCRYPTION_KEYS_PREVIOUS: JSON.stringify({ 1: keyV1 }),
      });
      const batch = await processQueueBatch(ctx.db, ctx.mailer, {
        workerId: 'w-rot',
        batchSize: 5,
        lockTimeoutMs: 60000,
        env: rotatedEnv,
        nowFn: ctx.nowFn,
      });
      assert.equal(batch.results[0].status, 'accepted_by_local_smtp');

      // Payload wiped after successful SMTP acceptance
      const after = ctx.db.prepare('SELECT html_body_enc, text_body_enc, payload_cleared_at FROM email_jobs WHERE id = ?').get(job.id);
      assert.equal(after.html_body_enc, null);
      assert.equal(after.text_body_enc, null);
      assert.ok(after.payload_cleared_at !== null);
    } finally {
      await ctx.close();
    }
  });

  it('locks out IP after repeated failed admin auth attempts and resets on success after lockout expires', async () => {
    const ctx = await startTestServer({
      ADMIN_MAX_FAILED_ATTEMPTS: '3',
      ADMIN_LOCKOUT_SECONDS: '300',
    });

    try {
      const badHeaders = { 'X-Admin-Key': 'wrong_key_attempt_1234567890' };
      assert.equal((await ctx.req('GET', '/api/v1/admin/config', { headers: badHeaders })).status, 401);
      assert.equal((await ctx.req('GET', '/api/v1/admin/config', { headers: badHeaders })).status, 401);

      // 3rd failure triggers lockout
      const third = await ctx.req('GET', '/api/v1/admin/config', { headers: badHeaders });
      assert.equal(third.status, 429);
      assert.equal(third.body.error.code, 'ADMIN_LOCKED_OUT');
      assert.ok(third.headers.get('retry-after'));

      // Even valid key is locked out until lockout expires
      const lockedValid = await ctx.req('GET', '/api/v1/admin/config', {
        headers: { 'X-Admin-Key': ctx.env.adminApiKey },
      });
      assert.equal(lockedValid.status, 429);

      // Verify audit log never contains the attempted admin key
      const audits = ctx.db.prepare('SELECT action, metadata_json FROM audit_events').all();
      assert.ok(audits.some((a) => a.action === 'admin.auth_locked'));
      for (const a of audits) {
        assert.ok(!String(a.metadata_json || '').includes('wrong_key_attempt'));
      }

      // Advance past lockout -> valid key succeeds and clears failures
      ctx.advanceTime(301 * 1000);
      const ok = await ctx.req('GET', '/api/v1/admin/config', {
        headers: { 'X-Admin-Key': ctx.env.adminApiKey },
      });
      assert.equal(ok.status, 200);
      const remaining = ctx.db.prepare('SELECT COUNT(*) AS cnt FROM admin_auth_failures').get().cnt;
      assert.equal(remaining, 0);
    } finally {
      await ctx.close();
    }
  });

  it('redacts sensitive fields and tokens from structured logs', () => {
    const clean = redactSensitive({
      otp: '123456',
      apiKey: 'vlt_live_secret123',
      authorization: 'Bearer abc.def.ghi',
      note: 'Token was Bearer supersecret and key vlt_live_9999',
      safeField: 'hello',
    });
    assert.equal(clean.otp, '[REDACTED]');
    assert.equal(clean.apiKey, '[REDACTED]');
    assert.equal(clean.authorization, '[REDACTED]');
    assert.ok(!clean.note.includes('supersecret'));
    assert.ok(!clean.note.includes('vlt_live_9999'));
    assert.equal(clean.safeField, 'hello');
  });

  it('exposes readiness check, admin metrics, and admin email-jobs listing', async () => {
    const ctx = await startTestServer();
    try {
      const ready = await ctx.req('GET', '/api/v1/health/ready');
      assert.equal(ready.status, 200);
      assert.deepEqual(ready.body, { success: true, status: 'ready' });

      const { apiKey } = await ctx.createClient();
      await ctx.req('POST', '/api/v1/otp/send', {
        headers: { 'X-API-Key': apiKey },
        body: { email: 'metrics@example.com', purpose: 'signup' },
      });
      await processQueueBatch(ctx.db, ctx.mailer, {
        workerId: 'w-metrics',
        batchSize: 5,
        lockTimeoutMs: 60000,
        env: ctx.env,
        nowFn: ctx.nowFn,
      });

      const metrics = await ctx.req('GET', '/api/v1/admin/metrics', {
        headers: { 'X-Admin-Key': ctx.env.adminApiKey },
      });
      assert.equal(metrics.status, 200);
      assert.equal(metrics.body.otp.totalRequests, 1);
      assert.equal(metrics.body.smtp.accepted, 1);
      assert.equal(metrics.body.database.healthy, true);

      const list = await ctx.req('GET', '/api/v1/admin/email-jobs?status=accepted_by_local_smtp&limit=10', {
        headers: { 'X-Admin-Key': ctx.env.adminApiKey },
      });
      assert.equal(list.status, 200);
      assert.equal(list.body.jobs.length, 1);
    } finally {
      await ctx.close();
    }
  });
});

describe('Database Migration, Integrity & Environment Validation (P1)', () => {
  it('migrates cleanly from legacy 001 schema with existing queued job intact', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'valtry-mig-'));
    const dbPath = path.join(tmpDir, 'legacy.db');
    try {
      const db = openDatabase(dbPath);
      const sql001 = fs.readFileSync(path.resolve('src/db/migrations/001_init.sql'), 'utf8');
      db.exec(`CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_at INTEGER NOT NULL);`);
      db.exec(sql001);
      db.prepare('INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)').run('001_init.sql', 1000);

      // Seed a legacy unencrypted queued email job
      db.prepare(
        `INSERT INTO api_clients (id, name, key_prefix, key_hash, status, created_at, updated_at)
         VALUES ('c1', 'Legacy', 'vlt_live_abc', 'hash1', 'active', 1000, 1000)`
      ).run();
      db.prepare(
        `INSERT INTO otp_requests
          (id, client_id, email, email_hash, purpose, otp_hash, otp_length, max_attempts, status, expires_at, last_sent_at, created_at, updated_at)
         VALUES ('r1', 'c1', 'old@example.com', 'eh1', 'login', 'oh1', 6, 5, 'pending', 9999999999999, 1000, 1000, 1000)`
      ).run();
      db.prepare(
        `INSERT INTO email_jobs
          (id, otp_request_id, client_id, recipient_email, sender_name, sender_email, subject, html_body, text_body, status, next_run_at, created_at, updated_at)
         VALUES ('j1', 'r1', 'c1', 'old@example.com', 'Valtry', 'otp@example.com', 'Code', '<p>123456</p>', '123456', 'queued', 1000, 1000, 1000)`
      ).run();

      const applied = runMigrations(db);
      assert.deepEqual(applied, ['002_production_readiness.sql']);

      const integrity = checkDatabaseIntegrity(db);
      assert.equal(integrity.ok, true);

      // Verify legacy job is preserved and can still be processed
      const sent = [];
      const mailer = {
        async sendMail(j) {
          sent.push(j);
          return { messageId: '<legacy@local>', response: '250 OK' };
        },
      };
      const batch = await processQueueBatch(db, mailer, {
        workerId: 'w-mig',
        batchSize: 5,
        lockTimeoutMs: 60000,
      });
      assert.equal(batch.processed, 1);
      assert.equal(batch.results[0].status, 'accepted_by_local_smtp');
      assert.equal(sent[0].text_body, '123456');

      db.close();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('retention cleanup preserves active jobs and active admin lockouts', async () => {
    const ctx = await startTestServer();
    try {
      const { apiKey } = await ctx.createClient();
      await ctx.req('POST', '/api/v1/otp/send', {
        headers: { 'X-API-Key': apiKey },
        body: { email: 'keep@example.com', purpose: 'login' },
      });

      // Insert active admin lockout
      const now = ctx.nowFn();
      ctx.db
        .prepare(
          `INSERT INTO admin_auth_failures (ip_hash, failed_count, first_failed_at, last_failed_at, locked_until, updated_at)
           VALUES ('active_ip', 5, ?, ?, ?, ?)`
        )
        .run(now, now, now + 600000, now);

      runRetentionCleanup(ctx.db, ctx.env, now);
      assert.equal(ctx.db.prepare('SELECT COUNT(*) AS c FROM email_jobs').get().c, 1);
      assert.equal(ctx.db.prepare('SELECT COUNT(*) AS c FROM admin_auth_failures').get().c, 1);
    } finally {
      await ctx.close();
    }
  });

  it('validates required env vars, production encryption key, and lock timeout consistency', () => {
    const base = {
      ADMIN_API_KEY: 'adm_' + crypto.randomBytes(24).toString('base64url'),
      OTP_PEPPER: 'pep_' + crypto.randomBytes(24).toString('base64url'),
      MAIL_TRANSPORT: 'test',
    };

    assert.throws(
      () => loadEnv({ ...base, NODE_ENV: 'production', QUEUE_ENCRYPTION_KEY: '', QUEUE_ENCRYPTION_KEY_FILE: '' }),
      /QUEUE_ENCRYPTION_KEY/
    );

    assert.throws(
      () => loadEnv({ ...base, NODE_ENV: 'test', MAIL_TRANSPORT: 'invalid_transport' }),
      /Invalid MAIL_TRANSPORT/
    );

    assert.throws(
      () => loadEnv({ ...base, NODE_ENV: 'test', QUEUE_ENCRYPTION_KEYS_PREVIOUS: 'not-json' }),
      /QUEUE_ENCRYPTION_KEYS_PREVIOUS/
    );

    const clamped = loadEnv({
      ...base,
      NODE_ENV: 'test',
      SMTP_TIMEOUT_MS: '20000',
      WORKER_LOCK_TIMEOUT_MS: '5000',
    });
    assert.ok(clamped.workerLockTimeoutMs >= clamped.smtpTimeoutMs * 2);
  });
});
