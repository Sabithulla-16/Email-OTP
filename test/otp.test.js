import { describe, it, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import crypto from 'node:crypto';
import { loadEnv } from '../src/config/env.js';
import { openDatabase } from '../src/db/index.js';
import { runMigrations } from '../src/db/migrate.js';
import { createApp } from '../src/app.js';
import { createMailer } from '../src/services/mailer.js';
import { createQueueCipher } from '../src/services/crypto.js';
import { processQueueBatch } from '../src/services/queueService.js';
import { runRetentionCleanup } from '../src/cli/cleanup.js';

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
    RATE_LIMIT_IP_PER_MINUTE: '20',
    RATE_LIMIT_IP_PER_HOUR: '100',
    RATE_LIMIT_EMAIL_PER_HOUR: '5',
    RATE_LIMIT_EMAIL_PER_DAY: '10',
    WORKER_MAX_ATTEMPTS: '3',
    LOG_LEVEL: 'error',
    ...overrides,
  });
}

async function startTestServer(envOverrides = {}) {
  const env = createTestEnv(envOverrides);
  const db = openDatabase(':memory:');
  runMigrations(db);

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

  const silentLogger = { error() {}, warn() {}, info() {}, debug() {} };
  const { app } = createApp({ db, env, nowFn, logger: silentLogger });
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  async function req(method, path, { body, headers = {} } = {}) {
    const res = await fetch(`${baseUrl}${path}`, {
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

  async function createClient(name = 'Test App', dailyLimitOverride = null) {
    const r = await req('POST', '/api/v1/admin/clients', {
      headers: { 'X-Admin-Key': env.adminApiKey },
      body: { name, dailyLimitOverride },
    });
    assert.equal(r.status, 201);
    return { client: r.body.client, apiKey: r.body.apiKey };
  }

  const queueCipher = createQueueCipher(env);

  function decryptJobBodies(job) {
    if (job.payload_enc_version !== null && job.payload_enc_version !== undefined) {
      const gen = job.otp_generation || 1;
      return {
        html_body: queueCipher.decrypt(
          job.html_body_enc,
          job.payload_enc_version,
          `${job.id}:${job.otp_request_id}:v${gen}:html`
        ),
        text_body: queueCipher.decrypt(
          job.text_body_enc,
          job.payload_enc_version,
          `${job.id}:${job.otp_request_id}:v${gen}:text`
        ),
      };
    }
    return { html_body: job.html_body, text_body: job.text_body };
  }

  function extractOtpFromJob(job) {
    const bodies = decryptJobBodies(job);
    const match = bodies.text_body.match(/\b(\d{4,10})\b/);
    assert.ok(match, 'Expected OTP code in queued email text_body');
    return match[1];
  }

  function getLatestJobForRequest(requestId) {
    return db
      .prepare('SELECT * FROM email_jobs WHERE otp_request_id = ? ORDER BY created_at DESC LIMIT 1')
      .get(requestId);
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
    req,
    createClient,
    decryptJobBodies,
    extractOtpFromJob,
    getLatestJobForRequest,
    nowFn,
    advanceTime,
    close,
  };
}

describe('Valtry OTP Backend', () => {
  let ctx;

  beforeEach(async () => {
    ctx = await startTestServer();
  });

  afterEach(async () => {
    await ctx.close();
  });

  it('health endpoint returns minimal status without secrets', async () => {
    const res = await ctx.req('GET', '/api/v1/health');
    assert.equal(res.status, 200);
    assert.deepEqual(res.body, { success: true, status: 'ok' });
  });

  it('enforces auth separation between client keys and admin key', async () => {
    const { apiKey } = await ctx.createClient('Client A');

    // No auth
    assert.equal((await ctx.req('POST', '/api/v1/otp/send', { body: { email: 'a@example.com', purpose: 'signup' } })).status, 401);
    assert.equal((await ctx.req('GET', '/api/v1/admin/config')).status, 401);

    // Client key cannot access admin endpoints
    const adminAttempt = await ctx.req('GET', '/api/v1/admin/config', {
      headers: { 'X-API-Key': apiKey },
    });
    assert.equal(adminAttempt.status, 401);

    const patchAttempt = await ctx.req('PATCH', '/api/v1/admin/config', {
      headers: { Authorization: `Bearer ${apiKey}` },
      body: { dailyQuota: 99999 },
    });
    assert.equal(patchAttempt.status, 401);

    // Admin key cannot act as client key on OTP routes
    const otpAttempt = await ctx.req('POST', '/api/v1/otp/send', {
      headers: { 'X-API-Key': ctx.env.adminApiKey },
      body: { email: 'a@example.com', purpose: 'signup' },
    });
    assert.equal(otpAttempt.status, 401);
  });

  it('generates hashed OTP, sends via queue, verifies once, and blocks reuse', async () => {
    const { apiKey } = await ctx.createClient('Web App');

    const sendRes = await ctx.req('POST', '/api/v1/otp/send', {
      headers: { 'X-API-Key': apiKey },
      body: { email: 'user@example.com', purpose: 'signup' },
    });
    assert.equal(sendRes.status, 202);
    assert.equal(sendRes.body.success, true);
    assert.equal(sendRes.body.expiresIn, 300);
    assert.ok(sendRes.body.requestId);

    const { requestId } = sendRes.body;
    const job = ctx.getLatestJobForRequest(requestId);
    assert.equal(job.status, 'queued');

    const otpCode = ctx.extractOtpFromJob(job);
    assert.match(otpCode, /^\d{6}$/);

    // Verify plaintext OTP is NOT stored in otp_requests table
    const storedRow = ctx.db.prepare('SELECT otp_hash FROM otp_requests WHERE id = ?').get(requestId);
    assert.notEqual(storedRow.otp_hash, otpCode);
    assert.ok(!storedRow.otp_hash.includes(otpCode));

    // Process queue worker
    const batch = await processQueueBatch(ctx.db, ctx.mailer, {
      workerId: 'test-worker',
      batchSize: 10,
      lockTimeoutMs: 60000,
      env: ctx.env,
      nowFn: ctx.nowFn,
    });
    assert.equal(batch.processed, 1);
    assert.equal(batch.results[0].status, 'accepted_by_local_smtp');
    assert.equal(ctx.sentEmails.length, 1);

    // Check admin email-jobs endpoint
    const jobRes = await ctx.req('GET', `/api/v1/admin/email-jobs/${job.id}`, {
      headers: { 'X-Admin-Key': ctx.env.adminApiKey },
    });
    assert.equal(jobRes.status, 200);
    assert.equal(jobRes.body.job.status, 'accepted_by_local_smtp');

    // Successful verification
    const verifyRes = await ctx.req('POST', '/api/v1/otp/verify', {
      headers: { 'X-API-Key': apiKey },
      body: { requestId, code: otpCode },
    });
    assert.equal(verifyRes.status, 200);
    assert.deepEqual(verifyRes.body, { success: true, verified: true });

    // Reuse attempt fails
    const reuseRes = await ctx.req('POST', '/api/v1/otp/verify', {
      headers: { 'X-API-Key': apiKey },
      body: { requestId, code: otpCode },
    });
    assert.equal(reuseRes.status, 400);
  });

  it('rejects expired OTP', async () => {
    const { apiKey } = await ctx.createClient();
    const sendRes = await ctx.req('POST', '/api/v1/otp/send', {
      headers: { 'X-API-Key': apiKey },
      body: { email: 'expire@example.com', purpose: 'login' },
    });
    const code = ctx.extractOtpFromJob(ctx.getLatestJobForRequest(sendRes.body.requestId));

    // Process worker so SMTP acceptance activates the 300s expiry timer
    await processQueueBatch(ctx.db, ctx.mailer, {
      workerId: 'test-worker',
      batchSize: 5,
      lockTimeoutMs: 60000,
      env: ctx.env,
      nowFn: ctx.nowFn,
    });

    // Advance past 5 minutes after activation
    ctx.advanceTime(301 * 1000);

    const verifyRes = await ctx.req('POST', '/api/v1/otp/verify', {
      headers: { 'X-API-Key': apiKey },
      body: { requestId: sendRes.body.requestId, code },
    });
    assert.equal(verifyRes.status, 400);
    assert.equal(verifyRes.body.error.code, 'OTP_EXPIRED');
  });

  it('rejects incorrect OTP and enforces max verification attempts', async () => {
    const { apiKey } = await ctx.createClient();
    const sendRes = await ctx.req('POST', '/api/v1/otp/send', {
      headers: { 'X-API-Key': apiKey },
      body: { email: 'attempts@example.com', purpose: 'login' },
    });
    const { requestId } = sendRes.body;
    const realCode = ctx.extractOtpFromJob(ctx.getLatestJobForRequest(requestId));
    const wrongCode = realCode === '000000' ? '999999' : '000000';

    for (let i = 1; i <= 4; i++) {
      const res = await ctx.req('POST', '/api/v1/otp/verify', {
        headers: { 'X-API-Key': apiKey },
        body: { requestId, code: wrongCode },
      });
      assert.equal(res.status, 400);
      assert.equal(res.body.error.code, 'INVALID_OTP');
      assert.equal(res.body.error.attemptsRemaining, 5 - i);
    }

    // 5th wrong attempt exhausts the OTP
    const fifth = await ctx.req('POST', '/api/v1/otp/verify', {
      headers: { 'X-API-Key': apiKey },
      body: { requestId, code: wrongCode },
    });
    assert.equal(fifth.status, 429);
    assert.equal(fifth.body.error.code, 'MAX_ATTEMPTS_EXCEEDED');

    // Even the real code now fails
    const realAttempt = await ctx.req('POST', '/api/v1/otp/verify', {
      headers: { 'X-API-Key': apiKey },
      body: { requestId, code: realCode },
    });
    assert.equal(realAttempt.status, 429);
    assert.equal(realAttempt.body.error.code, 'MAX_ATTEMPTS_EXCEEDED');
  });

  it('enforces resend cooldown and sends a new code after cooldown', async () => {
    const { apiKey } = await ctx.createClient();
    const sendRes = await ctx.req('POST', '/api/v1/otp/send', {
      headers: { 'X-API-Key': apiKey },
      body: { email: 'resend@example.com', purpose: 'signup' },
    });
    const { requestId } = sendRes.body;
    const oldCode = ctx.extractOtpFromJob(ctx.getLatestJobForRequest(requestId));

    // Immediate resend blocked
    const earlyResend = await ctx.req('POST', '/api/v1/otp/resend', {
      headers: { 'X-API-Key': apiKey },
      body: { requestId },
    });
    assert.equal(earlyResend.status, 429);
    assert.equal(earlyResend.body.error.code, 'RESEND_COOLDOWN');

    // Advance past 60s cooldown
    ctx.advanceTime(61 * 1000);

    const resendRes = await ctx.req('POST', '/api/v1/otp/resend', {
      headers: { 'X-API-Key': apiKey },
      body: { requestId },
    });
    assert.equal(resendRes.status, 202);
    const newCode = ctx.extractOtpFromJob(ctx.getLatestJobForRequest(requestId));

    // New code verifies
    const verifyRes = await ctx.req('POST', '/api/v1/otp/verify', {
      headers: { 'X-API-Key': apiKey },
      body: { requestId, code: newCode },
    });
    assert.equal(verifyRes.status, 200);
    assert.equal(verifyRes.body.verified, true);
    if (oldCode !== newCode) {
      assert.notEqual(oldCode, newCode);
    }
  });

  it('enforces per-recipient hourly rate limit', async () => {
    const { apiKey } = await ctx.createClient();
    for (let i = 0; i < 5; i++) {
      const r = await ctx.req('POST', '/api/v1/otp/send', {
        headers: { 'X-API-Key': apiKey },
        body: { email: 'limit@example.com', purpose: 'login' },
      });
      assert.equal(r.status, 202);
    }

    const blocked = await ctx.req('POST', '/api/v1/otp/send', {
      headers: { 'X-API-Key': apiKey },
      body: { email: 'limit@example.com', purpose: 'login' },
    });
    assert.equal(blocked.status, 429);
    assert.equal(blocked.body.error.code, 'RATE_LIMIT_EXCEEDED');
  });

  it('enforces daily quota', async () => {
    const adminPatch = await ctx.req('PATCH', '/api/v1/admin/config', {
      headers: { 'X-Admin-Key': ctx.env.adminApiKey },
      body: { dailyQuota: 2 },
    });
    assert.equal(adminPatch.status, 200);

    const { apiKey } = await ctx.createClient();
    assert.equal((await ctx.req('POST', '/api/v1/otp/send', { headers: { 'X-API-Key': apiKey }, body: { email: 'u1@example.com', purpose: 'signup' } })).status, 202);
    assert.equal((await ctx.req('POST', '/api/v1/otp/send', { headers: { 'X-API-Key': apiKey }, body: { email: 'u2@example.com', purpose: 'signup' } })).status, 202);
    const blocked = await ctx.req('POST', '/api/v1/otp/send', { headers: { 'X-API-Key': apiKey }, body: { email: 'u3@example.com', purpose: 'signup' } });
    assert.equal(blocked.status, 429);
    assert.equal(blocked.body.error.code, 'DAILY_QUOTA_EXCEEDED');
  });

  it('validates config updates, rejects unknown fields, and audits changes', async () => {
    const bad = await ctx.req('PATCH', '/api/v1/admin/config', {
      headers: { 'X-Admin-Key': ctx.env.adminApiKey },
      body: { smtpHost: 'evil.example.com' },
    });
    assert.equal(bad.status, 400);

    const ok = await ctx.req('PATCH', '/api/v1/admin/config', {
      headers: { 'X-Admin-Key': ctx.env.adminApiKey },
      body: {
        senderName: 'Valtry <Auth>',
        otpLength: 8,
        emailSubject: 'Code for Valtry',
      },
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.body.config.otpLength, 8);

    // Ensure HTML template escapes senderName against XSS
    const { apiKey } = await ctx.createClient();
    const sendRes = await ctx.req('POST', '/api/v1/otp/send', {
      headers: { 'X-API-Key': apiKey },
      body: { email: 'xss@example.com', purpose: 'signup' },
    });
    assert.equal(sendRes.status, 202);
    const job = ctx.getLatestJobForRequest(sendRes.body.requestId);
    const bodies = ctx.decryptJobBodies(job);
    assert.ok(bodies.html_body.includes('Valtry &lt;Auth&gt;'));
    assert.ok(!bodies.html_body.includes('Valtry <Auth>'));
    assert.equal(job.html_body, '');

    const auditRow = ctx.db
      .prepare(`SELECT action FROM audit_events WHERE action = 'config.updated' LIMIT 1`)
      .get();
    assert.ok(auditRow);
  });

  it('rotates API client key and immediately invalidates old key', async () => {
    const { client, apiKey: oldKey } = await ctx.createClient('Mobile App');

    const rotateRes = await ctx.req('POST', `/api/v1/admin/clients/${client.id}/rotate-key`, {
      headers: { 'X-Admin-Key': ctx.env.adminApiKey },
    });
    assert.equal(rotateRes.status, 200);
    const newKey = rotateRes.body.apiKey;
    assert.notEqual(oldKey, newKey);

    // Old key rejected
    assert.equal((await ctx.req('POST', '/api/v1/otp/send', { headers: { 'X-API-Key': oldKey }, body: { email: 'r@example.com', purpose: 'login' } })).status, 401);
    // New key works
    assert.equal((await ctx.req('POST', '/api/v1/otp/send', { headers: { 'X-API-Key': newKey }, body: { email: 'r@example.com', purpose: 'login' } })).status, 202);
  });

  it('retries failed email jobs with backoff and marks failed after max attempts', async () => {
    const { apiKey } = await ctx.createClient();
    const sendRes = await ctx.req('POST', '/api/v1/otp/send', {
      headers: { 'X-API-Key': apiKey },
      body: { email: 'retry@example.com', purpose: 'signup' },
    });
    const job = ctx.getLatestJobForRequest(sendRes.body.requestId);

    const failingMailer = {
      async sendMail() {
        throw new Error('Connection refused 127.0.0.1:25');
      },
    };

    // Attempt 1 -> retry_scheduled
    let res = await processQueueBatch(ctx.db, failingMailer, {
      workerId: 'w1',
      batchSize: 5,
      lockTimeoutMs: 60000,
      env: ctx.env,
      nowFn: ctx.nowFn,
      retryOptions: { jitterRatio: 0 },
    });
    assert.equal(res.results[0].status, 'retry_scheduled');

    // Attempt 2 -> retry_scheduled
    ctx.advanceTime(20 * 1000);
    res = await processQueueBatch(ctx.db, failingMailer, {
      workerId: 'w1',
      batchSize: 5,
      lockTimeoutMs: 60000,
      env: ctx.env,
      nowFn: ctx.nowFn,
      retryOptions: { jitterRatio: 0 },
    });
    assert.equal(res.results[0].status, 'retry_scheduled');

    // Attempt 3 (max) -> failed
    ctx.advanceTime(120 * 1000);
    res = await processQueueBatch(ctx.db, failingMailer, {
      workerId: 'w1',
      batchSize: 5,
      lockTimeoutMs: 60000,
      env: ctx.env,
      nowFn: ctx.nowFn,
      retryOptions: { jitterRatio: 0 },
    });
    assert.equal(res.results[0].status, 'failed');

    const updatedJob = ctx.db.prepare('SELECT status, attempts, last_error FROM email_jobs WHERE id = ?').get(job.id);
    assert.equal(updatedJob.status, 'failed');
    assert.equal(updatedJob.attempts, 3);
    assert.ok(updatedJob.last_error.includes('Connection refused'));
  });

  it('prevents concurrent reuse of the same OTP', async () => {
    const { apiKey } = await ctx.createClient();
    const sendRes = await ctx.req('POST', '/api/v1/otp/send', {
      headers: { 'X-API-Key': apiKey },
      body: { email: 'race@example.com', purpose: 'verification' },
    });
    const { requestId } = sendRes.body;
    const code = ctx.extractOtpFromJob(ctx.getLatestJobForRequest(requestId));

    const results = await Promise.all(
      Array.from({ length: 10 }, () =>
        ctx.req('POST', '/api/v1/otp/verify', {
          headers: { 'X-API-Key': apiKey },
          body: { requestId, code },
        })
      )
    );

    const successes = results.filter((r) => r.status === 200 && r.body.verified === true);
    const failures = results.filter((r) => r.status !== 200);
    assert.equal(successes.length, 1);
    assert.equal(failures.length, 9);
  });

  it('runs retention cleanup for expired OTPs and old jobs', async () => {
    const { apiKey } = await ctx.createClient();
    const sendRes = await ctx.req('POST', '/api/v1/otp/send', {
      headers: { 'X-API-Key': apiKey },
      body: { email: 'cleanup@example.com', purpose: 'signup' },
    });
    assert.equal(sendRes.status, 202);

    await processQueueBatch(ctx.db, ctx.mailer, {
      workerId: 'w1',
      batchSize: 5,
      lockTimeoutMs: 60000,
      env: ctx.env,
      nowFn: ctx.nowFn,
    });

    // Advance 35 days
    ctx.advanceTime(35 * 24 * 60 * 60 * 1000);
    const summary = runRetentionCleanup(ctx.db, ctx.env, ctx.nowFn());
    assert.equal(summary.expiredMarked, 1);
    assert.equal(summary.deletedJobs, 1);
    assert.equal(summary.deletedOtps, 1);
  });
});
