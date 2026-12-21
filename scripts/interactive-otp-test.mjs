// Interactive CLI to send a real (or test-mode) OTP email and verify it from your inbox.
// Usage: npm run send-test (requires `npm start` running in another terminal)
import readline from 'node:readline/promises';
import { stdin as input, stdout as output } from 'node:process';
import { loadEnv } from '../src/config/env.js';
import { openDatabase } from '../src/db/index.js';
import { createMailer } from '../src/services/mailer.js';
import { processQueueBatch } from '../src/services/queueService.js';

const env = loadEnv();
const baseUrl = process.env.VALTRY_BASE_URL || `http://${env.host}:${env.port}`;

async function api(method, path, { headers = {}, body } = {}) {
  const res = await fetch(`${baseUrl}${path}`, {
    method,
    headers: {
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...headers,
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const json = await res.json();
  return { ok: res.ok, status: res.status, data: json };
}

function parseIntInRange(raw, fallback, min, max, label) {
  const trimmed = raw.trim();
  if (!trimmed) return fallback;
  const num = Number.parseInt(trimmed, 10);
  if (!Number.isFinite(num) || num < min || num > max) {
    throw new Error(`${label} must be an integer between ${min} and ${max}`);
  }
  return num;
}

const rl = readline.createInterface({ input, output });

try {
  // Check API is reachable first
  const health = await api('GET', '/api/v1/health');
  if (!health.ok) {
    throw new Error(`API health check failed at ${baseUrl}`);
  }

  console.log(`\n=== Valtry Interactive OTP Tester (${env.mailTransport.toUpperCase()} mode) ===`);
  const toEmail = (await rl.question('To email address: ')).trim();
  if (!toEmail || !toEmail.includes('@')) {
    throw new Error('Please enter a valid email address.');
  }

  const otpLength = parseIntInRange(
    await rl.question('OTP length [default 6, range 4-10]: '),
    6,
    4,
    10,
    'OTP length'
  );

  const otpExpirySeconds = parseIntInRange(
    await rl.question('OTP expiration in seconds [default 300, range 60-3600]: '),
    300,
    60,
    3600,
    'Expiration'
  );

  const purposeInput = (await rl.question('Purpose [default verification]: ')).trim();
  const purpose = purposeInput || 'verification';

  // Configure senderEmail (match SMTP_USER for Gmail SMTP), OTP length, and expiration
  const patchBody = {
    otpLength,
    otpExpirySeconds,
  };
  if (env.mailTransport === 'smtp' && env.smtpUser && env.smtpUser.includes('@')) {
    patchBody.senderEmail = env.smtpUser;
  }

  const cfgRes = await api('PATCH', '/api/v1/admin/config', {
    headers: { 'X-Admin-Key': env.adminApiKey },
    body: patchBody,
  });
  if (!cfgRes.ok) {
    throw new Error(`Failed to update config: ${JSON.stringify(cfgRes.data)}`);
  }

  // Create a client API key for this session
  const clientRes = await api('POST', '/api/v1/admin/clients', {
    headers: { 'X-Admin-Key': env.adminApiKey },
    body: { name: 'Interactive OTP Test' },
  });
  if (!clientRes.ok) {
    throw new Error(`Failed to create API client: ${JSON.stringify(clientRes.data)}`);
  }
  const apiKey = clientRes.data.apiKey;

  // Queue the OTP
  const sendRes = await api('POST', '/api/v1/otp/send', {
    headers: { 'X-API-Key': apiKey },
    body: { email: toEmail, purpose },
  });
  if (!sendRes.ok) {
    throw new Error(`Failed to queue OTP (${sendRes.status}): ${JSON.stringify(sendRes.data)}`);
  }

  const { requestId, expiresIn } = sendRes.data;
  console.log(`\nOTP queued! requestId=${requestId} (expires in ${expiresIn}s)`);

  // Ensure the queued email is sent immediately if no background worker already grabbed it
  const db = openDatabase(env.databasePath);
  const mailer = createMailer(env);
  try {
    const batch = await processQueueBatch(db, mailer, {
      workerId: `interactive-${process.pid}`,
      batchSize: 5,
      lockTimeoutMs: env.workerLockTimeoutMs,
    });
    const job = db
      .prepare('SELECT id, status, smtp_response, last_error FROM email_jobs WHERE otp_request_id = ? ORDER BY created_at DESC LIMIT 1')
      .get(requestId);

    if (job) {
      if (job.status === 'accepted_by_local_smtp') {
        console.log(`Email accepted by SMTP (${env.smtpHost}:${env.smtpPort})! Check inbox/spam for ${toEmail}.`);
      } else if (batch.processed === 0 && job.status === 'processing') {
        console.log(`Background worker is currently sending the email to ${toEmail}...`);
      } else {
        console.log(`Email job status: ${job.status}${job.last_error ? ` | Error: ${job.last_error}` : ''}`);
      }
    }
  } finally {
    mailer.close();
    db.close();
  }

  // Loop until verified, expired, or max attempts exceeded
  while (true) {
    const code = (await rl.question('\nEnter the OTP code you received (or "q" to quit): ')).trim();
    if (code.toLowerCase() === 'q') {
      console.log('Cancelled.');
      break;
    }

    const verifyRes = await api('POST', '/api/v1/otp/verify', {
      headers: { 'X-API-Key': apiKey },
      body: { requestId, code },
    });

    if (verifyRes.ok && verifyRes.data.verified) {
      console.log('\nSUCCESS: OTP verified!');
      break;
    }

    const err = verifyRes.data?.error || {};
    console.log(`FAILED (${verifyRes.status} ${err.code || 'ERROR'}): ${err.message || 'Invalid code'}`);
    if (err.attemptsRemaining !== undefined) {
      console.log(`Attempts remaining: ${err.attemptsRemaining}`);
    }
    if (err.code === 'OTP_EXPIRED' || err.code === 'MAX_ATTEMPTS_EXCEEDED' || err.code === 'INVALID_OR_EXPIRED_OTP') {
      break;
    }
  }
} catch (err) {
  console.error(`\nError: ${err.message}`);
  process.exitCode = 1;
} finally {
  rl.close();
}
