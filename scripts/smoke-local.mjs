// End-to-end local smoke test against a running Valtry API server (default http://127.0.0.1:3000)
// Usage: npm run smoke
import Database from 'better-sqlite3';

const baseUrl = process.env.VALTRY_BASE_URL || 'http://127.0.0.1:3000';
const adminKey = process.env.ADMIN_API_KEY;
const dbPath = process.env.DATABASE_PATH || './valtry.db';

if (!adminKey) {
  console.error('Missing ADMIN_API_KEY. Ensure .env exists.');
  process.exit(1);
}

async function call(method, path, { headers = {}, body } = {}) {
  const res = await fetch(`${baseUrl}${path}`, {
    method,
    headers: {
      ...(body ? { 'Content-Type': 'application/json' } : {}),
      ...headers,
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const json = await res.json();
  if (!res.ok) {
    throw new Error(`${method} ${path} failed (${res.status}): ${JSON.stringify(json)}`);
  }
  return json;
}

const health = await call('GET', '/api/v1/health');
console.log('1. Health:', health);

const created = await call('POST', '/api/v1/admin/clients', {
  headers: { 'X-Admin-Key': adminKey },
  body: { name: 'Local Smoke Test' },
});
console.log('2. Client created:', created.client.id, '(prefix:', created.client.keyPrefix + ')');

const sent = await call('POST', '/api/v1/otp/send', {
  headers: { 'X-API-Key': created.apiKey },
  body: { email: 'smoke-test@example.com', purpose: 'signup' },
});
console.log('3. OTP queued:', sent);

const db = new Database(dbPath, { readonly: true });
const job = db
  .prepare('SELECT id, status, text_body FROM email_jobs WHERE otp_request_id = ? ORDER BY created_at DESC LIMIT 1')
  .get(sent.requestId);
db.close();

const otpCode = (job?.text_body?.match(/\b(\d{4,10})\b/) || [])[1];
if (!otpCode) {
  throw new Error('Could not find OTP code in queued email job');
}
console.log('4. Queued email job:', job.id, '| status:', job.status, '| code:', otpCode);

const verified = await call('POST', '/api/v1/otp/verify', {
  headers: { 'X-API-Key': created.apiKey },
  body: { requestId: sent.requestId, code: otpCode },
});
console.log('5. OTP verified:', verified);

const usage = await call('GET', '/api/v1/admin/usage', {
  headers: { 'X-Admin-Key': adminKey },
});
console.log('6. Usage summary:', usage.queue, usage.global);
