// Example Node.js client integration for Valtry OTP Backend
// Requires Node.js 22+ (uses built-in fetch).

const VALTRY_BASE_URL = process.env.VALTRY_BASE_URL || 'https://api.example.com';
const VALTRY_API_KEY = process.env.VALTRY_API_KEY;

if (!VALTRY_API_KEY) {
  console.error('Set VALTRY_API_KEY environment variable (e.g. vlt_live_...)');
  process.exit(1);
}

async function valtryRequest(path, payload) {
  const res = await fetch(`${VALTRY_BASE_URL}${path}`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-API-Key': VALTRY_API_KEY,
    },
    body: JSON.stringify(payload),
  });

  const data = await res.json();
  if (!res.ok) {
    const err = new Error(data?.error?.message || `HTTP ${res.status}`);
    err.status = res.status;
    err.code = data?.error?.code;
    throw err;
  }
  return data;
}

export async function sendOtp(email, purpose = 'signup') {
  return valtryRequest('/api/v1/otp/send', { email, purpose });
}

export async function verifyOtp(requestId, code) {
  return valtryRequest('/api/v1/otp/verify', { requestId, code });
}

export async function resendOtp(requestId) {
  return valtryRequest('/api/v1/otp/resend', { requestId });
}

// Example usage:
// const { requestId, expiresIn } = await sendOtp('user@example.com', 'signup');
// const { verified } = await verifyOtp(requestId, '123456');
