export const DEFAULT_HTML_TEMPLATE = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{{subject}}</title>
</head>
<body style="margin:0;padding:0;background-color:#f4f6f8;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#111827;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="padding:32px 16px;">
    <tr>
      <td align="center">
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:480px;background-color:#ffffff;border-radius:8px;padding:32px;border:1px solid #e5e7eb;">
          <tr>
            <td>
              <p style="margin:0 0 8px 0;font-size:13px;font-weight:600;color:#4f46e5;letter-spacing:0.04em;text-transform:uppercase;">{{senderName}}</p>
              <h1 style="margin:0 0 16px 0;font-size:20px;font-weight:600;color:#111827;">Your verification code</h1>
              <p style="margin:0 0 24px 0;font-size:15px;line-height:1.5;color:#374151;">Use the following one-time code to complete your <strong>{{purpose}}</strong> request:</p>
              <div style="margin:0 0 24px 0;padding:16px;background-color:#f9fafb;border:1px solid #e5e7eb;border-radius:6px;text-align:center;">
                <span style="font-size:32px;font-weight:700;letter-spacing:8px;color:#111827;font-family:'SFMono-Regular',Consolas,'Liberation Mono',Menlo,monospace;">{{otp}}</span>
              </div>
              <p style="margin:0 0 12px 0;font-size:14px;line-height:1.5;color:#4b5563;">This code expires in <strong>{{expiryMinutes}} minutes</strong> ({{expirySeconds}} seconds). Do not share it with anyone.</p>
              <p style="margin:24px 0 0 0;font-size:12px;line-height:1.5;color:#6b7280;border-top:1px solid #e5e7eb;padding-top:16px;">If you did not request this code, you can safely ignore this email.</p>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>`;

export const DEFAULT_TEXT_TEMPLATE = `{{senderName}}

Your one-time verification code for {{purpose}} is: {{otp}}

This code expires in {{expiryMinutes}} minutes ({{expirySeconds}} seconds).
Do not share this code with anyone.

If you did not request this code, you can safely ignore this email.`;

export function buildDefaultServiceConfig(env) {
  return {
    senderName: 'Valtry Verification',
    senderEmail: 'otp@example.com',
    emailSubject: 'Your verification code',
    emailHtmlTemplate: DEFAULT_HTML_TEMPLATE,
    emailTextTemplate: DEFAULT_TEXT_TEMPLATE,
    otpLength: 6,
    otpExpirySeconds: 300,
    resendCooldownSeconds: 60,
    maxVerifyAttempts: 5,
    dailyQuota: env.defaultDailyQuota,
    perRecipientHourlyLimit: env.rateLimitEmailPerHour,
    perRecipientDailyLimit: env.rateLimitEmailPerDay,
    allowedPurposes: ['signup', 'login', 'password_reset', 'email_change', 'verification'],
  };
}
