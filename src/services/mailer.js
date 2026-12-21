import nodemailer from 'nodemailer';

function sanitizeHeaderValue(value) {
  return String(value).replace(/[\r\n]/g, ' ').trim();
}

export function createMailer(env, { testSink = null } = {}) {
  if (env.mailTransport === 'test') {
    return {
      mode: 'test',
      async sendMail(job) {
        const messageId = `<test-${job.id}@valtry.local>`;
        if (typeof testSink === 'function') {
          await testSink({ ...job, messageId });
        }
        return {
          messageId,
          response: '250 2.0.0 OK (test mode - no real email sent)',
        };
      },
      async verify() {
        return true;
      },
      close() {},
    };
  }

  const transportConfig = {
    host: env.smtpHost,
    port: env.smtpPort,
    secure: env.smtpSecure,
    name: env.smtpEhloName,
    connectionTimeout: env.smtpTimeoutMs,
    greetingTimeout: env.smtpTimeoutMs,
    socketTimeout: env.smtpTimeoutMs,
    ignoreTLS: env.smtpIgnoreTls,
    tls: {
      // On loopback Postfix (127.0.0.1), opportunistic TLS may use a cert for mail.example.com
      rejectUnauthorized: env.smtpHost !== '127.0.0.1' && env.smtpHost !== '::1',
    },
  };

  if (env.smtpUser && env.smtpPass) {
    transportConfig.auth = {
      user: env.smtpUser,
      pass: env.smtpPass,
    };
  }

  const transporter = nodemailer.createTransport(transportConfig);

  return {
    mode: 'smtp',
    async sendMail(job) {
      const fromName = sanitizeHeaderValue(job.sender_name);
      const fromEmail = sanitizeHeaderValue(job.sender_email);
      const info = await transporter.sendMail({
        from: { name: fromName, address: fromEmail },
        to: sanitizeHeaderValue(job.recipient_email),
        subject: sanitizeHeaderValue(job.subject),
        text: job.text_body,
        html: job.html_body,
        headers: {
          'Auto-Submitted': 'auto-generated',
          'X-Auto-Response-Suppress': 'OOF, AutoReply',
        },
      });
      return {
        messageId: info.messageId || null,
        response: info.response || null,
      };
    },
    async verify() {
      return transporter.verify();
    },
    close() {
      transporter.close();
    },
  };
}
