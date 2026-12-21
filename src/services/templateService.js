const HTML_ESCAPE_MAP = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
};

export function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (ch) => HTML_ESCAPE_MAP[ch]);
}

function stripHeaderControls(value) {
  return String(value).replace(/[\r\n]/g, ' ').trim();
}

export function renderTemplate(template, variables, { htmlEscape = false } = {}) {
  return String(template).replace(/\{\{\s*([a-zA-Z0-9_]+)\s*\}\}/g, (match, key) => {
    if (!Object.prototype.hasOwnProperty.call(variables, key)) {
      return '';
    }
    const raw = variables[key];
    return htmlEscape ? escapeHtml(raw) : String(raw);
  });
}

export function buildOtpEmail({ config, otp, purpose, expirySeconds }) {
  const expiryMinutes = Math.max(1, Math.round(expirySeconds / 60));
  const variables = {
    otp,
    purpose: purpose.replace(/_/g, ' '),
    expirySeconds,
    expiryMinutes,
    senderName: stripHeaderControls(config.senderName),
    subject: stripHeaderControls(config.emailSubject),
  };

  return {
    senderName: variables.senderName,
    senderEmail: stripHeaderControls(config.senderEmail),
    subject: renderTemplate(config.emailSubject, variables, { htmlEscape: false }).replace(/[\r\n]/g, ' '),
    htmlBody: renderTemplate(config.emailHtmlTemplate, variables, { htmlEscape: true }),
    textBody: renderTemplate(config.emailTextTemplate, variables, { htmlEscape: false }),
  };
}
