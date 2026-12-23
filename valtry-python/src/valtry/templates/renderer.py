"""Multi-language HTML and plain-text OTP email template renderer."""

from __future__ import annotations

import html
from dataclasses import dataclass
from typing import Dict, Mapping, Optional

from valtry.config import EmailConfig


@dataclass(frozen=True)
class RenderedTemplate:
    """Rendered email subject, plain-text body, and HTML body."""

    subject: str
    text_body: str
    html_body: str


_DEFAULT_TRANSLATIONS: Dict[str, Dict[str, str]] = {
    "en": {
        "subject": "Your {app_name} verification code",
        "heading": "Verification code",
        "intro": "Use the code below to complete your {purpose_label} request for {app_name}.",
        "expiry": "This code expires in {expires_minutes} minutes.",
        "ignore": "If you did not request this code, you can safely ignore this email.",
    },
    "es": {
        "subject": "Tu código de verificación de {app_name}",
        "heading": "Código de verificación",
        "intro": "Usa el siguiente código para completar tu solicitud de {purpose_label} en {app_name}.",
        "expiry": "Este código caduca en {expires_minutes} minutos.",
        "ignore": "Si no solicitaste este código, puedes ignorar este correo.",
    },
    "fr": {
        "subject": "Votre code de vérification {app_name}",
        "heading": "Code de vérification",
        "intro": "Utilisez le code ci-dessous pour finaliser votre demande de {purpose_label} sur {app_name}.",
        "expiry": "Ce code expire dans {expires_minutes} minutes.",
        "ignore": "Si vous n'êtes pas à l'origine de cette demande, ignorez cet e-mail.",
    },
    "de": {
        "subject": "Ihr {app_name}-Bestätigungscode",
        "heading": "Bestätigungscode",
        "intro": "Verwenden Sie den folgenden Code für Ihre {purpose_label}-Anfrage bei {app_name}.",
        "expiry": "Dieser Code ist {expires_minutes} Minuten gültig.",
        "ignore": "Falls Sie diesen Code nicht angefordert haben, können Sie diese E-Mail ignorieren.",
    },
}

_DEFAULT_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="{language}">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{subject_escaped}</title>
</head>
<body style="margin:0;padding:24px;background-color:#f4f6f8;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#111827;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:520px;margin:0 auto;background:#ffffff;border-radius:10px;border:1px solid #e5e7eb;overflow:hidden;">
    <tr>
      <td style="padding:28px 32px;">
        <p style="margin:0 0 8px;font-size:13px;font-weight:600;color:#6b7280;letter-spacing:0.04em;text-transform:uppercase;">{app_name_escaped}</p>
        <h1 style="margin:0 0 16px;font-size:22px;font-weight:700;color:#111827;">{heading_escaped}</h1>
        <p style="margin:0 0 20px;font-size:15px;line-height:1.5;color:#374151;">{intro_escaped}</p>
        <div style="margin:0 0 20px;padding:18px 20px;background:#f9fafb;border:1px solid #e5e7eb;border-radius:8px;text-align:center;">
          <span style="font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:32px;font-weight:700;letter-spacing:0.25em;color:#111827;">{code_escaped}</span>
        </div>
        <p style="margin:0 0 8px;font-size:14px;color:#4b5563;">{expiry_escaped}</p>
        <p style="margin:0;font-size:13px;color:#6b7280;">{ignore_escaped}</p>
      </td>
    </tr>
  </table>
</body>
</html>"""

_DEFAULT_TEXT_TEMPLATE = (
    "{app_name} — {heading}\n\n"
    "{intro}\n\n"
    "{code}\n\n"
    "{expiry}\n"
    "{ignore}\n"
)


class _SafeFormatDict(dict):
    def __missing__(self, key: str) -> str:
        return "{" + key + "}"


class TemplateRenderer:
    """Renders localized, branded HTML and plain-text OTP emails."""

    def __init__(
        self,
        email_config: Optional[EmailConfig] = None,
        *,
        html_template: Optional[str] = None,
        text_template: Optional[str] = None,
        subject_template: Optional[str] = None,
    ) -> None:
        self._email_config = email_config or EmailConfig()
        self._custom_html = html_template
        self._custom_text = text_template
        self._custom_subject = subject_template

    def render(
        self,
        *,
        code: str,
        purpose: str,
        expires_seconds: int,
        language: Optional[str] = None,
        subject_override: Optional[str] = None,
        variables: Optional[Mapping[str, object]] = None,
    ) -> RenderedTemplate:
        lang = (language or self._email_config.default_language or "en").lower()
        strings = _DEFAULT_TRANSLATIONS.get(lang, _DEFAULT_TRANSLATIONS["en"])

        expires_minutes = max(1, (expires_seconds + 59) // 60)
        purpose_label = purpose.replace("_", " ").replace("-", " ")

        ctx = _SafeFormatDict(
            app_name=self._email_config.app_name,
            code=code,
            purpose=purpose,
            purpose_label=purpose_label,
            expires_seconds=expires_seconds,
            expires_minutes=expires_minutes,
            language=lang,
        )
        if variables:
            ctx.update(variables)

        subject_tmpl = (
            subject_override
            or self._email_config.subject_templates.get(purpose)
            or self._custom_subject
            or strings["subject"]
        )
        subject = subject_tmpl.format_map(ctx)

        heading = strings["heading"].format_map(ctx)
        intro = strings["intro"].format_map(ctx)
        expiry = strings["expiry"].format_map(ctx)
        ignore = strings["ignore"].format_map(ctx)

        full_ctx = _SafeFormatDict(ctx)
        full_ctx.update(
            subject=subject,
            subject_escaped=html.escape(subject),
            app_name_escaped=html.escape(str(ctx["app_name"])),
            heading=heading,
            heading_escaped=html.escape(heading),
            intro=intro,
            intro_escaped=html.escape(intro),
            code_escaped=html.escape(str(ctx["code"])),
            expiry=expiry,
            expiry_escaped=html.escape(expiry),
            ignore=ignore,
            ignore_escaped=html.escape(ignore),
        )

        # Escape user-provided placeholder values inside default HTML template.
        if self._custom_html is not None:
            escaped_custom = _SafeFormatDict(
                {k: html.escape(str(v)) for k, v in full_ctx.items()}
            )
            html_body = self._custom_html.format_map(escaped_custom)
        else:
            html_body = _DEFAULT_HTML_TEMPLATE.format_map(full_ctx)

        text_tmpl = self._custom_text if self._custom_text is not None else _DEFAULT_TEXT_TEMPLATE
        text_body = text_tmpl.format_map(full_ctx)

        return RenderedTemplate(subject=subject, text_body=text_body, html_body=html_body)
