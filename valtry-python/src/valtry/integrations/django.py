"""Optional Django integration (requires `pip install valtry[django]`).

Provides a `DjangoValtryService` helper that integrates with Django settings
(`VALTRY = {...}`) and supports registration, login, and password reset flows.
"""

from __future__ import annotations

from typing import Any, Mapping, Optional

from valtry.client import Valtry
from valtry.config import EmailConfig, OTPPolicy, ValtryConfig
from valtry.exceptions import ConfigurationError
from valtry.models import OTPPurpose, SendOTPResult, VerifyOTPResult
from valtry.providers.email.base import EmailProvider
from valtry.providers.email.smtp import SMTPConfig, SMTPProvider
from valtry.providers.storage.base import OTPStore
from valtry.providers.storage.sqlite import SQLiteStore


def _build_default_store_from_settings(valtry_settings: Mapping[str, Any]) -> OTPStore:
    if "OTP_STORE" in valtry_settings and valtry_settings["OTP_STORE"] is not None:
        return valtry_settings["OTP_STORE"]
    db_url = valtry_settings.get("DATABASE_URL")
    if db_url:
        if db_url.startswith(("postgresql://", "postgres://", "postgresql+")):
            from valtry.providers.storage.postgres import PostgreSQLStore
            return PostgreSQLStore(db_url)
        if db_url.startswith(("mysql://", "mysql+")):
            from valtry.providers.storage.mysql import MySQLStore
            return MySQLStore(db_url)
        return SQLiteStore(db_url)
    return SQLiteStore("sqlite:///valtry.db")


def _build_default_email_from_settings(valtry_settings: Mapping[str, Any]) -> EmailProvider:
    if "EMAIL_PROVIDER" in valtry_settings and valtry_settings["EMAIL_PROVIDER"] is not None:
        return valtry_settings["EMAIL_PROVIDER"]
    smtp_cfg = valtry_settings.get("SMTP")
    if isinstance(smtp_cfg, SMTPConfig):
        return SMTPProvider(smtp_cfg)
    if isinstance(smtp_cfg, Mapping):
        return SMTPProvider(SMTPConfig(**smtp_cfg))
    raise ConfigurationError(
        "Django VALTRY settings must define EMAIL_PROVIDER or SMTP configuration."
    )


class DjangoValtryService:
    """High-level Django service for registration, login, and password-reset OTPs."""

    def __init__(self, client: Valtry) -> None:
        self.client = client

    @classmethod
    def from_django_settings(cls, settings_obj: Any = None) -> "DjangoValtryService":
        if settings_obj is None:
            try:
                from django.conf import settings as django_settings  # type: ignore[import-untyped]
                settings_obj = django_settings
            except ImportError as exc:
                raise ConfigurationError(
                    "Django integration requires Django. Install with: pip install valtry[django]"
                ) from exc

        cfg = getattr(settings_obj, "VALTRY", None)
        if not isinstance(cfg, Mapping):
            raise ConfigurationError("settings.VALTRY dictionary is required.")

        store = _build_default_store_from_settings(cfg)
        provider = _build_default_email_from_settings(cfg)
        email_cfg = cfg.get("EMAIL_CONFIG") or EmailConfig(
            from_email=cfg.get("FROM_EMAIL", "no-reply@example.com"),
            from_name=cfg.get("FROM_NAME", "Valtry"),
            app_name=cfg.get("APP_NAME", "Valtry"),
        )
        otp_policy = cfg.get("OTP_POLICY") or OTPPolicy()
        valtry_config = ValtryConfig(
            project_id=cfg.get("PROJECT_ID", "django"),
            secret_key=cfg.get("SECRET_KEY"),
            otp_policy=otp_policy,
            email_config=email_cfg,
            enumeration_safe_errors=bool(cfg.get("ENUMERATION_SAFE_ERRORS", True)),
        )
        return cls(Valtry(email_provider=provider, otp_store=store, config=valtry_config))

    def send_registration_otp(self, email: str, *, ip_address: Optional[str] = None) -> SendOTPResult:
        return self.client.send_otp(email, purpose=OTPPurpose.REGISTRATION.value, ip_address=ip_address)

    def verify_registration_otp(self, email: str, code: str, *, ip_address: Optional[str] = None) -> VerifyOTPResult:
        return self.client.verify_otp(email, code, purpose=OTPPurpose.REGISTRATION.value, ip_address=ip_address)

    def send_login_otp(self, email: str, *, ip_address: Optional[str] = None) -> SendOTPResult:
        return self.client.send_otp(email, purpose=OTPPurpose.LOGIN.value, ip_address=ip_address)

    def verify_login_otp(self, email: str, code: str, *, ip_address: Optional[str] = None) -> VerifyOTPResult:
        return self.client.verify_otp(email, code, purpose=OTPPurpose.LOGIN.value, ip_address=ip_address)

    def send_password_reset_otp(self, email: str, *, ip_address: Optional[str] = None) -> SendOTPResult:
        return self.client.send_otp(email, purpose=OTPPurpose.PASSWORD_RESET.value, ip_address=ip_address)

    def verify_password_reset_otp(self, email: str, code: str, *, ip_address: Optional[str] = None) -> VerifyOTPResult:
        return self.client.verify_otp(email, code, purpose=OTPPurpose.PASSWORD_RESET.value, ip_address=ip_address)
