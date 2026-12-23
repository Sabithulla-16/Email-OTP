"""Hosted Valtry Cloud API client (Mode B).

This client is completely separate from the self-hosted OTP engine.
It communicates with a future Valtry Cloud API over HTTPS using stdlib
urllib (sync) or optional httpx (async).
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from valtry.exceptions import ConfigurationError, HostedAPIError
from valtry.models import DeliveryStatus, SendOTPResult, UsageInfo, VerifyOTPResult

DEFAULT_HOSTED_BASE_URL = "https://api.valtry.dev/v1"


def _parse_iso(value: Optional[str]) -> datetime:
    if not value:
        return datetime.now(timezone.utc)
    normalized = value.replace("Z", "+00:00")
    dt = datetime.fromisoformat(normalized)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


class HostedValtryClient:
    """Synchronous HTTP client for Valtry Cloud."""

    def __init__(
        self,
        api_key: str,
        *,
        base_url: str = DEFAULT_HOSTED_BASE_URL,
        timeout_seconds: float = 15.0,
    ) -> None:
        if not api_key or not api_key.strip():
            raise ConfigurationError("api_key is required for HostedValtryClient.")
        self._api_key = api_key.strip()
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds

    def __repr__(self) -> str:
        return f"HostedValtryClient(base_url={self.base_url!r}, api_key=<redacted>)"

    def _request(self, method: str, path: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        url = f"{self.base_url}{path}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {
            "X-API-Key": self._api_key,
            "Accept": "application/json",
            "User-Agent": "valtry-python/0.1.0",
        }
        if data is not None:
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            body_text = exc.read().decode("utf-8", errors="ignore")
            try:
                err_json = json.loads(body_text) if body_text else {}
                message = err_json.get("error", {}).get("message") or err_json.get("message") or f"HTTP {exc.code}"
                code = err_json.get("error", {}).get("code") or "hosted_api_error"
            except json.JSONDecodeError:
                message = f"HTTP {exc.code}"
                code = "hosted_api_error"
            raise HostedAPIError(message, status_code=exc.code, code=code) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise HostedAPIError("Failed to reach Valtry Hosted API.") from exc

    def send_otp(
        self,
        email: str,
        *,
        purpose: str = "email_verification",
        language: Optional[str] = None,
    ) -> SendOTPResult:
        payload: Dict[str, Any] = {"email": email, "purpose": purpose}
        if language:
            payload["language"] = language
        data = self._request("POST", "/otp/send", payload)
        return SendOTPResult(
            success=bool(data.get("success", True)),
            otp_id=str(data.get("otp_id", data.get("requestId", ""))),
            purpose=purpose,
            expires_at=_parse_iso(data.get("expires_at") or data.get("expiresAt")),
            resend_available_at=_parse_iso(
                data.get("resend_available_at") or data.get("resendAvailableAt")
            ),
            delivery_status=DeliveryStatus(data.get("delivery_status", "queued")),
            generation=int(data.get("generation", 1)),
            resend_count=int(data.get("resend_count", 0)),
            message_id=data.get("message_id"),
            message=str(data.get("message", "Verification code sent.")),
        )

    def resend_otp(self, email: str, *, purpose: str = "email_verification") -> SendOTPResult:
        data = self._request("POST", "/otp/resend", {"email": email, "purpose": purpose})
        return SendOTPResult(
            success=bool(data.get("success", True)),
            otp_id=str(data.get("otp_id", data.get("requestId", ""))),
            purpose=purpose,
            expires_at=_parse_iso(data.get("expires_at") or data.get("expiresAt")),
            resend_available_at=_parse_iso(
                data.get("resend_available_at") or data.get("resendAvailableAt")
            ),
            delivery_status=DeliveryStatus(data.get("delivery_status", "queued")),
            generation=int(data.get("generation", 1)),
            resend_count=int(data.get("resend_count", 1)),
            message_id=data.get("message_id"),
            message=str(data.get("message", "Verification code resent.")),
        )

    def verify_otp(
        self, email: str, code: str, *, purpose: str = "email_verification"
    ) -> VerifyOTPResult:
        data = self._request(
            "POST", "/otp/verify", {"email": email, "code": code, "purpose": purpose}
        )
        return VerifyOTPResult(
            verified=bool(data.get("verified", False)),
            purpose=purpose,
            otp_id=data.get("otp_id") or data.get("requestId"),
            verified_at=_parse_iso(data.get("verified_at")) if data.get("verified_at") else None,
        )

    def get_usage(self) -> UsageInfo:
        data = self._request("GET", "/usage")
        return UsageInfo(
            project_id=str(data.get("project_id", "default")),
            period=str(data.get("period", "daily")),
            sent_count=int(data.get("sent_count", 0)),
            verified_count=int(data.get("verified_count", 0)),
            limit=data.get("limit"),
            remaining=data.get("remaining"),
        )


class AsyncHostedValtryClient:
    """Asynchronous HTTP client for Valtry Cloud (requires `pip install valtry[hosted]`)."""

    def __init__(
        self,
        api_key: str,
        *,
        base_url: str = DEFAULT_HOSTED_BASE_URL,
        timeout_seconds: float = 15.0,
    ) -> None:
        if not api_key or not api_key.strip():
            raise ConfigurationError("api_key is required for AsyncHostedValtryClient.")
        self._api_key = api_key.strip()
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds

    def __repr__(self) -> str:
        return f"AsyncHostedValtryClient(base_url={self.base_url!r}, api_key=<redacted>)"

    async def _request(self, method: str, path: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        try:
            import httpx  # type: ignore[import-untyped]
        except ImportError as exc:
            raise ConfigurationError(
                "AsyncHostedValtryClient requires httpx. Install with: pip install valtry[hosted]"
            ) from exc

        headers = {
            "X-API-Key": self._api_key,
            "Accept": "application/json",
            "User-Agent": "valtry-python/0.1.0",
        }
        try:
            async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                resp = await client.request(
                    method, f"{self.base_url}{path}", json=payload, headers=headers
                )
        except httpx.HTTPError as exc:
            raise HostedAPIError("Failed to reach Valtry Hosted API.") from exc

        if resp.status_code >= 400:
            try:
                err_json = resp.json()
                message = err_json.get("error", {}).get("message") or err_json.get("message") or f"HTTP {resp.status_code}"
                code = err_json.get("error", {}).get("code") or "hosted_api_error"
            except Exception:
                message = f"HTTP {resp.status_code}"
                code = "hosted_api_error"
            raise HostedAPIError(message, status_code=resp.status_code, code=code)
        return resp.json() if resp.content else {}

    async def send_otp(
        self,
        email: str,
        *,
        purpose: str = "email_verification",
        language: Optional[str] = None,
    ) -> SendOTPResult:
        payload: Dict[str, Any] = {"email": email, "purpose": purpose}
        if language:
            payload["language"] = language
        data = await self._request("POST", "/otp/send", payload)
        return SendOTPResult(
            success=bool(data.get("success", True)),
            otp_id=str(data.get("otp_id", data.get("requestId", ""))),
            purpose=purpose,
            expires_at=_parse_iso(data.get("expires_at") or data.get("expiresAt")),
            resend_available_at=_parse_iso(
                data.get("resend_available_at") or data.get("resendAvailableAt")
            ),
            delivery_status=DeliveryStatus(data.get("delivery_status", "queued")),
            generation=int(data.get("generation", 1)),
            resend_count=int(data.get("resend_count", 0)),
            message_id=data.get("message_id"),
            message=str(data.get("message", "Verification code sent.")),
        )

    async def verify_otp(
        self, email: str, code: str, *, purpose: str = "email_verification"
    ) -> VerifyOTPResult:
        data = await self._request(
            "POST", "/otp/verify", {"email": email, "code": code, "purpose": purpose}
        )
        return VerifyOTPResult(
            verified=bool(data.get("verified", False)),
            purpose=purpose,
            otp_id=data.get("otp_id") or data.get("requestId"),
            verified_at=_parse_iso(data.get("verified_at")) if data.get("verified_at") else None,
        )

    async def get_usage(self) -> UsageInfo:
        data = await self._request("GET", "/usage")
        return UsageInfo(
            project_id=str(data.get("project_id", "default")),
            period=str(data.get("period", "daily")),
            sent_count=int(data.get("sent_count", 0)),
            verified_count=int(data.get("verified_count", 0)),
            limit=data.get("limit"),
            remaining=data.get("remaining"),
        )
