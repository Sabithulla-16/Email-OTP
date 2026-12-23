"""EXPERIMENTAL (not live-tested): Optional FastAPI integration (requires `pip install valtry[fastapi]`)."""

from __future__ import annotations

from typing import Any, Callable, Optional

from valtry.client import AsyncValtry
from valtry.exceptions import (
    ConfigurationError,
    EmailProviderError,
    OTPError,
    RateLimitError,
    ValidationError,
)


def _import_fastapi():
    try:
        import fastapi  # type: ignore[import-untyped]
        import pydantic  # type: ignore[import-untyped]
        return fastapi, pydantic
    except ImportError as exc:
        raise ConfigurationError(
            "FastAPI integration requires fastapi and pydantic. "
            "Install with: pip install valtry[fastapi]"
        ) from exc


def create_otp_router(
    client_provider: Callable[[], AsyncValtry],
    *,
    prefix: str = "/otp",
    tags: Optional[list[str]] = None,
) -> Any:
    """Create a FastAPI APIRouter with async `/send`, `/resend`, and `/verify` endpoints."""
    fastapi, pydantic = _import_fastapi()
    router = fastapi.APIRouter(prefix=prefix, tags=tags or ["otp"])

    class SendRequest(pydantic.BaseModel):
        email: str
        purpose: str = "email_verification"
        language: Optional[str] = None

    class VerifyRequest(pydantic.BaseModel):
        email: str
        code: str
        purpose: str = "email_verification"

    class SendResponse(pydantic.BaseModel):
        success: bool
        otp_id: str
        purpose: str
        expires_at: str
        resend_available_at: str
        delivery_status: str
        generation: int
        message: str

    class VerifyResponse(pydantic.BaseModel):
        verified: bool
        purpose: str
        otp_id: Optional[str] = None
        verified_at: Optional[str] = None

    def _client_ip(request: Any) -> Optional[str]:
        return request.client.host if getattr(request, "client", None) else None

    @router.post("/send", response_model=SendResponse, status_code=202)
    async def send_otp(
        payload: SendRequest,
        request: fastapi.Request,
        valtry: AsyncValtry = fastapi.Depends(client_provider),
    ) -> SendResponse:
        try:
            result = await valtry.send_otp(
                payload.email,
                purpose=payload.purpose,
                ip_address=_client_ip(request),
                language=payload.language,
            )
            return SendResponse(
                success=result.success,
                otp_id=result.otp_id,
                purpose=result.purpose,
                expires_at=result.expires_at.isoformat(),
                resend_available_at=result.resend_available_at.isoformat(),
                delivery_status=result.delivery_status.value,
                generation=result.generation,
                message=result.message,
            )
        except ValidationError as exc:
            raise fastapi.HTTPException(status_code=400, detail=exc.safe_message) from exc
        except RateLimitError as exc:
            headers = {"Retry-After": str(exc.retry_after_seconds)} if exc.retry_after_seconds else {}
            raise fastapi.HTTPException(status_code=429, detail=exc.safe_message, headers=headers) from exc
        except EmailProviderError as exc:
            raise fastapi.HTTPException(status_code=502, detail=exc.safe_message) from exc

    @router.post("/resend", response_model=SendResponse, status_code=202)
    async def resend_otp(
        payload: SendRequest,
        request: fastapi.Request,
        valtry: AsyncValtry = fastapi.Depends(client_provider),
    ) -> SendResponse:
        try:
            result = await valtry.resend_otp(
                payload.email,
                purpose=payload.purpose,
                ip_address=_client_ip(request),
                language=payload.language,
            )
            return SendResponse(
                success=result.success,
                otp_id=result.otp_id,
                purpose=result.purpose,
                expires_at=result.expires_at.isoformat(),
                resend_available_at=result.resend_available_at.isoformat(),
                delivery_status=result.delivery_status.value,
                generation=result.generation,
                message=result.message,
            )
        except ValidationError as exc:
            raise fastapi.HTTPException(status_code=400, detail=exc.safe_message) from exc
        except RateLimitError as exc:
            headers = {"Retry-After": str(exc.retry_after_seconds)} if exc.retry_after_seconds else {}
            raise fastapi.HTTPException(status_code=429, detail=exc.safe_message, headers=headers) from exc
        except EmailProviderError as exc:
            raise fastapi.HTTPException(status_code=502, detail=exc.safe_message) from exc

    @router.post("/verify", response_model=VerifyResponse)
    async def verify_otp(
        payload: VerifyRequest,
        request: fastapi.Request,
        valtry: AsyncValtry = fastapi.Depends(client_provider),
    ) -> VerifyResponse:
        try:
            result = await valtry.verify_otp(
                payload.email,
                payload.code,
                purpose=payload.purpose,
                ip_address=_client_ip(request),
            )
            return VerifyResponse(
                verified=result.verified,
                purpose=result.purpose,
                otp_id=result.otp_id,
                verified_at=result.verified_at.isoformat() if result.verified_at else None,
            )
        except ValidationError as exc:
            raise fastapi.HTTPException(status_code=400, detail=exc.safe_message) from exc
        except RateLimitError as exc:
            headers = {"Retry-After": str(exc.retry_after_seconds)} if exc.retry_after_seconds else {}
            raise fastapi.HTTPException(status_code=429, detail=exc.safe_message, headers=headers) from exc
        except OTPError as exc:
            raise fastapi.HTTPException(status_code=400, detail=exc.safe_message) from exc

    return router
