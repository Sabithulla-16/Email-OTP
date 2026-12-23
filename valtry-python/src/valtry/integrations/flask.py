"""EXPERIMENTAL (not live-tested): Optional Flask integration (requires `pip install valtry[flask]`)."""

from __future__ import annotations

from typing import Any

from valtry.client import Valtry
from valtry.exceptions import (
    ConfigurationError,
    EmailProviderError,
    OTPError,
    RateLimitError,
    ValidationError,
)


def create_otp_blueprint(
    client: Valtry,
    *,
    name: str = "valtry_otp",
    url_prefix: str = "/otp",
) -> Any:
    """Create a Flask Blueprint exposing `/send`, `/resend`, and `/verify` routes."""
    try:
        from flask import Blueprint, jsonify, request  # type: ignore[import-untyped]
    except ImportError as exc:
        raise ConfigurationError(
            "Flask integration requires Flask. Install with: pip install valtry[flask]"
        ) from exc

    bp = Blueprint(name, __name__, url_prefix=url_prefix)

    @bp.post("/send")
    def send_otp() -> Any:
        data = request.get_json(silent=True) or {}
        try:
            res = client.send_otp(
                data.get("email", ""),
                purpose=data.get("purpose", "email_verification"),
                ip_address=request.remote_addr,
                language=data.get("language"),
            )
            return jsonify(
                {
                    "success": res.success,
                    "otp_id": res.otp_id,
                    "purpose": res.purpose,
                    "expires_at": res.expires_at.isoformat(),
                    "resend_available_at": res.resend_available_at.isoformat(),
                    "delivery_status": res.delivery_status.value,
                    "generation": res.generation,
                    "message": res.message,
                }
            ), 202
        except ValidationError as exc:
            return jsonify({"error": exc.code, "message": exc.safe_message}), 400
        except RateLimitError as exc:
            resp = jsonify({"error": exc.code, "message": exc.safe_message})
            if exc.retry_after_seconds:
                resp.headers["Retry-After"] = str(exc.retry_after_seconds)
            return resp, 429
        except EmailProviderError as exc:
            return jsonify({"error": exc.code, "message": exc.safe_message}), 502

    @bp.post("/resend")
    def resend_otp() -> Any:
        data = request.get_json(silent=True) or {}
        try:
            res = client.resend_otp(
                data.get("email", ""),
                purpose=data.get("purpose", "email_verification"),
                ip_address=request.remote_addr,
                language=data.get("language"),
            )
            return jsonify(
                {
                    "success": res.success,
                    "otp_id": res.otp_id,
                    "purpose": res.purpose,
                    "expires_at": res.expires_at.isoformat(),
                    "resend_available_at": res.resend_available_at.isoformat(),
                    "delivery_status": res.delivery_status.value,
                    "generation": res.generation,
                    "message": res.message,
                }
            ), 202
        except ValidationError as exc:
            return jsonify({"error": exc.code, "message": exc.safe_message}), 400
        except RateLimitError as exc:
            resp = jsonify({"error": exc.code, "message": exc.safe_message})
            if exc.retry_after_seconds:
                resp.headers["Retry-After"] = str(exc.retry_after_seconds)
            return resp, 429
        except EmailProviderError as exc:
            return jsonify({"error": exc.code, "message": exc.safe_message}), 502

    @bp.post("/verify")
    def verify_otp() -> Any:
        data = request.get_json(silent=True) or {}
        try:
            res = client.verify_otp(
                data.get("email", ""),
                data.get("code", ""),
                purpose=data.get("purpose", "email_verification"),
                ip_address=request.remote_addr,
            )
            return jsonify(
                {
                    "verified": res.verified,
                    "purpose": res.purpose,
                    "otp_id": res.otp_id,
                    "verified_at": res.verified_at.isoformat() if res.verified_at else None,
                }
            ), 200
        except ValidationError as exc:
            return jsonify({"error": exc.code, "message": exc.safe_message}), 400
        except RateLimitError as exc:
            resp = jsonify({"error": exc.code, "message": exc.safe_message})
            if exc.retry_after_seconds:
                resp.headers["Retry-After"] = str(exc.retry_after_seconds)
            return resp, 429
        except OTPError as exc:
            return jsonify({"error": exc.code, "message": exc.safe_message}), 400

    return bp
