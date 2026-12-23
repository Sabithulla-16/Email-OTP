"""Constant-time OTP verification helper."""

from __future__ import annotations

from valtry.core.security import constant_time_equals, hash_otp


class OTPVerifier:
    """Verifies candidate OTP codes against generation-bound HMAC hashes."""

    def __init__(self, secret_key: str) -> None:
        self._secret_key = secret_key

    def compute_hash(
        self,
        *,
        project_id: str,
        otp_id: str,
        generation: int,
        code: str,
        case_sensitive: bool = False,
    ) -> str:
        return hash_otp(
            self._secret_key,
            project_id=project_id,
            otp_id=otp_id,
            generation=generation,
            code=code,
            case_sensitive=case_sensitive,
        )

    def matches(
        self,
        *,
        expected_hash: str,
        project_id: str,
        otp_id: str,
        generation: int,
        candidate_code: str,
        case_sensitive: bool = False,
    ) -> bool:
        candidate_hash = self.compute_hash(
            project_id=project_id,
            otp_id=otp_id,
            generation=generation,
            code=candidate_code,
            case_sensitive=case_sensitive,
        )
        return constant_time_equals(expected_hash, candidate_hash)
