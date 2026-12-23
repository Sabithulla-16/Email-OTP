"""Optional framework integrations (FastAPI, Django, Flask)."""

from valtry.integrations.django import DjangoValtryService
from valtry.integrations.fastapi import create_otp_router
from valtry.integrations.flask import create_otp_blueprint

__all__ = [
    "DjangoValtryService",
    "create_otp_blueprint",
    "create_otp_router",
]
