"""FastAPI integration example (`pip install valtry[fastapi]`)."""

import os

from fastapi import FastAPI

from valtry import AsyncValtry, DeliveryResult, DeliveryStatus, EmailMessage, ValtryConfig
from valtry.integrations.fastapi import create_otp_router
from valtry.providers.email import AsyncEmailProvider
from valtry.providers.storage import AsyncSQLiteStore


class DevAsyncMailer(AsyncEmailProvider):
    name = "dev"

    async def send(self, message: EmailMessage) -> DeliveryResult:
        return DeliveryResult(success=True, provider=self.name, status=DeliveryStatus.SENT)


valtry_client = AsyncValtry(
    email_provider=DevAsyncMailer(),
    otp_store=AsyncSQLiteStore("sqlite:///valtry_fastapi.db"),
    config=ValtryConfig(
        project_id="fastapi-demo",
        secret_key=os.environ.get("VALTRY_SECRET_KEY", "change-me-to-a-long-random-secret"),
    ),
)

app = FastAPI(title="Valtry FastAPI Demo")
app.include_router(create_otp_router(lambda: valtry_client))
