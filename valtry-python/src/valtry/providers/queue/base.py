"""Queue provider interfaces for direct or background email delivery.

No Redis or NoSQL dependency is required or introduced.
Developers may use DirectDeliveryQueue (default), implement a custom QueueProvider,
or dispatch to their own background worker infrastructure.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Optional

from valtry.config import RetryPolicy
from valtry.models import DeliveryResult, DeliveryStatus, EmailMessage
from valtry.providers.email.base import AsyncEmailProvider, EmailProvider


class QueueProvider(ABC):
    """Abstract interface for dispatching OTP email messages."""

    @abstractmethod
    def enqueue(
        self,
        message: EmailMessage,
        *,
        provider: EmailProvider,
        retry_policy: Optional[RetryPolicy] = None,
    ) -> DeliveryResult:
        """Deliver directly or enqueue the email message for background delivery."""


class AsyncQueueProvider(ABC):
    """Async abstract interface for dispatching OTP email messages."""

    @abstractmethod
    async def enqueue(
        self,
        message: EmailMessage,
        *,
        provider: AsyncEmailProvider,
        retry_policy: Optional[RetryPolicy] = None,
    ) -> DeliveryResult:
        """Deliver directly or enqueue the email message asynchronously."""


class DirectDeliveryQueue(QueueProvider):
    """Default synchronous direct delivery queue with retry policy support."""

    def enqueue(
        self,
        message: EmailMessage,
        *,
        provider: EmailProvider,
        retry_policy: Optional[RetryPolicy] = None,
    ) -> DeliveryResult:
        return provider.send_with_retry(message, retry_policy)


class AsyncDirectDeliveryQueue(AsyncQueueProvider):
    """Default async direct delivery queue with retry policy support."""

    async def enqueue(
        self,
        message: EmailMessage,
        *,
        provider: AsyncEmailProvider,
        retry_policy: Optional[RetryPolicy] = None,
    ) -> DeliveryResult:
        return await provider.send_with_retry(message, retry_policy)


class InMemoryBackgroundQueue(QueueProvider):
    """Simple test/dev queue that buffers messages and returns QUEUED status.

    NOT recommended for production durability; use DirectDeliveryQueue or a
    SQL-backed worker queue in production.
    """

    def __init__(self) -> None:
        self.pending: list[EmailMessage] = []

    def enqueue(
        self,
        message: EmailMessage,
        *,
        provider: EmailProvider,
        retry_policy: Optional[RetryPolicy] = None,
    ) -> DeliveryResult:
        self.pending.append(message)
        return DeliveryResult(
            success=True,
            provider=provider.name,
            status=DeliveryStatus.QUEUED,
            provider_response="queued_pending_delivery",
        )
