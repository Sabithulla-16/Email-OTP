"""Standardized EmailProvider and AsyncEmailProvider interfaces."""

from __future__ import annotations

import asyncio
import time
from abc import ABC, abstractmethod
from typing import Optional

from valtry.config import RetryPolicy
from valtry.exceptions import EmailProviderError
from valtry.models import DeliveryResult, EmailMessage


class EmailProvider(ABC):
    """Abstract base class for synchronous email providers."""

    name: str = "custom"

    @abstractmethod
    def send(self, message: EmailMessage) -> DeliveryResult:
        """Send an email message and return a standardized DeliveryResult.

        Raise EmailProviderError (or subclasses) for failures.
        """

    def send_with_retry(self, message: EmailMessage, policy: Optional[RetryPolicy] = None) -> DeliveryResult:
        """Send with exponential backoff for retryable EmailProviderError exceptions."""
        active = policy or RetryPolicy(max_retries=0)
        attempt = 0
        while True:
            try:
                return self.send(message)
            except EmailProviderError as exc:
                if not exc.retryable or attempt >= active.max_retries:
                    raise
                delay = min(
                    active.max_delay_seconds,
                    active.base_delay_seconds * (active.backoff_multiplier ** attempt),
                )
                if delay > 0:
                    time.sleep(delay)
                attempt += 1


class AsyncEmailProvider(ABC):
    """Abstract base class for asynchronous email providers."""

    name: str = "custom_async"

    @abstractmethod
    async def send(self, message: EmailMessage) -> DeliveryResult:
        """Asynchronously send an email message and return a DeliveryResult."""

    async def send_with_retry(
        self, message: EmailMessage, policy: Optional[RetryPolicy] = None
    ) -> DeliveryResult:
        """Async retry loop with exponential backoff for retryable errors."""
        active = policy or RetryPolicy(max_retries=0)
        attempt = 0
        while True:
            try:
                return await self.send(message)
            except EmailProviderError as exc:
                if not exc.retryable or attempt >= active.max_retries:
                    raise
                delay = min(
                    active.max_delay_seconds,
                    active.base_delay_seconds * (active.backoff_multiplier ** attempt),
                )
                if delay > 0:
                    await asyncio.sleep(delay)
                attempt += 1


class SyncToAsyncEmailProvider(AsyncEmailProvider):
    """Adapts a synchronous EmailProvider for async use via asyncio.to_thread."""

    def __init__(self, provider: EmailProvider) -> None:
        self._provider = provider
        self.name = provider.name

    async def send(self, message: EmailMessage) -> DeliveryResult:
        return await asyncio.to_thread(self._provider.send, message)
