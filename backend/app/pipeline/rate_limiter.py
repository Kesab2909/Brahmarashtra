"""Async token-bucket rate limiter and HTTP retry wrapper with Retry-After support."""

import asyncio
import random
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any

import httpx

SleepFn = Callable[[float], Awaitable[None]]
JitterFn = Callable[[float, float], float]


@dataclass(slots=True)
class BucketConfig:
    """Token-bucket capacity and per-minute rate limit."""

    max_requests_per_minute: float
    capacity: float | None = None

    @property
    def refill_per_second(self) -> float:
        return self.max_requests_per_minute / 60.0

    @property
    def burst_capacity(self) -> float:
        return self.capacity if self.capacity is not None else self.max_requests_per_minute


DEFAULT_BUCKETS: dict[str, BucketConfig] = {
    "github_code_search": BucketConfig(max_requests_per_minute=8.0, capacity=8.0),
    "github_core": BucketConfig(max_requests_per_minute=60.0, capacity=60.0),
    "crt_sh": BucketConfig(max_requests_per_minute=10.0, capacity=10.0),
}


class _TokenBucketState:
    """Mutable async token bucket state protected by an asyncio Lock."""

    def __init__(self, config: BucketConfig, now: float) -> None:
        self.capacity = config.burst_capacity
        self.refill_per_second = config.refill_per_second
        self.tokens = self.capacity
        self.last_refill = now
        self.blocked_until = 0.0
        self.lock = asyncio.Lock()


class AsyncRateLimiter:
    """Named async token-bucket rate limiter supporting distinct API quotas."""

    def __init__(
        self,
        buckets: dict[str, BucketConfig] | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep_fn: SleepFn = asyncio.sleep,
    ) -> None:
        self._clock = clock
        self._sleep = sleep_fn
        configs = dict(DEFAULT_BUCKETS)
        if buckets:
            configs.update(buckets)
        now = self._clock()
        self._states: dict[str, _TokenBucketState] = {
            name: _TokenBucketState(cfg, now) for name, cfg in configs.items()
        }

    def register_bucket(self, name: str, config: BucketConfig) -> None:
        """Register or replace a named rate-limit bucket."""
        self._states[name] = _TokenBucketState(config, self._clock())

    async def acquire(self, bucket_name: str, tokens: float = 1.0) -> float:
        """Consume `tokens` from `bucket_name`, sleeping if quota is exhausted.

        Returns total seconds waited.
        """
        state = self._states.get(bucket_name)
        if state is None:
            return 0.0

        total_waited = 0.0
        while True:
            wait_seconds = 0.0
            async with state.lock:
                now = self._clock()
                if state.blocked_until > now:
                    wait_seconds = state.blocked_until - now
                else:
                    elapsed = max(0.0, now - state.last_refill)
                    if elapsed > 0:
                        state.tokens = min(
                            state.capacity,
                            state.tokens + elapsed * state.refill_per_second,
                        )
                        state.last_refill = now

                    if state.tokens >= tokens:
                        state.tokens -= tokens
                        return total_waited

                    deficit = tokens - state.tokens
                    wait_seconds = deficit / state.refill_per_second

            await self._sleep(wait_seconds)
            total_waited += wait_seconds

    async def penalize(self, bucket_name: str, wait_seconds: float) -> None:
        """Deplete tokens and block `bucket_name` until `wait_seconds` elapse."""
        state = self._states.get(bucket_name)
        if state is None or wait_seconds <= 0:
            return
        async with state.lock:
            now = self._clock()
            state.tokens = 0.0
            state.last_refill = now
            state.blocked_until = max(state.blocked_until, now + wait_seconds)


def parse_retry_after(header_value: str | None) -> float | None:
    """Parse HTTP Retry-After header (seconds or HTTP-date) into seconds >= 0."""
    if not header_value or not header_value.strip():
        return None
    raw = header_value.strip()
    try:
        return max(0.0, float(raw))
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return max(0.0, (dt - datetime.now(UTC)).total_seconds())
    except (TypeError, ValueError):
        return None


def _compute_backoff_delay(
    response: httpx.Response,
    attempt: int,
    base_backoff: float,
    jitter_fn: JitterFn,
) -> float:
    """Compute delay from Retry-After, X-RateLimit-Reset, or exponential backoff."""
    retry_after = parse_retry_after(response.headers.get("Retry-After"))
    if retry_after is not None:
        return retry_after + max(0.0, jitter_fn(0.0, 0.25))

    remaining = response.headers.get("X-RateLimit-Remaining")
    reset_hdr = response.headers.get("X-RateLimit-Reset")
    if remaining == "0" and reset_hdr:
        try:
            reset_ts = float(reset_hdr)
            wait = max(0.0, reset_ts - time.time())
            return wait + max(0.0, jitter_fn(0.0, 0.25))
        except ValueError:
            pass

    exp_delay = base_backoff * (2**attempt)
    return exp_delay + max(0.0, jitter_fn(0.0, 0.5))


async def request_with_retry(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    bucket_name: str | None = None,
    rate_limiter: AsyncRateLimiter | None = None,
    max_retries: int = 4,
    base_backoff: float = 2.0,
    sleep_fn: SleepFn = asyncio.sleep,
    jitter_fn: JitterFn = random.uniform,
    **kwargs: Any,
) -> httpx.Response:
    """Execute an HTTP request obeying token-bucket limits and Retry-After / backoff."""
    last_response: httpx.Response | None = None

    for attempt in range(max_retries + 1):
        if rate_limiter is not None and bucket_name is not None:
            await rate_limiter.acquire(bucket_name)

        response = await client.request(method, url, **kwargs)
        last_response = response

        rate_exhausted = response.headers.get("X-RateLimit-Remaining") == "0"
        retryable_status = response.status_code in {429, 502, 503} or (
            response.status_code == 403 and rate_exhausted
        )

        if not retryable_status:
            if rate_exhausted and rate_limiter is not None and bucket_name is not None:
                reset_delay = _compute_backoff_delay(response, 0, base_backoff, jitter_fn)
                await rate_limiter.penalize(bucket_name, min(reset_delay, 60.0))
            return response

        if attempt >= max_retries:
            return response

        delay = _compute_backoff_delay(response, attempt, base_backoff, jitter_fn)
        if rate_limiter is not None and bucket_name is not None:
            await rate_limiter.penalize(bucket_name, delay)
        await sleep_fn(delay)

    assert last_response is not None
    return last_response


default_rate_limiter = AsyncRateLimiter()
