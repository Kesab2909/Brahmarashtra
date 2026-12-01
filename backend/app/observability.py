"""Structured JSON logging, correlation request IDs, and guarded Sentry setup."""

from __future__ import annotations

import json
import logging
import re
import time
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any

from app.config import settings

APP_STARTED_AT = datetime.now(UTC)
APP_STARTED_MONOTONIC = time.monotonic()

request_id_ctx: ContextVar[str | None] = ContextVar("request_id", default=None)

_SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "x-operator-token",
        "cookie",
        "set-cookie",
        "x-api-key",
        "cf-access-jwt-assertion",
    }
)
_SAFE_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def sanitize_request_id(raw_value: str | None) -> str | None:
    """Accept caller-provided X-Request-ID only when safe ASCII identifier."""
    if not raw_value:
        return None
    stripped = raw_value.strip()
    if _SAFE_REQUEST_ID_RE.match(stripped):
        return stripped
    return None


class JsonLogFormatter(logging.Formatter):
    """Single-line JSON log formatter enriched with correlation request_id."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "environment": settings.ENVIRONMENT,
            "request_id": request_id_ctx.get(),
        }
        for attr in ("method", "path", "status_code", "duration_ms"):
            val = getattr(record, attr, None)
            if val is not None:
                payload[attr] = val
        if record.exc_info:
            payload["exc_info"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str, ensure_ascii=False)


def configure_logging(level_name: str = "INFO") -> None:
    """Configure root logger with structured JSON output on stdout/stderr."""
    resolved_level = getattr(logging, level_name.upper(), logging.INFO)
    root = logging.getLogger()
    root.setLevel(resolved_level)

    formatter = JsonLogFormatter()
    if not root.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(formatter)
        root.addHandler(handler)
    else:
        for handler in root.handlers:
            handler.setFormatter(formatter)


def scrub_sentry_event(
    event: dict[str, Any],
    _hint: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Strip sensitive auth headers, cookies, and tokens before sending to Sentry."""
    req = event.get("request")
    if isinstance(req, dict):
        headers = req.get("headers")
        if isinstance(headers, dict):
            req["headers"] = {
                k: ("[Filtered]" if str(k).lower() in _SENSITIVE_HEADERS else v)
                for k, v in headers.items()
            }
        if "cookies" in req:
            req["cookies"] = "[Filtered]"
    return event


def init_sentry(dsn: str | None = None, environment: str | None = None) -> bool:
    """Initialize Sentry SDK strictly when a non-empty DSN is provided.

    Returns True when initialized, False when skipped cleanly or SDK unavailable.
    """
    effective_dsn = (settings.SENTRY_DSN if dsn is None else dsn).strip()
    if not effective_dsn:
        return False

    try:
        import sentry_sdk
    except ImportError:
        logging.getLogger(__name__).warning(
            "SENTRY_DSN is set but sentry-sdk is not installed; skipping Sentry init"
        )
        return False

    sentry_sdk.init(
        dsn=effective_dsn,
        environment=environment or settings.ENVIRONMENT,
        send_default_pii=False,
        before_send=scrub_sentry_event,
        traces_sample_rate=0.1,
    )
    return True
