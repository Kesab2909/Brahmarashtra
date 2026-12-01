"""Tiered async LLM router, structured JSON parsing, and prompt-injection isolation."""

import json
import logging
import re
from dataclasses import dataclass
from typing import Any, Literal, Protocol, TypeVar

import httpx
from pydantic import BaseModel

from app.config import settings

logger = logging.getLogger(__name__)

T = TypeVar("T", bound=BaseModel)
LLMTier = Literal["fast", "reasoning"]

DEFAULT_FAST_MODEL = "gemini-3-flash-preview"
DEFAULT_REASONING_GEMINI_MODEL = "gemini-3.1-pro-preview"
DEFAULT_REASONING_ANTHROPIC_MODEL = "claude-3-7-sonnet-latest"

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_DELIMITER_TAG_RE = re.compile(r"<(/?\s*external_untrusted_data[^>]*)>", re.IGNORECASE)
_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE | re.DOTALL)


def sanitize_untrusted_text(raw: str) -> str:
    """Strip control characters and neutralize embedded delimiter tags."""
    cleaned = _CONTROL_CHARS_RE.sub("", raw)
    return _DELIMITER_TAG_RE.sub(r"[escaped:\1]", cleaned)


def wrap_untrusted_data(raw: str) -> str:
    """Wrap external untrusted text inside <external_untrusted_data> delimiters."""
    sanitized = sanitize_untrusted_text(raw)
    return f"<external_untrusted_data>\n{sanitized}\n</external_untrusted_data>"


@dataclass(frozen=True, slots=True)
class LLMUsage:
    """Token accounting metadata returned with every LLM completion."""

    provider: str
    model: str
    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0


class LLMConfigurationError(RuntimeError):
    """Raised when no API key is configured for the requested LLM provider/tier."""


class LLMProvider(Protocol):
    """Injectable async LLM provider interface enabling offline testing."""

    async def complete_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        response_schema: dict[str, Any],
        tier: LLMTier = "fast",
        model: str | None = None,
    ) -> tuple[str, LLMUsage]:
        """Return a JSON string matching `response_schema` along with token usage."""
        ...


class HttpLLMProvider:
    """HTTPX-backed Gemini and Anthropic LLM provider."""

    def __init__(
        self,
        *,
        gemini_api_key: str | None = None,
        anthropic_api_key: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 90.0,
    ) -> None:
        self._gemini_key = (
            settings.GEMINI_API_KEY if gemini_api_key is None else gemini_api_key
        )
        self._anthropic_key = (
            settings.ANTHROPIC_API_KEY
            if anthropic_api_key is None
            else anthropic_api_key
        )
        self._transport = transport
        self._timeout = timeout

    @staticmethod
    def _sanitize_gemini_schema(schema: dict[str, Any]) -> dict[str, Any]:
        """Resolve Pydantic $defs/$ref and strip fields unsupported by Gemini responseSchema."""
        defs = dict(schema.get("$defs") or schema.get("definitions") or {})
        unsupported = {
            "$defs",
            "definitions",
            "$schema",
            "default",
            "additionalProperties",
            "title",
        }

        def _walk(node: Any) -> Any:
            if isinstance(node, list):
                return [_walk(item) for item in node]
            if not isinstance(node, dict):
                return node
            if "$ref" in node:
                ref_name = str(node["$ref"]).rsplit("/", 1)[-1]
                target = defs.get(ref_name, {})
                return _walk(dict(target))
            if "anyOf" in node and isinstance(node["anyOf"], list):
                non_null = [
                    opt for opt in node["anyOf"]
                    if not (isinstance(opt, dict) and opt.get("type") == "null")
                ]
                has_null = len(non_null) < len(node["anyOf"])
                if len(non_null) == 1:
                    resolved = _walk(dict(non_null[0]))
                    if isinstance(resolved, dict) and has_null:
                        resolved["nullable"] = True
                    return resolved
            cleaned: dict[str, Any] = {}
            for key, value in node.items():
                if key in unsupported:
                    continue
                cleaned[key] = _walk(value)
            return cleaned

        return _walk(dict(schema))

    async def _call_gemini(
        self,
        *,
        model: str,
        system_prompt: str,
        user_prompt: str,
        response_schema: dict[str, Any],
    ) -> tuple[str, LLMUsage]:
        if not self._gemini_key:
            raise LLMConfigurationError("GEMINI_API_KEY is not configured")

        url = (
            f"https://generativelanguage.googleapis.com/v1beta/models/{model}"
            ":generateContent"
        )
        gemini_schema = self._sanitize_gemini_schema(response_schema)
        schema_prompt = (
            f"{system_prompt}\n\n"
            "Return ONLY valid JSON strictly matching this JSON Schema "
            "(no markdown fences, no commentary):\n"
            f"{json.dumps(gemini_schema)}"
        )
        payload = {
            "system_instruction": {"parts": [{"text": schema_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "temperature": 0.1,
                "responseMimeType": "application/json",
            },
        }
        async with httpx.AsyncClient(
            transport=self._transport,
            timeout=self._timeout,
        ) as client:
            resp = await client.post(
                url,
                headers={"x-goog-api-key": self._gemini_key},
                json=payload,
            )
            if resp.status_code in (404, 429) and model != DEFAULT_FAST_MODEL:
                fallback_url = (
                    f"https://generativelanguage.googleapis.com/v1beta/models/"
                    f"{DEFAULT_FAST_MODEL}:generateContent"
                )
                model = DEFAULT_FAST_MODEL
                resp = await client.post(
                    fallback_url,
                    headers={"x-goog-api-key": self._gemini_key},
                    json=payload,
                )
            resp.raise_for_status()
            data = resp.json()

        candidates = data.get("candidates") or []
        parts = ((candidates[0].get("content") or {}).get("parts") or []) if candidates else []
        text_out = "".join(str(p.get("text") or "") for p in parts).strip()
        meta = data.get("usageMetadata") or {}
        usage = LLMUsage(
            provider="gemini",
            model=model,
            input_tokens=int(meta.get("promptTokenCount") or 0),
            output_tokens=int(meta.get("candidatesTokenCount") or 0),
            total_tokens=int(meta.get("totalTokenCount") or 0),
        )
        return text_out, usage

    async def _call_anthropic(
        self,
        *,
        model: str,
        system_prompt: str,
        user_prompt: str,
        response_schema: dict[str, Any],
    ) -> tuple[str, LLMUsage]:
        if not self._anthropic_key:
            raise LLMConfigurationError("ANTHROPIC_API_KEY is not configured")

        schema_instruction = (
            f"{system_prompt}\n\n"
            "Respond ONLY with valid JSON conforming to this JSON Schema:\n"
            f"{json.dumps(response_schema)}"
        )
        payload = {
            "model": model,
            "max_tokens": 1500,
            "temperature": 0.2,
            "system": schema_instruction,
            "messages": [{"role": "user", "content": user_prompt}],
        }
        async with httpx.AsyncClient(
            transport=self._transport,
            timeout=self._timeout,
        ) as client:
            resp = await client.post(
                "https://api.anthropic.com/v1/messages",
                headers={
                    "x-api-key": self._anthropic_key,
                    "anthropic-version": "2023-06-01",
                },
                json=payload,
            )
            resp.raise_for_status()
            data = resp.json()

        blocks = data.get("content") or []
        text_out = "".join(
            str(b.get("text") or "") for b in blocks if b.get("type") == "text"
        ).strip()
        raw_usage = data.get("usage") or {}
        in_tok = int(raw_usage.get("input_tokens") or 0)
        out_tok = int(raw_usage.get("output_tokens") or 0)
        usage = LLMUsage(
            provider="anthropic",
            model=model,
            input_tokens=in_tok,
            output_tokens=out_tok,
            total_tokens=in_tok + out_tok,
        )
        return text_out, usage

    async def complete_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        response_schema: dict[str, Any],
        tier: LLMTier = "fast",
        model: str | None = None,
    ) -> tuple[str, LLMUsage]:
        """Route request to Gemini Flash (fast) or Anthropic/Gemini Pro (reasoning)."""
        if tier == "fast":
            return await self._call_gemini(
                model=model or DEFAULT_FAST_MODEL,
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                response_schema=response_schema,
            )

        if self._anthropic_key:
            return await self._call_anthropic(
                model=model or DEFAULT_REASONING_ANTHROPIC_MODEL,
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                response_schema=response_schema,
            )

        if self._gemini_key:
            return await self._call_gemini(
                model=model or DEFAULT_REASONING_GEMINI_MODEL,
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                response_schema=response_schema,
            )

        raise LLMConfigurationError(
            "Neither ANTHROPIC_API_KEY nor GEMINI_API_KEY is configured for reasoning tier"
        )


class LLMRouter:
    """High-level structured output router with schema validation and usage logging."""

    def __init__(self, provider: LLMProvider | None = None) -> None:
        self._provider: LLMProvider = provider or HttpLLMProvider()

    async def generate_structured(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        response_model: type[T],
        tier: LLMTier = "fast",
        model: str | None = None,
    ) -> tuple[T, LLMUsage]:
        """Invoke the configured provider and validate output against `response_model`."""
        schema = response_model.model_json_schema()
        raw_json, usage = await self._provider.complete_json(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            response_schema=schema,
            tier=tier,
            model=model,
        )
        cleaned = _CODE_FENCE_RE.sub("", raw_json.strip()).strip()
        parsed = response_model.model_validate_json(cleaned)
        logger.info(
            "LLM usage provider=%s model=%s tier=%s in=%d out=%d total=%d",
            usage.provider,
            usage.model,
            tier,
            usage.input_tokens,
            usage.output_tokens,
            usage.total_tokens,
        )
        return parsed, usage
