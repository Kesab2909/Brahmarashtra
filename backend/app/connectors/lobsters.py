"""Lobsters public JSON connector for security, DevOps, AWS, and CI/CD discussions."""

import re
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from app.connectors.base import BaseConnector, RawSignalPayload
from app.connectors.launch_radar import _extract_commercial_domain
from app.db.models import EvidenceScope, SignalCategory

_USER_AGENT = "ProjectBrahmastra-EngineA/0.1 (contact@brahmastra.dev)"

LOBSTERS_FEEDS: tuple[str, ...] = (
    "https://lobste.rs/t/security.json",
    "https://lobste.rs/t/devops.json",
    "https://lobste.rs/newest.json",
)

_SECURITY_DEVOPS_RE = re.compile(
    r"\b(aws|iam|oidc|terraform|kubernetes|k8s|github\s*actions|ci/cd|soc\s*2|"
    r"devops|devsecops|security|cloud|supply\s*chain|cve|ghsa|secrets?|ssh|tls|vault)\b",
    re.IGNORECASE,
)


def _parse_lobsters_ts(raw: Any, fallback: datetime) -> datetime:
    if isinstance(raw, str) and raw.strip():
        try:
            dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
            return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
        except ValueError:
            pass
    return fallback


class LobstersConnector(BaseConnector):
    """Fetch security, DevOps, and cloud infrastructure discussions from Lobsters JSON API."""

    source_name = "lobsters"

    def __init__(
        self,
        feeds: tuple[str, ...] = LOBSTERS_FEEDS,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 20.0,
        max_items: int = 25,
    ) -> None:
        self._feeds = tuple(feeds)
        self._transport = transport
        self._timeout = timeout
        self._max_items = max_items

    async def fetch_new(self, since: datetime) -> list[RawSignalPayload]:
        now = datetime.now(UTC)
        since_utc = since.replace(tzinfo=UTC) if since.tzinfo is None else since.astimezone(UTC)
        cutoff = min(since_utc, now - timedelta(days=14))

        payloads: list[RawSignalPayload] = []
        seen_ids: set[str] = set()

        async with httpx.AsyncClient(
            transport=self._transport,
            timeout=self._timeout,
            headers={"User-Agent": _USER_AGENT, "Accept": "application/json"},
            follow_redirects=True,
        ) as client:
            for feed_url in self._feeds:
                try:
                    resp = await client.get(feed_url)
                    if resp.status_code != 200:
                        continue
                    items = resp.json()
                except (httpx.HTTPError, ValueError):
                    continue

                if not isinstance(items, list):
                    continue

                for item in items:
                    if not isinstance(item, dict):
                        continue
                    short_id = str(item.get("short_id") or "").strip()
                    title = str(item.get("title") or "").strip()
                    if not short_id or not title or short_id in seen_ids:
                        continue

                    tags = [str(t).lower() for t in (item.get("tags") or [])]
                    desc = str(item.get("description_plain") or item.get("description") or "")
                    combined = f"{title} {' '.join(tags)} {desc[:400]}"
                    if not (
                        _SECURITY_DEVOPS_RE.search(combined)
                        or "security" in tags
                        or "devops" in tags
                    ):
                        continue

                    created_at = _parse_lobsters_ts(item.get("created_at"), now)
                    if created_at < cutoff:
                        continue

                    seen_ids.add(short_id)
                    comments_url = (
                        str(item.get("comments_url") or item.get("short_id_url") or "").strip()
                        or f"https://lobste.rs/s/{short_id}"
                    )
                    story_url = str(item.get("url") or "").strip() or None
                    domain_hint = _extract_commercial_domain(story_url)
                    submitter = str(item.get("submitter_user") or "lobsters-user").strip()
                    company_name = (
                        domain_hint.split(".", 1)[0].replace("-", " ").title()
                        if domain_hint
                        else f"Lobsters Discussion ({short_id})"
                    )
                    post_age_hours = round(max(0.0, (now - created_at).total_seconds() / 3600.0), 2)

                    payloads.append(
                        RawSignalPayload(
                            source_name=self.source_name,
                            external_id=f"lobsters:{short_id}",
                            source_url=comments_url,
                            company_name=company_name,
                            domain_hint=domain_hint,
                            signal_type="lobsters_security_discussion",
                            signal_category=SignalCategory.ACTIVE_DEMAND,
                            evidence_scope=EvidenceScope.PUBLIC_FORUM_POST,
                            raw_excerpt=(
                                f"[LOBSTERS] {title} (tags: {', '.join(tags[:5]) or 'tech'}, "
                                f"by {submitter})"
                            ),
                            structured_data={
                                "platform": "lobsters",
                                "channel": "lobsters",
                                "short_id": short_id,
                                "story_url": story_url,
                                "comments_url": comments_url,
                                "tags": tags,
                                "submitter": submitter,
                                "score": item.get("score"),
                                "comment_count": item.get("comment_count"),
                                "post_age_hours": post_age_hours,
                            },
                            captured_at=created_at,
                        )
                    )
                    if len(payloads) >= self._max_items:
                        return payloads

        return payloads
