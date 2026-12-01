"""Dedicated post-PaaS-to-AWS, SOC 2, and AWS Marketplace launch intelligence connector."""

import html as html_lib
import re
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlparse

import httpx

from app.connectors.base import BaseConnector, RawSignalPayload
from app.connectors.github_intel import _normalize_commercial_domain, _parse_gh_timestamp
from app.db.models import EvidenceScope, SignalCategory

HN_ALGOLIA_SEARCH_URL = "https://hn.algolia.com/api/v1/search_by_date"
HN_ALGOLIA_USER_URL = "https://hn.algolia.com/api/v1/users"
_USER_AGENT = "ProjectBrahmastra-EngineA/0.1 (passive-launch-radar)"

LAUNCH_RADAR_TRIGGERS: tuple[str, ...] = (
    "migrated off Heroku",
    "moved off Heroku",
    "leaving Heroku",
    "Vercel to AWS",
    "migrated to AWS",
    "AWS ECS",
    "Fargate",
    "AWS Marketplace",
    "SOC 2 Type I",
    "SOC 2 Type II",
)

_HOBBY_OR_NON_COMMERCIAL_SUFFIXES: tuple[str, ...] = (
    ".vercel.app",
    ".netlify.app",
    ".github.io",
    ".pages.dev",
    ".herokuapp.com",
    ".onrender.com",
    ".fly.dev",
    ".replit.dev",
    ".substack.com",
    ".medium.com",
)
_MEDIA_OR_SOCIAL_DOMAINS: frozenset[str] = frozenset(
    {
        "news.ycombinator.com",
        "ycombinator.com",
        "github.com",
        "github.io",
        "ghcr.io",
        "gitlab.com",
        "bitbucket.org",
        "vercel.app",
        "netlify.app",
        "pages.dev",
        "herokuapp.com",
        "onrender.com",
        "fly.dev",
        "replit.dev",
        "apps.apple.com",
        "apple.com",
        "play.google.com",
        "youtube.com",
        "youtu.be",
        "x.com",
        "twitter.com",
        "linkedin.com",
        "reddit.com",
        "medium.com",
        "substack.com",
        "nytimes.com",
        "wsj.com",
        "bbc.com",
        "cnn.com",
        "artnet.com",
        "irpimedia.eu",
        "wikipedia.org",
        "arxiv.org",
        "archive.org",
        "npmjs.com",
        "pypi.org",
    }
)
_URL_EXTRACT_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)
_BARE_DOMAIN_RE = re.compile(
    r"\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.(?:com|io|dev|ai|cloud|co|app|org|net|tech|security))\b",
    re.IGNORECASE,
)
_HIGH_INTENT_SIGNAL_RE = re.compile(
    r"(?:\b(?:heroku|vercel|aws|ecs|fargate|soc\s*2|marketplace|saas|startup|cloud|"
    r"terraform|oidc|iam|devops|infra|compliance|grc|security|postgres|docker)\b|"
    r"^(?:show|launch|ask)\s+hn\s*:)",
    re.IGNORECASE,
)
_NON_STARTUP_TITLE_RE = re.compile(
    r"(?:artnet|painting|guitar\s+amp|spyware|gain\s+weight|uber\s+ratings)",
    re.IGNORECASE,
)


def _extract_commercial_domain(raw_candidate: Any) -> str | None:
    """Normalize URL/domain and reject hobby preview hosts, HN, GitHub, and media sites."""
    if not isinstance(raw_candidate, str) or not raw_candidate.strip():
        return None
    cleaned = html_lib.unescape(raw_candidate).strip().rstrip(".,);:!?")
    raw_parsed = urlparse(cleaned if "://" in cleaned else f"https://{cleaned}")
    raw_host = raw_parsed.netloc.lower().split(":", 1)[0].strip(".")
    if any(raw_host.endswith(suffix) for suffix in _HOBBY_OR_NON_COMMERCIAL_SUFFIXES):
        return None
    if raw_host in _MEDIA_OR_SOCIAL_DOMAINS or any(
        raw_host.endswith(f".{dom}") for dom in _MEDIA_OR_SOCIAL_DOMAINS
    ):
        return None

    domain = _normalize_commercial_domain(cleaned)
    if domain is None:
        return None
    lower = domain.lower()
    if lower in _MEDIA_OR_SOCIAL_DOMAINS or any(
        lower.endswith(f".{dom}") for dom in _MEDIA_OR_SOCIAL_DOMAINS
    ):
        return None
    if any(lower.endswith(suffix) for suffix in _HOBBY_OR_NON_COMMERCIAL_SUFFIXES):
        return None
    return lower


def _extract_domain_from_text(raw_text: str) -> str | None:
    """Extract first commercial startup domain from HTML-escaped HN text or user bio."""
    if not raw_text:
        return None
    unescaped = html_lib.unescape(raw_text)
    for match in _URL_EXTRACT_RE.finditer(unescaped):
        if dom := _extract_commercial_domain(match.group(0)):
            return dom
    for match in _BARE_DOMAIN_RE.finditer(unescaped):
        if dom := _extract_commercial_domain(match.group(1)):
            return dom
    return None


def _is_relevant_launch_hit(title: str, story_text: str, trigger: str) -> bool:
    """Filter out off-topic news/opinion stories that matched generic query tokens."""
    combined = f"{title}\n{story_text}"
    if _NON_STARTUP_TITLE_RE.search(combined):
        return False
    if title.lower().startswith(("show hn:", "launch hn:")):
        return True
    if _HIGH_INTENT_SIGNAL_RE.search(combined):
        return True
    return trigger.lower() in combined.lower()


class LaunchRadarConnector(BaseConnector):
    """Polls HN Algolia (14d) for Heroku/Vercel->AWS, ECS/Fargate, SOC 2, and AWS Marketplace."""

    source_name = "launch_radar"

    def __init__(
        self,
        triggers: tuple[str, ...] | list[str] = LAUNCH_RADAR_TRIGGERS,
        search_url: str = HN_ALGOLIA_SEARCH_URL,
        user_api_base: str = HN_ALGOLIA_USER_URL,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 20.0,
        max_hits_per_trigger: int = 12,
        lookback_days: int = 14,
    ) -> None:
        self._triggers = tuple(triggers)
        self._search_url = search_url
        self._user_api_base = user_api_base.rstrip("/")
        self._transport = transport
        self._timeout = timeout
        self._max_hits_per_trigger = max_hits_per_trigger
        self._lookback_days = max(1, lookback_days)

    async def _fetch_hn_user_about(
        self,
        client: httpx.AsyncClient,
        author: str,
        cache: dict[str, str],
    ) -> str:
        if author in cache:
            return cache[author]
        about = ""
        try:
            resp = await client.get(
                f"{self._user_api_base}/{author}",
                headers={"User-Agent": _USER_AGENT},
            )
            if resp.status_code == 200:
                data = resp.json()
                if isinstance(data, dict):
                    about = str(data.get("about") or "")
        except (httpx.HTTPError, ValueError):
            about = ""
        cache[author] = about
        return about

    async def fetch_new(self, since: datetime) -> list[RawSignalPayload]:
        """Poll HN Algolia across 14-day transition triggers and resolve startup domains."""
        now = datetime.now(UTC)
        since_utc = since.replace(tzinfo=UTC) if since.tzinfo is None else since.astimezone(UTC)
        effective_since = min(since_utc, now - timedelta(days=self._lookback_days))
        since_epoch = int(effective_since.timestamp())

        payloads: list[RawSignalPayload] = []
        seen_ids: set[str] = set()
        seen_domains: set[str] = set()
        user_about_cache: dict[str, str] = {}

        async with httpx.AsyncClient(
            transport=self._transport,
            timeout=self._timeout,
            follow_redirects=True,
        ) as client:
            for trigger in self._triggers:
                try:
                    resp = await client.get(
                        self._search_url,
                        headers={"User-Agent": _USER_AGENT},
                        params={
                            "query": trigger,
                            "tags": "(story,ask_hn,show_hn)",
                            "numericFilters": f"created_at_i>{since_epoch}",
                            "hitsPerPage": self._max_hits_per_trigger,
                        },
                    )
                except httpx.HTTPError:
                    continue
                if resp.status_code != 200:
                    continue
                try:
                    data = resp.json()
                except ValueError:
                    continue
                hits = data.get("hits", []) if isinstance(data, dict) else []

                for hit in hits:
                    if not isinstance(hit, dict):
                        continue
                    object_id = str(hit.get("objectID") or "").strip()
                    title = html_lib.unescape(str(hit.get("title") or "").strip())
                    if not object_id or not title:
                        continue
                    if object_id in seen_ids:
                        continue

                    created_i = hit.get("created_at_i")
                    if isinstance(created_i, (int, float)):
                        posted_at = datetime.fromtimestamp(float(created_i), tz=UTC)
                    else:
                        posted_at = _parse_gh_timestamp(hit.get("created_at")) or now
                    if posted_at < effective_since:
                        continue

                    story_text = str(hit.get("story_text") or "")
                    if not _is_relevant_launch_hit(title, story_text, trigger):
                        continue

                    story_url = str(hit.get("url") or "").strip() or None
                    startup_domain = _extract_commercial_domain(story_url)
                    if startup_domain is None:
                        startup_domain = _extract_domain_from_text(story_text)

                    author = str(hit.get("author") or "").strip()
                    if startup_domain is None and author:
                        about = await self._fetch_hn_user_about(client, author, user_about_cache)
                        startup_domain = _extract_domain_from_text(about)

                    if startup_domain is None or startup_domain in seen_domains:
                        continue

                    seen_ids.add(object_id)
                    seen_domains.add(startup_domain)

                    hn_thread_url = f"https://news.ycombinator.com/item?id={object_id}"
                    founder_handle = author or "hn-founder"
                    company_name = startup_domain.split(".", 1)[0].replace("-", " ").title()
                    post_age_hours = round(max(0.0, (now - posted_at).total_seconds() / 3600.0), 2)

                    payloads.append(
                        RawSignalPayload(
                            source_name=self.source_name,
                            external_id=f"launch_radar:{object_id}",
                            source_url=hn_thread_url,
                            company_name=company_name,
                            domain_hint=startup_domain,
                            signal_type="launch_migration_signal",
                            signal_category=SignalCategory.ACTIVE_DEMAND,
                            evidence_scope=EvidenceScope.PUBLIC_FORUM_POST,
                            raw_excerpt=(
                                f"[LAUNCH_RADAR: {trigger}] ({startup_domain}) "
                                f"{title} — founder={founder_handle}"
                            ),
                            structured_data={
                                "hn_object_id": object_id,
                                "hn_thread_url": hn_thread_url,
                                "story_url": story_url,
                                "startup_domain": startup_domain,
                                "commercial_domain": startup_domain,
                                "founder_handle": founder_handle,
                                "migration_trigger": trigger,
                                "has_hn_founder_channel": True,
                                "post_age_hours": post_age_hours,
                                "org_profile": {
                                    "company_name": company_name,
                                    "domain_hint": startup_domain,
                                    "is_b2b_saas": True,
                                    "employee_count_est": 15,
                                    "tech_stack": {
                                        "is_b2b_saas": True,
                                        "aws": True,
                                        "github": True,
                                    },
                                },
                            },
                            captured_at=posted_at,
                        )
                    )

        return payloads
