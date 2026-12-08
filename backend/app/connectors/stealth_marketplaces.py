"""Automated zero-email multi-platform stealth discovery via curl_cffi + rotating proxy."""

from __future__ import annotations

import asyncio
import logging
import random
import re
import time
import xml.etree.ElementTree as ET
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import quote_plus, urljoin, urlparse

from bs4 import BeautifulSoup
from curl_cffi.requests import AsyncSession

from app.config import settings
from app.connectors.base import BaseConnector, RawSignalPayload
from app.db.models import EvidenceScope, SignalCategory
from app.pipeline.normalizer import is_aggregator_domain, normalize_domain
from app.services.intent_filter import CORE_STACK_KEYWORDS, classify_payload

logger = logging.getLogger(__name__)

PROXY_FEEDS: tuple[tuple[str, str], ...] = (
    (
        "http",
        "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/http/data.txt",
    ),
    (
        "socks5",
        "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/socks5/data.txt",
    ),
    (
        "http",
        "https://api.proxyscrape.com/v4/free-proxy-list/get"
        "?request=displayproxies&protocol=http&timeout=5000&anonymity=elite,anonymous",
    ),
    (
        "http",
        "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
    ),
)
PROXY_HEALTH_CHECK_URL = "https://httpbin.org/ip"

CORE_SEARCH_KEYWORDS: tuple[str, ...] = (
    "AWS OIDC",
    "DevSecOps",
    "Cloud Security",
    "Terraform",
    "GitHub Actions",
    "Kubernetes",
    "SOC 2",
    "Vanta",
    "Drata",
    "eBPF",
    "Golang",
    "Python",
    "Platform Engineer",
    "SRE",
    "Security Intern",
)

_CORE_STACK_LOWER: tuple[str, ...] = tuple(k.lower() for k in CORE_STACK_KEYWORDS)

_INTERN_RE = re.compile(
    r"\b(?:intern|internship|co-op|coop|working\s+student|trainee|apprentice)\b",
    re.IGNORECASE,
)
_HIRING_INTENT_RE = re.compile(
    r"\b(?:hiring|we\s+are\s+hiring|who\s+is\s+hiring|job|open\s+role|looking\s+for|"
    r"freelance|contractor|consultant|bounty|rfp|audit|vciso|intern|internship|apply)\b",
    re.IGNORECASE,
)
_VISITOR_TOKEN_RE = re.compile(
    r'(?:visitor_gql_token|oauth2_global_js_token)["\']?\s*[:=]\s*["\']([A-Za-z0-9._-]+)["\']',
    re.IGNORECASE,
)

# 160+ cloud, DevSecOps, AI infra, and compliance startups across Greenhouse, Lever, and Ashby.
ATS_STARTUP_BOARDS: dict[str, tuple[str, ...]] = {
    "greenhouse": (
        "vanta",
        "drata",
        "chainguard",
        "wiz",
        "snyk",
        "tailscale",
        "vercel",
        "cloudflare",
        "datadog",
        "hashicorp",
        "pulumi",
        "grafanalabs",
        "isovalent",
        "teleport",
        "clickhouse",
        "anthropic",
        "stripe",
        "figma",
        "brex",
        "scaleai",
        "databricks",
        "togetherai",
        "airtable",
        "lattice",
        "planetscale",
        "crowdstrike",
        "okta",
        "zscaler",
        "netskope",
        "sysdig",
        "aquasecurity",
        "semgrep",
        "gitguardian",
        "doppler",
        "buildkite",
        "circleci",
        "gitlab",
        "spacelift",
        "env0",
        "kubecost",
        "honeycomb",
        "chronosphere",
        "cribl",
        "abnormal",
        "huntress",
        "varonis",
        "bigid",
        "onetrust",
        "secureframe",
        "thoropass",
        "hyperproof",
        "pantherlabs",
        "tines",
        "hackerone",
        "bugcrowd",
        "synack",
        "trailofbits",
        "fireblocks",
        "chainalysis",
        "trmlabs",
        "elliptic",
        "plaid",
        "fastly",
        "akamai",
        "prefect",
        "dagster",
        "airbyte",
        "fivetran",
        "dbtlabs",
        "confluent",
        "cockroachlabs",
        "yugabyte",
        "pingcap",
        "singlestore",
        "qdrant",
        "weaviate",
        "pinecone",
        "wandb",
        "arize",
        "lakera",
        "mistral",
        "groq",
        "coreweave",
        "digitalocean",
        "sourcegraph",
        "duplocloud",
        "humanitec",
    ),
    "ashby": (
        "sprinto",
        "render",
        "neon",
        "supabase",
        "modal",
        "anyscale",
        "langchain",
        "temporal",
        "sentry",
        "1password",
        "notion",
        "linear",
        "openai",
        "ramp",
        "replit",
        "elevenlabs",
        "perplexity",
        "posthog",
        "clerk",
        "cohere",
        "runway",
        "webflow",
        "miro",
        "axiom",
        "turso",
        "upstash",
        "convex",
        "resend",
        "workos",
        "stytch",
        "socket",
        "infisical",
        "dagger",
        "castai",
        "komodor",
        "groundcover",
        "sublimesecurity",
        "materialsecurity",
        "anecdotes",
        "torq",
        "runzero",
        "projectdiscovery",
        "openzeppelin",
        "alchemy",
        "blockaid",
        "sardine",
        "persona",
        "moderntreasury",
        "increase",
        "lithic",
        "deno",
        "inngest",
        "motherduck",
        "redpanda",
        "warpstream",
        "chroma",
        "hiddenlayer",
        "calypsoai",
        "baseten",
        "fireworks",
        "crusoe",
        "railway",
        "koyeb",
        "porter",
        "cortex",
        "opslevel",
        "getport",
    ),
    "lever": (
        "fly",
        "wealthfront",
        "spotify",
        "zoox",
        "outreach",
        "aiven",
        "timescale",
        "cobalt",
        "bishopfox",
        "nccgroup",
        "certik",
        "anchorage",
        "merkle",
        "alloy",
        "pangea",
        "orca",
        "lacework",
        "endorlabs",
        "swimlane",
        "protectai",
        "giskard",
        "fiddler",
        "zeet",
        "aptible",
        "northflank",
        "qovery",
        "roadie",
    ),
}

FREELANCE_BOARD_CONFIGS: tuple[tuple[str, str], ...] = (
    ("peopleperhour", "https://www.peopleperhour.com/freelance-jobs?q={q}"),
    ("codeur", "https://www.codeur.com/projects?q={q}"),
    ("freelance_de", "https://www.freelance.de/projekte?query={q}"),
    ("freelance_nl", "https://www.freelance.nl/opdrachten?q={q}"),
    ("addlance", "https://www.addlance.com/progetti/?s={q}"),
    ("kolabtree", "https://www.kolabtree.com/projects?q={q}"),
    ("contra", "https://contra.com/discover/projects?q={q}"),
    ("bark", "https://www.bark.com/en/us/s/?q={q}"),
    ("clutch", "https://clutch.co/it-services/cybersecurity?q={q}"),
)

FREELANCE_RSS_FEEDS: dict[str, str] = {
    "codeur": "https://www.codeur.com/projects.rss?q={q}",
}

FREELANCER_API_URL = "https://www.freelancer.com/api/projects/0.1/projects/active/"
FREELANCER_QUERIES: tuple[str, ...] = (
    "aws",
    "github actions",
    "terraform",
    "devops",
    "ci cd",
    "cloud security",
)

TURNSTILE_FALLBACK_PLATFORMS: frozenset[str] = frozenset(
    {"upwork", "peopleperhour", "contra", "fiverr", "bark", "clutch"}
)


def is_cloudflare_challenge(
    status_code: int,
    headers: Mapping[str, str] | None = None,
    html: str | None = None,
) -> bool:
    """Detect Cloudflare Turnstile / JS challenge walls from HTTP status, headers, or HTML."""
    lower_headers = {str(k).lower(): str(v).lower() for k, v in (headers or {}).items()}
    if "challenge" in lower_headers.get("cf-mitigated", ""):
        return True
    body = (html or "").lower()
    if any(
        marker in body
        for marker in ("just a moment...", "cf-turnstile", "challenges.cloudflare.com")
    ):
        return True
    if status_code in {403, 503} and ("cloudflare" in lower_headers.get("server", "")):
        return True
    return False

JOB_BOARD_SEARCH_CONFIGS: tuple[tuple[str, str], ...] = (
    ("wellfound", "https://wellfound.com/jobs?q={q}"),
    ("infojobs", "https://www.infojobs.net/jobsearch/search-results/list.xhtml?keyword={q}"),
    ("jobsforge", "https://jobsforge.com/jobs?q={q}"),
)

UPWORK_GQL_QUERY = """
query marketplaceJobPostingsSearch($marketPlaceJobFilter: MarketplaceJobPostingsSearchFilter) {
  marketplaceJobPostingsSearch(marketPlaceJobFilter: $marketPlaceJobFilter) {
    edges {
      node {
        id
        title
        description
        ciphertext
        createdDateTime
        publishedDateTime
        amount { amount currencyCode }
        client { location { country } totalSpent { amount } }
        skills { name }
      }
    }
  }
}
"""


_PAYMENT_VERIFIED_RE = re.compile(
    r"\b(?:payment\s+verified|verified\s+payment|payment\s+method\s+verified|"
    r"verified\s+client|deposit\s+made)\b",
    re.IGNORECASE,
)
_BUDGET_RE = re.compile(
    r"(?:(?:\$|€|£)\s?\d[\d,]*(?:\.\d+)?(?:\s*[-–]\s*(?:\$|€|£)?\s?\d[\d,]*(?:\.\d+)?)?"
    r"(?:\s*/\s*(?:hr|hour|day|mo))?|\bbudget\s*[:\-]?\s*(?:\$|€|£)?\s?\d[\d,]*)",
    re.IGNORECASE,
)


def extract_payment_and_budget_metadata(
    text: str,
    *,
    amount: Any = None,
    client_info: dict[str, Any] | None = None,
    base_score: float = 70.0,
) -> tuple[dict[str, Any], float]:
    """Extract payment_verified & budget indicators and compute boosted match_score."""
    payment_verified = bool(_PAYMENT_VERIFIED_RE.search(text or ""))
    if isinstance(client_info, dict):
        ver_status = str(client_info.get("verificationStatus") or "").strip().lower()
        total_spent_obj = client_info.get("totalSpent")
        spent_val = (
            float(total_spent_obj.get("amount") or 0)
            if isinstance(total_spent_obj, dict)
            else 0.0
        )
        if ver_status == "verified" or bool(client_info.get("paymentVerified")) or spent_val > 0:
            payment_verified = True

    budget: str | None = None
    if isinstance(amount, dict) and amount.get("amount"):
        curr = str(amount.get("currencyCode") or "USD").strip()
        budget = f"{amount['amount']} {curr}"
    else:
        m = _BUDGET_RE.search(text or "")
        if m:
            budget = m.group(0).strip()

    boost = (15.0 if payment_verified else 0.0) + (10.0 if budget else 0.0)
    match_score = min(100.0, round(base_score + boost, 2))
    raw_metadata: dict[str, Any] = {
        "payment_verified": payment_verified,
        "budget": budget,
        "has_budget": bool(budget),
        "match_score_boost": boost,
    }
    return raw_metadata, match_score


def _matches_core_stack(text: str) -> bool:
    lower = text.lower()
    return any(kw in lower for kw in _CORE_STACK_LOWER)


def _extract_non_agg_domain(raw_url: Any) -> str | None:
    if not isinstance(raw_url, str) or not raw_url.strip():
        return None
    dom = normalize_domain(raw_url.strip())
    if dom is None or is_aggregator_domain(dom):
        return None
    return dom


def _parse_dt(raw: Any, fallback: datetime) -> datetime:
    if isinstance(raw, (int, float)):
        ts = float(raw)
        if ts > 1e12:
            ts /= 1000.0
        return datetime.fromtimestamp(ts, tz=UTC)
    if isinstance(raw, str) and raw.strip():
        cleaned = raw.strip()
        try:
            dt = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
            return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
        except ValueError:
            pass
        try:
            dt = parsedate_to_datetime(cleaned)
            return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
        except (TypeError, ValueError):
            pass
    return fallback


def normalize_proxy_line(line: str, default_scheme: str = "http") -> str | None:
    """Normalize a raw proxy line into `http://ip:port` or `socks5://ip:port`."""
    cleaned = (line or "").strip()
    if not cleaned or cleaned.startswith("#"):
        return None
    if "://" not in cleaned:
        cleaned = f"{default_scheme}://{cleaned}"
    parsed = urlparse(cleaned)
    scheme = (parsed.scheme or default_scheme).lower()
    if scheme not in {"http", "https", "socks5", "socks5h"}:
        return None
    if scheme == "https":
        scheme = "http"
    elif scheme == "socks5h":
        scheme = "socks5"
    host = (parsed.hostname or "").strip()
    try:
        port = parsed.port
    except ValueError:
        return None
    if not host or port is None or not (1 <= port <= 65535):
        return None
    return f"{scheme}://{host}:{port}"


class UnrestrictedFreeProxyPool:
    """Zero-signup auto-rotating HTTP/SOCKS5 proxy pool from public feeds."""

    def __init__(
        self,
        *,
        explicit_proxy_url: str = "",
        session_factory: Callable[..., Any] | None = None,
        feeds: Sequence[tuple[str, str]] = PROXY_FEEDS,
        health_check_url: str = PROXY_HEALTH_CHECK_URL,
        refresh_interval_seconds: float = 600.0,
        min_pool_size: int = 3,
        health_check_batch_size: int = 25,
        health_check_timeout: float = 2.5,
        preflight_timeout: float = 8.0,
    ) -> None:
        self._explicit_proxy_url = (explicit_proxy_url or "").strip()
        self._session_factory = session_factory
        self._feeds = tuple(feeds)
        self._health_check_url = health_check_url
        self._refresh_interval_seconds = refresh_interval_seconds
        self._min_pool_size = max(1, min_pool_size)
        self._health_check_batch_size = max(1, min(25, health_check_batch_size))
        self._health_check_timeout = health_check_timeout
        self._preflight_timeout = max(0.5, preflight_timeout)
        self._verified: list[str] = (
            [self._explicit_proxy_url] if self._explicit_proxy_url else []
        )
        self._bad_proxies: set[str] = set()
        self._cursor: int = 0
        self._last_refreshed_at: float = (
            time.monotonic() if self._explicit_proxy_url else 0.0
        )
        self._refresh_lock = asyncio.Lock()

    @property
    def verified_proxies(self) -> list[str]:
        return list(self._verified)

    def _make_session(
        self,
        *,
        proxies: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> Any:
        effective_timeout = self._health_check_timeout if timeout is None else timeout
        if self._session_factory is not None:
            return self._session_factory(
                impersonate="chrome",
                proxies=proxies,
                timeout=effective_timeout,
            )
        return AsyncSession(
            impersonate="chrome",
            proxies=proxies,
            timeout=effective_timeout,
        )

    async def _fetch_feed(self, session: Any, default_scheme: str, url: str) -> list[str]:
        try:
            resp = await session.get(url)
        except Exception as exc:
            logger.debug("Proxy feed fetch failed (%s): %s", url, exc)
            return []
        if not (200 <= getattr(resp, "status_code", 0) < 300):
            return []
        text = getattr(resp, "text", "") or ""
        out: list[str] = []
        for raw_line in text.splitlines():
            norm = normalize_proxy_line(raw_line, default_scheme=default_scheme)
            if norm is not None:
                out.append(norm)
        return out

    async def fetch_candidates(self) -> list[str]:
        """Fetch and normalize proxy candidates concurrently across all public feeds."""
        async with self._make_session(proxies=None, timeout=10.0) as session:
            feed_batches = await asyncio.gather(
                *(self._fetch_feed(session, scheme, url) for scheme, url in self._feeds)
            )
        seen: set[str] = set()
        candidates: list[str] = []
        for batch in feed_batches:
            for proxy in batch:
                if proxy not in seen and proxy not in self._bad_proxies:
                    seen.add(proxy)
                    candidates.append(proxy)
        random.shuffle(candidates)
        return candidates

    async def _check_single_proxy(self, proxy_url: str) -> str | None:
        proxies = {"http": proxy_url, "https": proxy_url}
        try:
            async with self._make_session(
                proxies=proxies, timeout=self._health_check_timeout
            ) as session:
                resp = await session.get(self._health_check_url)
                if 200 <= getattr(resp, "status_code", 0) < 300:
                    return proxy_url
        except Exception:
            return None
        return None

    async def health_check_batch(self, candidates: Sequence[str]) -> list[str]:
        """Health-check a batch of proxy candidates concurrently against httpbin.org/ip."""
        if not candidates:
            return []
        results = await asyncio.gather(
            *(self._check_single_proxy(proxy) for proxy in candidates)
        )
        return [proxy for proxy in results if proxy is not None]

    async def refresh(self, *, force: bool = False) -> list[str]:
        """Refresh the live verified proxy pool when below threshold or TTL expired."""
        async with self._refresh_lock:
            now_mono = time.monotonic()
            ttl_expired = (
                self._last_refreshed_at == 0.0
                or (now_mono - self._last_refreshed_at) >= self._refresh_interval_seconds
            )
            if not force and len(self._verified) >= self._min_pool_size and not ttl_expired:
                return list(self._verified)

            verified: list[str] = []
            if self._explicit_proxy_url and self._explicit_proxy_url not in self._bad_proxies:
                verified.append(self._explicit_proxy_url)

            async def _probe_once() -> None:
                candidates = await self.fetch_candidates()
                batch = candidates[: self._health_check_batch_size]
                if not batch:
                    return
                healthy = await self.health_check_batch(batch)
                for proxy in healthy:
                    if proxy not in verified:
                        verified.append(proxy)

            try:
                await asyncio.wait_for(_probe_once(), timeout=self._preflight_timeout)
            except TimeoutError:
                logger.warning(
                    "Free proxy pre-flight hit %.1fs timeout; continuing with %d verified proxies.",
                    self._preflight_timeout,
                    len(verified),
                )

            self._verified = verified
            self._cursor = 0
            self._last_refreshed_at = time.monotonic()
            return list(self._verified)

    async def get_proxy(self) -> str | None:
        """Return the next verified proxy, auto-refreshing if pool drops below 3 or 10m TTL."""
        now_mono = time.monotonic()
        ttl_expired = (
            self._last_refreshed_at == 0.0
            or (now_mono - self._last_refreshed_at) >= self._refresh_interval_seconds
        )
        if not self._verified or (
            len(self._verified) < self._min_pool_size and not self._explicit_proxy_url
        ) or ttl_expired:
            await self.refresh()
        if not self._verified:
            return None
        proxy = self._verified[self._cursor % len(self._verified)]
        self._cursor = (self._cursor + 1) % len(self._verified)
        return proxy

    def mark_bad(self, proxy_url: str | None) -> None:
        """Immediately evict a failing/blocked proxy IP from the verified pool."""
        if not proxy_url:
            return
        self._bad_proxies.add(proxy_url)
        if proxy_url in self._verified:
            removed_idx = self._verified.index(proxy_url)
            self._verified.pop(removed_idx)
            if removed_idx < self._cursor:
                self._cursor = max(0, self._cursor - 1)
        if self._verified:
            self._cursor %= len(self._verified)
        else:
            self._cursor = 0


class StealthMarketplacesConnector(BaseConnector):
    """Automated zero-email proxy + curl_cffi stealth search across all platforms."""

    source_name = "stealth_marketplaces"
    _keyword_offset: int = 0

    def __init__(
        self,
        *,
        proxy_url: str | None = None,
        proxy_pool: UnrestrictedFreeProxyPool | None = None,
        session_factory: Callable[..., Any] | None = None,
        browser_fetcher: Callable[[str], Any] | None = None,
        keywords: Sequence[str] = CORE_SEARCH_KEYWORDS,
        keywords_per_run: int = 4,
        ats_slugs_per_provider: int = 35,
        jitter_range: tuple[float, float] = (2.0, 4.0),
        timeout: float = 25.0,
        max_retries: int = 2,
    ) -> None:
        if proxy_url is not None:
            resolved_proxy = proxy_url.strip()
        else:
            res_proxy = (getattr(settings, "RESIDENTIAL_PROXY_URL", "") or "").strip()
            mkt_proxy = (getattr(settings, "MARKETPLACE_PROXY_URL", "") or "").strip()
            resolved_proxy = res_proxy or mkt_proxy
        self._proxy_url = resolved_proxy
        self._session_factory = session_factory
        self._browser_fetcher = browser_fetcher
        self._proxy_pool = proxy_pool or UnrestrictedFreeProxyPool(
            explicit_proxy_url=self._proxy_url,
            session_factory=session_factory,
        )
        self._keywords = tuple(keywords)
        self._keywords_per_run = max(1, keywords_per_run)
        self._ats_slugs_per_provider = max(1, ats_slugs_per_provider)
        self._jitter_range = jitter_range
        self._timeout = timeout
        self._max_retries = max(0, max_retries)
        self._cloudflare_blocked_count = 0
        self.last_stats: dict[str, Any] = {}

    def _build_proxies(self) -> dict[str, str] | None:
        if not self._proxy_url:
            return None
        return {"http": self._proxy_url, "https": self._proxy_url}

    def _next_keywords(self) -> list[str]:
        if not self._keywords:
            return []
        total = len(self._keywords)
        count = min(self._keywords_per_run, total)
        start = StealthMarketplacesConnector._keyword_offset % total
        StealthMarketplacesConnector._keyword_offset += count
        return [self._keywords[(start + i) % total] for i in range(count)]

    async def _jitter(self) -> None:
        low, high = self._jitter_range
        if high > 0 and high >= low:
            await asyncio.sleep(random.uniform(low, high))

    async def _fetch_via_playwright(self, url: str) -> Any | None:
        """Optional headless Chromium stealth fallback for Cloudflare Turnstile walls."""
        if self._browser_fetcher is not None:
            try:
                html = await self._browser_fetcher(url)
                if isinstance(html, str) and html.strip():
                    return type(
                        "_BrowserResp",
                        (),
                        {"status_code": 200, "text": html, "headers": {}, "cookies": {}},
                    )()
                return html
            except Exception as exc:
                logger.debug("Injected browser_fetcher failed for %s: %s", url, exc)
                return None

        try:
            from playwright.async_api import async_playwright
        except ImportError:
            return None

        try:
            async with async_playwright() as pw:
                launch_kwargs: dict[str, Any] = {
                    "headless": True,
                    "args": [
                        "--disable-blink-features=AutomationControlled",
                        "--no-sandbox",
                    ],
                }
                if self._proxy_url:
                    launch_kwargs["proxy"] = {"server": self._proxy_url}
                browser = await pw.chromium.launch(**launch_kwargs)
                try:
                    page = await browser.new_page()
                    await page.goto(url, wait_until="domcontentloaded", timeout=12_000)
                    html = await page.content()
                    if is_cloudflare_challenge(200, {}, html):
                        return None
                    return type(
                        "_BrowserResp",
                        (),
                        {"status_code": 200, "text": html, "headers": {}, "cookies": {}},
                    )()
                finally:
                    await browser.close()
        except Exception as exc:
            logger.debug("Playwright stealth fallback unavailable/failed for %s: %s", url, exc)
            return None

    async def _stealth_request(
        self,
        session: Any,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
        platform: str | None = None,
    ) -> Any | None:
        """Execute a curl_cffi request with proxy rotation, Turnstile detection, and fallback."""
        saw_cloudflare = False
        for attempt in range(self._max_retries + 1):
            if attempt > 0:
                await self._jitter()
            proxy = await self._proxy_pool.get_proxy()
            req_proxies = {"http": proxy, "https": proxy} if proxy else None
            try:
                if method == "POST":
                    resp = await session.post(
                        url,
                        headers=headers,
                        json=json_body,
                        **({"proxies": req_proxies} if req_proxies else {}),
                    )
                else:
                    resp = await session.get(
                        url,
                        headers=headers,
                        **({"proxies": req_proxies} if req_proxies else {}),
                    )
            except Exception as exc:
                logger.debug("Stealth request error (%s %s via %s): %s", method, url, proxy, exc)
                self._proxy_pool.mark_bad(proxy)
                continue

            status_code = getattr(resp, "status_code", 0)
            resp_headers = getattr(resp, "headers", None)
            resp_text = getattr(resp, "text", "") or ""
            if is_cloudflare_challenge(status_code, resp_headers, resp_text):
                saw_cloudflare = True
                self._cloudflare_blocked_count += 1
                self._proxy_pool.mark_bad(proxy)
                continue
            if status_code in {403, 429}:
                logger.debug(
                    "Stealth %s on %s via %s (attempt %d)",
                    status_code,
                    url,
                    proxy,
                    attempt + 1,
                )
                self._proxy_pool.mark_bad(proxy)
                continue
            if 200 <= status_code < 300:
                return resp
            return None

        if saw_cloudflare and method == "GET" and platform in TURNSTILE_FALLBACK_PLATFORMS:
            return await self._fetch_via_playwright(url)
        return None

    def _classify_and_accept(self, payload: RawSignalPayload) -> RawSignalPayload | None:
        """Route 100% of items through intent_filter.classify_payload before insertion."""
        classification = classify_payload(payload)
        if classification.is_rejected:
            return None
        payload.structured_data["opportunity_type"] = classification.track
        if classification.signal_reason:
            payload.structured_data["signal_reason"] = classification.signal_reason
        if classification.matched_stack:
            payload.structured_data["matched_stack"] = list(classification.matched_stack)
        if classification.proof_angle:
            payload.structured_data["proof_of_work_angle"] = classification.proof_angle
        if classification.track in {"job", "internship"}:
            payload.signal_category = SignalCategory.HIRING
            payload.evidence_scope = EvidenceScope.JOB_POST
        return payload

    async def _fetch_upwork(
        self,
        session: Any,
        keywords: Sequence[str],
        now: datetime,
    ) -> list[RawSignalPayload]:
        """Fetch Upwork jobs via visitor_gql_token + GraphQL using rotating proxy pool."""
        init_resp = await self._stealth_request(
            session,
            "GET",
            "https://www.upwork.com/nx/search/jobs/?q=aws",
            platform="upwork",
        )
        if init_resp is None:
            return []

        token = ""
        cookies = getattr(init_resp, "cookies", None)
        if cookies is not None:
            token = str(cookies.get("visitor_gql_token") or "").strip()
        if not token:
            html_text = getattr(init_resp, "text", "") or ""
            match = _VISITOR_TOKEN_RE.search(html_text)
            if match:
                token = match.group(1).strip()
        if not token:
            return []

        results: list[RawSignalPayload] = []
        seen_ids: set[str] = set()
        for kw in keywords:
            await self._jitter()
            gql_resp = await self._stealth_request(
                session,
                "POST",
                "https://www.upwork.com/api/graphql/v1",
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                },
                json_body={
                    "query": UPWORK_GQL_QUERY,
                    "variables": {"marketPlaceJobFilter": {"searchTerm_eq": {"andTerms_all": kw}}},
                },
            )
            if gql_resp is None:
                continue
            try:
                body = gql_resp.json()
            except Exception:
                continue
            edges = (
                (((body or {}).get("data") or {}).get("marketplaceJobPostingsSearch") or {}).get(
                    "edges"
                )
                or []
            )
            for edge in edges:
                node = (edge or {}).get("node") if isinstance(edge, dict) else None
                if not isinstance(node, dict):
                    continue
                job_id = str(node.get("id") or node.get("ciphertext") or "").strip()
                title = str(node.get("title") or "").strip()
                desc = str(node.get("description") or "").strip()
                if not job_id or not title or job_id in seen_ids:
                    continue
                seen_ids.add(job_id)
                ciphertext = str(node.get("ciphertext") or job_id).strip("~")
                job_url = f"https://www.upwork.com/jobs/~{ciphertext}"
                posted_at = _parse_dt(
                    node.get("publishedDateTime") or node.get("createdDateTime"), now
                )
                skills = [
                    str(s.get("name") or "")
                    for s in (node.get("skills") or [])
                    if isinstance(s, dict) and s.get("name")
                ]
                raw_meta, match_score = extract_payment_and_budget_metadata(
                    f"{title} {desc}",
                    amount=node.get("amount"),
                    client_info=node.get("client"),
                )
                raw = RawSignalPayload(
                    source_name="upwork",
                    external_id=f"upwork:{job_id}",
                    source_url=job_url,
                    company_name=f"Upwork Client ({job_id[:8]})",
                    domain_hint=None,
                    signal_type="freelance_marketplace_lead",
                    signal_category=SignalCategory.ACTIVE_DEMAND,
                    evidence_scope=EvidenceScope.MARKETPLACE_LISTING,
                    raw_excerpt=f"[UPWORK] {title} — {desc[:240]}"[:500],
                    structured_data={
                        "platform": "upwork",
                        "channel": "upwork",
                        "opportunity_type": "freelance",
                        "job_title": title,
                        "description": desc[:1000],
                        "skills": skills,
                        "keyword": kw,
                        "payment_verified": raw_meta["payment_verified"],
                        "budget": raw_meta["budget"],
                        "match_score": match_score,
                        "raw_metadata": raw_meta,
                    },
                    captured_at=posted_at,
                )
                accepted = self._classify_and_accept(raw)
                if accepted is not None:
                    results.append(accepted)
        return results

    def _parse_html_cards(
        self,
        html_text: str,
        *,
        platform: str,
        base_url: str,
        opportunity_type: str,
        now: datetime,
        seen_urls: set[str],
    ) -> list[RawSignalPayload]:
        soup = BeautifulSoup(html_text or "", "html.parser")
        results: list[RawSignalPayload] = []
        selectors = (
            "article, div.project-item, div.job-card, div.search-result, "
            "li.job-item, div[data-job-id], div.provider-row"
        )
        cards = soup.select(selectors)
        if not cards:
            cards = [a.parent for a in soup.select("a[href]") if a.parent is not None][:30]

        for idx, card in enumerate(cards[:40]):
            link = card.find("a", href=True) if card.name != "a" else card
            if link is None:
                continue
            href = str(link.get("href") or "").strip()
            if not href or href.startswith(("#", "javascript:")):
                continue
            full_url = urljoin(base_url, href)
            if full_url in seen_urls or not full_url.startswith("http"):
                continue
            title_el = card.find(["h1", "h2", "h3", "h4"]) or link
            title = " ".join(title_el.get_text(" ", strip=True).split())
            body_text = " ".join(card.get_text(" ", strip=True).split())
            if len(title) < 6 or not _matches_core_stack(f"{title} {body_text}"):
                continue

            seen_urls.add(full_url)
            track = "internship" if _INTERN_RE.search(f"{title} {body_text}") else opportunity_type
            ev_scope = (
                EvidenceScope.JOB_POST
                if track in {"job", "internship"}
                else EvidenceScope.MARKETPLACE_LISTING
            )
            sig_cat = (
                SignalCategory.HIRING
                if track in {"job", "internship"}
                else SignalCategory.ACTIVE_DEMAND
            )
            sig_type = (
                "freelance_marketplace_lead"
                if track == "freelance"
                else "open_devops_security_role"
            )
            raw_meta, match_score = extract_payment_and_budget_metadata(f"{title} {body_text}")
            raw = RawSignalPayload(
                source_name=platform,
                external_id=f"{platform}:{hash((full_url, idx)) & 0xFFFFFFFF}",
                source_url=full_url,
                company_name=f"{platform.replace('_', ' ').title()} Lead",
                domain_hint=_extract_non_agg_domain(full_url),
                signal_type=sig_type,
                signal_category=sig_cat,
                evidence_scope=ev_scope,
                raw_excerpt=f"[{platform.upper()}] {title} — {body_text[:220]}"[:500],
                structured_data={
                    "platform": platform,
                    "channel": platform,
                    "opportunity_type": track,
                    "job_title": title,
                    "description": body_text[:800],
                    "payment_verified": raw_meta["payment_verified"],
                    "budget": raw_meta["budget"],
                    "match_score": match_score,
                    "raw_metadata": raw_meta,
                },
                captured_at=now,
            )
            accepted = self._classify_and_accept(raw)
            if accepted is not None:
                results.append(accepted)
        return results

    async def _fetch_freelancer_direct(
        self,
        session: Any,
        now: datetime,
    ) -> list[RawSignalPayload]:
        """Query Freelancer.com direct unauthenticated JSON API (no proxy required)."""
        results: list[RawSignalPayload] = []
        seen_ids: set[str] = set()
        for q in FREELANCER_QUERIES:
            url = (
                f"{FREELANCER_API_URL}?query={quote_plus(q)}"
                "&limit=20&job_details=true&user_details=true"
            )
            try:
                resp = await session.get(url)
                if not (200 <= getattr(resp, "status_code", 0) < 300):
                    continue
                body = resp.json()
            except Exception:
                continue

            result_obj = (body or {}).get("result") if isinstance(body, dict) else None
            projects = (result_obj or {}).get("projects") if isinstance(result_obj, dict) else None
            users = (result_obj or {}).get("users") if isinstance(result_obj, dict) else {}
            if not isinstance(projects, list):
                continue

            for proj in projects:
                if not isinstance(proj, dict):
                    continue
                pid = str(proj.get("id") or "").strip()
                title = str(proj.get("title") or "").strip()
                desc = str(
                    proj.get("preview_description") or proj.get("description") or ""
                ).strip()
                if not pid or not title or pid in seen_ids:
                    continue
                seen_ids.add(pid)
                seo_url = str(proj.get("seo_url") or "").strip().lstrip("/")
                proj_url = (
                    f"https://www.freelancer.com/projects/{seo_url}"
                    if seo_url
                    else f"https://www.freelancer.com/projects/{pid}"
                )
                currency_obj = proj.get("currency") or {}
                currency_code = str(currency_obj.get("code") or "USD").strip()
                budget_obj = proj.get("budget") or {}
                b_min = budget_obj.get("minimum")
                b_max = budget_obj.get("maximum")
                budget_amount = b_max if b_max is not None else b_min

                owner_id = str(proj.get("owner_id") or "")
                owner_info = users.get(owner_id, {}) if isinstance(users, dict) else {}
                owner_status = (
                    owner_info.get("status") if isinstance(owner_info, dict) else {}
                ) or {}
                payment_verified_flag = bool(
                    owner_status.get("payment_verified")
                    or proj.get("payment_verified")
                )

                raw_meta, match_score = extract_payment_and_budget_metadata(
                    f"{title} {desc}",
                    amount=(
                        {"amount": budget_amount, "currencyCode": currency_code}
                        if budget_amount is not None
                        else None
                    ),
                    client_info={"paymentVerified": payment_verified_flag},
                )
                raw = RawSignalPayload(
                    source_name="freelancer",
                    external_id=f"freelancer:{pid}",
                    source_url=proj_url,
                    company_name=f"Freelancer Client ({pid[:8]})",
                    domain_hint=None,
                    signal_type="freelance_marketplace_lead",
                    signal_category=SignalCategory.ACTIVE_DEMAND,
                    evidence_scope=EvidenceScope.MARKETPLACE_LISTING,
                    raw_excerpt=f"[FREELANCER] {title} — {desc[:240]}"[:500],
                    structured_data={
                        "platform": "freelancer",
                        "channel": "freelancer",
                        "opportunity_type": "freelance",
                        "job_title": title,
                        "description": desc[:1000],
                        "keyword": q,
                        "payment_verified": raw_meta["payment_verified"],
                        "budget": raw_meta["budget"],
                        "match_score": match_score,
                        "raw_metadata": raw_meta,
                    },
                    captured_at=_parse_dt(proj.get("submitdate"), now),
                )
                accepted = self._classify_and_accept(raw)
                if accepted is not None:
                    results.append(accepted)
        return results

    async def _fetch_freelance_boards(
        self,
        session: Any,
        keywords: Sequence[str],
        now: datetime,
    ) -> list[RawSignalPayload]:
        results: list[RawSignalPayload] = []
        seen_urls: set[str] = set()
        kw = keywords[0] if keywords else "DevSecOps"
        for platform, template in FREELANCE_BOARD_CONFIGS:
            try:
                await self._jitter()
                rss_template = FREELANCE_RSS_FEEDS.get(platform)
                if rss_template:
                    try:
                        rss_resp = await session.get(rss_template.format(q=quote_plus(kw)))
                        if 200 <= getattr(rss_resp, "status_code", 0) < 300:
                            root = ET.fromstring(getattr(rss_resp, "text", "") or "")
                            rss_items = root.findall("./channel/item")
                            if rss_items:
                                for item in rss_items[:25]:
                                    title = (item.findtext("title") or "").strip()
                                    link = (item.findtext("link") or "").strip()
                                    desc = (item.findtext("description") or "").strip()
                                    if (
                                        not title
                                        or not link
                                        or link in seen_urls
                                        or not _matches_core_stack(f"{title} {desc}")
                                    ):
                                        continue
                                    seen_urls.add(link)
                                    raw_meta, match_score = extract_payment_and_budget_metadata(
                                        f"{title} {desc}"
                                    )
                                    raw = RawSignalPayload(
                                        source_name=platform,
                                        external_id=f"{platform}_rss:{link}",
                                        source_url=link,
                                        company_name=f"{platform.title()} Lead",
                                        domain_hint=None,
                                        signal_type="freelance_marketplace_lead",
                                        signal_category=SignalCategory.ACTIVE_DEMAND,
                                        evidence_scope=EvidenceScope.MARKETPLACE_LISTING,
                                        raw_excerpt=f"[{platform.upper()}] {title}"[:500],
                                        structured_data={
                                            "platform": platform,
                                            "channel": platform,
                                            "opportunity_type": "freelance",
                                            "job_title": title,
                                            "description": desc[:800],
                                            "payment_verified": raw_meta["payment_verified"],
                                            "budget": raw_meta["budget"],
                                            "match_score": match_score,
                                            "raw_metadata": raw_meta,
                                        },
                                        captured_at=_parse_dt(item.findtext("pubDate"), now),
                                    )
                                    accepted = self._classify_and_accept(raw)
                                    if accepted is not None:
                                        results.append(accepted)
                                continue
                    except Exception:
                        pass

                url = template.format(q=quote_plus(kw))
                resp = await self._stealth_request(session, "GET", url, platform=platform)
                if resp is None:
                    continue
                results.extend(
                    self._parse_html_cards(
                        getattr(resp, "text", "") or "",
                        platform=platform,
                        base_url=url,
                        opportunity_type="freelance",
                        now=now,
                        seen_urls=seen_urls,
                    )
                )
            except Exception as exc:
                logger.warning("Stealth freelance board '%s' failed: %s", platform, exc)
        return results

    async def _fetch_linkedin_guest(
        self,
        session: Any,
        keywords: Sequence[str],
        now: datetime,
    ) -> list[RawSignalPayload]:
        """Query LinkedIn Guest Jobs API for full-time/contract (F,C) and internships (I)."""
        results: list[RawSignalPayload] = []
        seen_urls: set[str] = set()
        track_specs = (("F,C", "job"), ("I", "internship"))
        for kw in keywords[:3]:
            for f_jt, default_track in track_specs:
                await self._jitter()
                url = (
                    "https://www.linkedin.com/jobs-guest/jobs/api/seeMoreJobPostings/search"
                    f"?keywords={quote_plus(kw)}&f_TPR=r86400&f_JT={f_jt}"
                )
                resp = await self._stealth_request(session, "GET", url)
                if resp is None:
                    continue
                soup = BeautifulSoup(getattr(resp, "text", "") or "", "html.parser")
                for card in soup.select("li, div.base-card"):
                    link = card.select_one("a.base-card__full-link, a[href*='/jobs/view/']")
                    if link is None:
                        continue
                    job_url = str(link.get("href") or "").split("?", 1)[0].strip()
                    if not job_url or job_url in seen_urls:
                        continue
                    title_el = card.select_one(
                        "h3.base-search-card__title, span.sr-only"
                    ) or link
                    comp_el = card.select_one("h4.base-search-card__subtitle, a.hidden-nested-link")
                    loc_el = card.select_one("span.job-search-card__location")
                    time_el = card.select_one("time")
                    title = " ".join(title_el.get_text(" ", strip=True).split())
                    company = (
                        " ".join(comp_el.get_text(" ", strip=True).split())
                        if comp_el
                        else "LinkedIn Employer"
                    )
                    location = " ".join(loc_el.get_text(" ", strip=True).split()) if loc_el else ""
                    if not title or not _matches_core_stack(f"{title} {kw}"):
                        continue
                    seen_urls.add(job_url)
                    posted_at = _parse_dt(time_el.get("datetime") if time_el else None, now)
                    track = "internship" if _INTERN_RE.search(title) else default_track
                    raw = RawSignalPayload(
                        source_name="linkedin",
                        external_id=f"linkedin:{job_url}",
                        source_url=job_url,
                        company_name=company,
                        domain_hint=None,
                        signal_type="open_devops_security_role",
                        signal_category=SignalCategory.HIRING,
                        evidence_scope=EvidenceScope.JOB_POST,
                        raw_excerpt=(
                            f"[LINKEDIN] {title} at {company}"
                            + (f" ({location})" if location else "")
                        )[:500],
                        structured_data={
                            "platform": "linkedin",
                            "channel": "linkedin",
                            "opportunity_type": track,
                            "job_title": title,
                            "company_name": company,
                            "location": location,
                            "description": f"{title} {kw} {location}",
                        },
                        captured_at=posted_at,
                    )
                    accepted = self._classify_and_accept(raw)
                    if accepted is not None:
                        results.append(accepted)
        return results

    async def _fetch_remotive(
        self,
        session: Any,
        now: datetime,
    ) -> list[RawSignalPayload]:
        """Query Remotive free JSON API filtered by the 40-keyword stack."""
        resp = await self._stealth_request(
            session, "GET", "https://remotive.com/api/remote-jobs?limit=100"
        )
        if resp is None:
            return []
        try:
            data = resp.json()
        except Exception:
            return []
        jobs = data.get("jobs") if isinstance(data, dict) else None
        if not isinstance(jobs, list):
            return []

        results: list[RawSignalPayload] = []
        for item in jobs:
            if not isinstance(item, dict):
                continue
            title = str(item.get("title") or "").strip()
            company = str(item.get("company_name") or "").strip() or "Remotive Employer"
            job_url = str(item.get("url") or "").strip()
            desc = str(item.get("description") or "").strip()
            tags = " ".join(str(t) for t in (item.get("tags") or []))
            if not title or not job_url or not _matches_core_stack(f"{title} {tags} {desc[:500]}"):
                continue
            track = "internship" if _INTERN_RE.search(title) else "job"
            posted_at = _parse_dt(item.get("publication_date"), now)
            raw = RawSignalPayload(
                source_name="remotive",
                external_id=f"remotive:{item.get('id') or job_url}",
                source_url=job_url,
                company_name=company,
                domain_hint=None,
                signal_type="open_devops_security_role",
                signal_category=SignalCategory.HIRING,
                evidence_scope=EvidenceScope.JOB_POST,
                raw_excerpt=f"[REMOTIVE] {title} at {company}"[:500],
                structured_data={
                    "platform": "remotive",
                    "channel": "remotive",
                    "opportunity_type": track,
                    "job_title": title,
                    "company_name": company,
                    "description": desc[:800],
                    "tags": item.get("tags") or [],
                },
                captured_at=posted_at,
            )
            accepted = self._classify_and_accept(raw)
            if accepted is not None:
                results.append(accepted)
        return results

    async def _fetch_niche_job_boards(
        self,
        session: Any,
        keywords: Sequence[str],
        now: datetime,
    ) -> list[RawSignalPayload]:
        results: list[RawSignalPayload] = []
        seen_urls: set[str] = set()
        kw = keywords[0] if keywords else "DevSecOps"
        for platform, template in JOB_BOARD_SEARCH_CONFIGS:
            try:
                await self._jitter()
                url = template.format(q=quote_plus(kw))
                resp = await self._stealth_request(session, "GET", url)
                if resp is None:
                    continue
                results.extend(
                    self._parse_html_cards(
                        getattr(resp, "text", "") or "",
                        platform=platform,
                        base_url=url,
                        opportunity_type="job",
                        now=now,
                        seen_urls=seen_urls,
                    )
                )
            except Exception as exc:
                logger.warning("Stealth job board '%s' failed: %s", platform, exc)
        return results

    async def _fetch_ats_boards(
        self,
        session: Any,
        now: datetime,
    ) -> list[RawSignalPayload]:
        """Query official Greenhouse, Lever, and Ashby JSON APIs across 150+ startups."""
        results: list[RawSignalPayload] = []
        seen_urls: set[str] = set()
        provider_endpoints = {
            "greenhouse": "https://boards-api.greenhouse.io/v1/boards/{slug}/jobs?content=true",
            "lever": "https://api.lever.co/v0/postings/{slug}?mode=json",
            "ashby": "https://api.ashbyhq.com/posting-api/job-board/{slug}",
        }
        for provider, slugs in ATS_STARTUP_BOARDS.items():
            template = provider_endpoints[provider]
            for slug in slugs[: self._ats_slugs_per_provider]:
                try:
                    url = template.format(slug=slug)
                    resp = await self._stealth_request(session, "GET", url)
                    if resp is None:
                        continue
                    data = resp.json()
                    if provider == "greenhouse":
                        jobs = data.get("jobs", []) if isinstance(data, dict) else []
                    elif provider == "ashby":
                        jobs = data.get("jobs", []) if isinstance(data, dict) else []
                    else:
                        jobs = data if isinstance(data, list) else []

                    for item in jobs:
                        if not isinstance(item, dict):
                            continue
                        title = str(item.get("title") or item.get("text") or "").strip()
                        job_url = str(
                            item.get("absolute_url")
                            or item.get("jobUrl")
                            or item.get("hostedUrl")
                            or ""
                        ).strip()
                        if not title or not job_url or job_url in seen_urls:
                            continue
                        desc = str(
                            item.get("content")
                            or item.get("descriptionPlain")
                            or item.get("description")
                            or ""
                        )
                        if not _matches_core_stack(f"{title} {desc[:400]}"):
                            continue
                        seen_urls.add(job_url)
                        track = "internship" if _INTERN_RE.search(title) else "job"
                        posted_at = _parse_dt(
                            item.get("updated_at")
                            or item.get("publishedAt")
                            or item.get("createdAt"),
                            now,
                        )
                        company_display = slug.replace("-", " ").title()
                        raw = RawSignalPayload(
                            source_name=provider,
                            external_id=f"{provider}:{slug}:{item.get('id') or job_url}",
                            source_url=job_url,
                            company_name=company_display,
                            domain_hint=None,
                            signal_type="open_devops_security_role",
                            signal_category=SignalCategory.HIRING,
                            evidence_scope=EvidenceScope.JOB_POST,
                            raw_excerpt=f"[{provider.upper()}] {title} at {company_display}"[:500],
                            structured_data={
                                "platform": provider,
                                "channel": provider,
                                "ats_provider": provider,
                                "ats_slug": slug,
                                "opportunity_type": track,
                                "job_title": title,
                                "company_name": company_display,
                                "description": desc[:600],
                            },
                            captured_at=posted_at,
                        )
                        accepted = self._classify_and_accept(raw)
                        if accepted is not None:
                            results.append(accepted)
                except Exception as exc:
                    logger.debug("ATS %s/%s failed: %s", provider, slug, exc)
        return results

    async def _fetch_lobsters_rss(
        self,
        session: Any,
        now: datetime,
    ) -> list[RawSignalPayload]:
        """Poll Lobsters tag RSS filtered strictly by hiring intent + 40-keyword stack."""
        rss_url = "https://lobste.rs/t/security,devops,linux,go,python.rss"
        resp = await self._stealth_request(session, "GET", rss_url)
        if resp is None:
            return []
        try:
            root = ET.fromstring(getattr(resp, "text", "") or "")
        except ET.ParseError:
            return []

        results: list[RawSignalPayload] = []
        for item in root.findall("./channel/item"):
            title = (item.findtext("title") or "").strip()
            link = (item.findtext("link") or "").strip()
            desc = (item.findtext("description") or "").strip()
            pub_date = (item.findtext("pubDate") or "").strip()
            combined = f"{title} {desc}"
            if not title or not link:
                continue
            if not (_HIRING_INTENT_RE.search(combined) and _matches_core_stack(combined)):
                continue
            raw = RawSignalPayload(
                source_name="lobsters",
                external_id=f"lobsters_rss:{link}",
                source_url=link,
                company_name="Lobsters Hiring Lead",
                domain_hint=_extract_non_agg_domain(link),
                signal_type="lobsters_security_discussion",
                signal_category=SignalCategory.ACTIVE_DEMAND,
                evidence_scope=EvidenceScope.PUBLIC_FORUM_POST,
                raw_excerpt=f"[LOBSTERS RSS] {title}"[:500],
                structured_data={
                    "platform": "lobsters",
                    "channel": "lobsters",
                    "job_title": title,
                    "description": desc[:800],
                },
                captured_at=_parse_dt(pub_date, now),
            )
            accepted = self._classify_and_accept(raw)
            if accepted is not None:
                results.append(accepted)
        return results

    async def fetch_new(self, since: datetime) -> list[RawSignalPayload]:
        """Run isolated stealth discovery across freelance, jobs/internships, ATS, and RSS."""
        _ = since
        now = datetime.now(UTC)
        keywords = self._next_keywords()
        proxies = self._build_proxies()

        def _make_session() -> Any:
            if self._session_factory is not None:
                return self._session_factory(
                    impersonate="chrome",
                    proxies=proxies,
                    timeout=self._timeout,
                )
            return AsyncSession(
                impersonate="chrome",
                proxies=proxies,
                timeout=self._timeout,
            )

        start_mono = time.monotonic()
        self._cloudflare_blocked_count = 0
        last_error: str | None = None
        payloads: list[RawSignalPayload] = []
        async with _make_session() as session:
            tasks: list[tuple[str, Any]] = [
                ("freelancer", self._fetch_freelancer_direct(session, now)),
                ("upwork", self._fetch_upwork(session, keywords, now)),
                ("freelance_boards", self._fetch_freelance_boards(session, keywords, now)),
                ("linkedin", self._fetch_linkedin_guest(session, keywords, now)),
                ("remotive", self._fetch_remotive(session, now)),
                ("niche_job_boards", self._fetch_niche_job_boards(session, keywords, now)),
                ("hiring_ats", self._fetch_ats_boards(session, now)),
                ("lobsters", self._fetch_lobsters_rss(session, now)),
            ]
            for platform_group, coro in tasks:
                try:
                    batch = await coro
                    payloads.extend(batch)
                except Exception as exc:
                    last_error = str(exc)
                    logger.warning(
                        "StealthMarketplacesConnector '%s' failed cleanly: %s",
                        platform_group,
                        exc,
                    )
        elapsed_ms = round((time.monotonic() - start_mono) * 1000.0, 1)
        self.last_stats = {
            "connector": self.source_name,
            "fetched_count": len(payloads),
            "cloudflare_blocked_count": self._cloudflare_blocked_count,
            "elapsed_ms": elapsed_ms,
            "error": last_error,
        }
        logger.info("connector_summary=%s", self.last_stats)
        return payloads
