"""Hiring intelligence connector for HN Algolia and public ATS JSON job boards."""

import asyncio
import re
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

import httpx

from app.connectors.base import BaseConnector, RawSignalPayload
from app.db.models import EvidenceScope, SignalCategory
from app.pipeline.normalizer import is_aggregator_domain, normalize_domain

HN_ALGOLIA_URL = (
    "https://hn.algolia.com/api/v1/search_by_date?query=DevOps%20AWS&tags=story"
)
_USER_AGENT = "ProjectBrahmastra-EngineA/0.1 (passive-hiring-observer)"

_ROLE_RE = re.compile(
    r"\b(devops|platform|infrastructure|infra|security|devsecops|cloud|sre|"
    r"site\s+reliability|kubernetes|terraform|appsec|secops|iam|compliance)\b",
    re.IGNORECASE,
)

# Verified high-growth SaaS & AI company slugs split by ATS provider (30+ active boards).
DEFAULT_ASHBY_SLUGS: tuple[str, ...] = (
    "notion",
    "linear",
    "openai",
    "ramp",
    "supabase",
    "replit",
    "elevenlabs",
    "perplexity",
    "posthog",
    "clerk",
    "neon",
    "modal",
    "anyscale",
    "cohere",
    "runway",
    "webflow",
    "miro",
    "vanta",
    "drata",
    "snyk",
    "render",
    "langchain",
    "temporal",
    "sentry",
    "1password",
)

DEFAULT_GREENHOUSE_SLUGS: tuple[str, ...] = (
    "vercel",
    "anthropic",
    "stripe",
    "figma",
    "brex",
    "scaleai",
    "databricks",
    "togetherai",
    "airtable",
    "lattice",
    "chainguard",
    "tailscale",
    "planetscale",
    "datadog",
)

DEFAULT_LEVER_SLUGS: tuple[str, ...] = (
    "wealthfront",
    "spotify",
    "zoox",
    "outreach",
    "fly",
    "neon",
)

DEFAULT_ATS_DOMAINS: dict[str, str] = {
    "notion": "notion.so",
    "linear": "linear.app",
    "vercel": "vercel.com",
    "anthropic": "anthropic.com",
    "openai": "openai.com",
    "stripe": "stripe.com",
    "figma": "figma.com",
    "ramp": "ramp.com",
    "brex": "brex.com",
    "scaleai": "scale.com",
    "databricks": "databricks.com",
    "supabase": "supabase.com",
    "replit": "replit.com",
    "elevenlabs": "elevenlabs.io",
    "perplexity": "perplexity.ai",
    "posthog": "posthog.com",
    "clerk": "clerk.com",
    "neon": "neon.tech",
    "modal": "modal.com",
    "anyscale": "anyscale.com",
    "togetherai": "together.ai",
    "cohere": "cohere.com",
    "runway": "runwayml.com",
    "airtable": "airtable.com",
    "webflow": "webflow.com",
    "miro": "miro.com",
    "lattice": "lattice.com",
    "vanta": "vanta.com",
    "drata": "drata.com",
    "snyk": "snyk.io",
    "render": "render.com",
    "langchain": "langchain.com",
    "temporal": "temporal.io",
    "sentry": "sentry.io",
    "1password": "1password.com",
    "chainguard": "chainguard.dev",
    "tailscale": "tailscale.com",
    "planetscale": "planetscale.com",
    "datadog": "datadoghq.com",
    "wealthfront": "wealthfront.com",
    "spotify": "spotify.com",
    "zoox": "zoox.com",
    "outreach": "outreach.io",
    "fly": "fly.io",
}


def derive_candidate_slugs(
    canonical_domains: Iterable[str],
) -> tuple[list[str], dict[str, str]]:
    """Derive ATS board slugs and slug->canonical_domain map from Company domains.

    Example:
      - `unstructured.io` -> `["unstructured"]`, `{"unstructured": "unstructured.io"}`
      - `acme-io.com` -> `["acme-io", "acmeio"]`, mapping both to `"acme-io.com"`
    """
    slugs: list[str] = []
    domain_map: dict[str, str] = {}
    seen: set[str] = set()

    for raw in canonical_domains:
        dom = (raw or "").strip().lower()
        if not dom or dom.startswith(("github-org:", "unverified:")) or "." not in dom:
            continue
        root_label = dom.split(".", 1)[0].strip()
        if not root_label or len(root_label) < 2:
            continue

        variants = [root_label]
        if "-" in root_label:
            compact = root_label.replace("-", "")
            if len(compact) >= 2:
                variants.append(compact)

        for variant in variants:
            if variant not in seen:
                seen.add(variant)
                slugs.append(variant)
            domain_map.setdefault(variant, dom)

    return slugs, domain_map


def _parse_iso_or_epoch(raw: Any) -> datetime | None:
    """Parse ISO-8601 string or epoch timestamp (seconds or milliseconds) to UTC."""
    if isinstance(raw, (int, float)):
        ts = float(raw)
        if ts > 1e12:
            ts /= 1000.0
        return datetime.fromtimestamp(ts, tz=UTC)
    if isinstance(raw, str) and raw.strip():
        try:
            dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
        return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    return None


def _compute_days_open(posted_at: datetime | None, now: datetime) -> float:
    if posted_at is None:
        return 0.0
    return round(max(0.0, (now - posted_at).total_seconds() / 86400.0), 1)


def _extract_non_aggregator_domain(url: Any) -> str | None:
    if not url:
        return None
    dom = normalize_domain(str(url))
    if dom is None or is_aggregator_domain(dom):
        return None
    return dom


class HiringAtsConnector(BaseConnector):
    """Passive connector querying HN Algolia and public Greenhouse/Ashby/Lever JSON."""

    source_name = "hiring_ats"

    def __init__(
        self,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 20.0,
        greenhouse_slugs: list[str] | None = None,
        ashby_slugs: list[str] | None = None,
        lever_slugs: list[str] | None = None,
        candidate_slugs: list[str] | None = None,
        candidate_domains: dict[str, str] | None = None,
        hn_url: str = HN_ALGOLIA_URL,
        use_default_slugs: bool | None = None,
    ) -> None:
        self._transport = transport
        self._timeout = timeout
        enable_defaults = (
            use_default_slugs if use_default_slugs is not None else (transport is None)
        )
        self._greenhouse_slugs = (
            list(DEFAULT_GREENHOUSE_SLUGS)
            if (greenhouse_slugs is None and enable_defaults)
            else list(greenhouse_slugs or [])
        )
        self._ashby_slugs = (
            list(DEFAULT_ASHBY_SLUGS)
            if (ashby_slugs is None and enable_defaults)
            else list(ashby_slugs or [])
        )
        self._lever_slugs = (
            list(DEFAULT_LEVER_SLUGS)
            if (lever_slugs is None and enable_defaults)
            else list(lever_slugs or [])
        )
        self._candidate_domains: dict[str, str] = (
            dict(DEFAULT_ATS_DOMAINS) if enable_defaults else {}
        )
        for k, v in (candidate_domains or {}).items():
            if k.strip() and v.strip():
                self._candidate_domains[k.strip().lower()] = v.strip().lower()
        normalized_candidates: list[str] = []
        for raw_candidate in candidate_slugs or []:
            entry = raw_candidate.strip().lower()
            if not entry:
                continue
            if "." in entry and not entry.startswith(("github-org:", "unverified:")):
                derived, derived_map = derive_candidate_slugs([entry])
                normalized_candidates.extend(derived)
                for k, v in derived_map.items():
                    self._candidate_domains.setdefault(k, v)
            else:
                normalized_candidates.append(entry)

        self._candidate_slugs = list(dict.fromkeys(normalized_candidates))
        self._hn_url = hn_url

    def _resolve_board_domain_hint(self, slug: str, job_url: Any) -> str | None:
        return self._candidate_domains.get(slug.lower()) or _extract_non_aggregator_domain(
            job_url
        )

    async def _fetch_hn_algolia(
        self,
        client: httpx.AsyncClient,
        since_utc: datetime,
        now: datetime,
    ) -> list[RawSignalPayload]:
        try:
            resp = await client.get(self._hn_url)
            if resp.status_code != 200:
                return []
            data = resp.json()
        except (httpx.HTTPError, ValueError):
            return []
        hits = data.get("hits", []) if isinstance(data, dict) else []

        payloads: list[RawSignalPayload] = []
        for hit in hits:
            if not isinstance(hit, dict):
                continue
            object_id = str(hit.get("objectID") or "").strip()
            title = str(hit.get("title") or "").strip()
            if not object_id or not title:
                continue

            posted_at = _parse_iso_or_epoch(hit.get("created_at_i") or hit.get("created_at"))
            if posted_at is not None and posted_at < since_utc:
                continue

            story_url = hit.get("url") or f"https://news.ycombinator.com/item?id={object_id}"
            domain_hint = _extract_non_aggregator_domain(story_url)
            company_name = (
                domain_hint.split(".", 1)[0].replace("-", " ").title()
                if domain_hint
                else str(hit.get("author") or "HN Story")
            )
            days_open = _compute_days_open(posted_at, now)

            payloads.append(
                RawSignalPayload(
                    source_name=self.source_name,
                    external_id=f"hn:{object_id}",
                    source_url=story_url,
                    company_name=company_name,
                    domain_hint=domain_hint,
                    signal_type="open_devops_security_role",
                    signal_category=SignalCategory.HIRING,
                    evidence_scope=EvidenceScope.JOB_POST,
                    raw_excerpt=title,
                    structured_data={
                        "job_title": title,
                        "job_url": str(story_url),
                        "days_open": days_open,
                        "ats_provider": "hn_algolia",
                        "platform": "hacker_news",
                        "hn_object_id": object_id,
                    },
                    captured_at=posted_at or now,
                )
            )
        return payloads

    @staticmethod
    def _build_org_profile(
        company_label: str, domain_hint: str | None, title: str
    ) -> dict[str, Any]:
        lower = title.lower()
        return {
            "company_name": company_label,
            "domain_hint": domain_hint,
            "is_b2b_saas": True,
            "tech_stack": {
                "is_b2b_saas": True,
                "aws": "aws" in lower or "cloud" in lower,
                "github": "github" in lower or "ci/cd" in lower or "devops" in lower,
                "terraform": "terraform" in lower or "iac" in lower or "infra" in lower,
            },
        }

    async def _fetch_greenhouse_board(
        self,
        client: httpx.AsyncClient,
        slug: str,
        now: datetime,
    ) -> list[RawSignalPayload]:
        try:
            resp = await client.get(
                f"https://api.greenhouse.io/v1/boards/{slug}/jobs"
            )
            if resp.status_code != 200:
                return []
            data = resp.json()
        except (httpx.HTTPError, ValueError):
            return []
        jobs = data.get("jobs", []) if isinstance(data, dict) else []

        payloads: list[RawSignalPayload] = []
        for job in jobs:
            if not isinstance(job, dict):
                continue
            title = str(job.get("title") or "").strip()
            job_url = job.get("absolute_url")
            if not title or not job_url or not _ROLE_RE.search(title):
                continue

            posted_at = _parse_iso_or_epoch(
                job.get("first_published") or job.get("updated_at")
            )
            days_open = _compute_days_open(posted_at, now)
            company_label = slug.replace("-", " ").title()
            domain_hint = self._resolve_board_domain_hint(slug, job_url)

            payloads.append(
                RawSignalPayload(
                    source_name=self.source_name,
                    external_id=f"greenhouse:{slug}:{job.get('id') or title}",
                    source_url=job_url,
                    company_name=company_label,
                    domain_hint=domain_hint,
                    signal_type="open_devops_security_role",
                    signal_category=SignalCategory.HIRING,
                    evidence_scope=EvidenceScope.JOB_POST,
                    raw_excerpt=f"{title} at {company_label} (open {days_open} days)",
                    structured_data={
                        "job_title": title,
                        "job_url": str(job_url),
                        "days_open": days_open,
                        "ats_provider": "greenhouse",
                        "platform": "greenhouse",
                        "board_slug": slug,
                        "org_profile": self._build_org_profile(
                            company_label, domain_hint, title
                        ),
                    },
                    captured_at=posted_at or now,
                )
            )
        return payloads

    async def _fetch_ashby_board(
        self,
        client: httpx.AsyncClient,
        slug: str,
        now: datetime,
    ) -> list[RawSignalPayload]:
        try:
            resp = await client.get(
                f"https://api.ashbyhq.com/posting-api/job-board/{slug}"
            )
            if resp.status_code != 200:
                return []
            data = resp.json()
        except (httpx.HTTPError, ValueError):
            return []
        jobs = data.get("jobs", []) if isinstance(data, dict) else []

        payloads: list[RawSignalPayload] = []
        for job in jobs:
            if not isinstance(job, dict):
                continue
            title = str(job.get("title") or "").strip()
            job_url = job.get("jobUrl") or job.get("applyUrl")
            if not title or not job_url or not _ROLE_RE.search(title):
                continue

            posted_at = _parse_iso_or_epoch(job.get("publishedAt"))
            days_open = _compute_days_open(posted_at, now)
            company_label = slug.replace("-", " ").title()
            domain_hint = self._resolve_board_domain_hint(slug, job_url)

            payloads.append(
                RawSignalPayload(
                    source_name=self.source_name,
                    external_id=f"ashby:{slug}:{job.get('id') or title}",
                    source_url=job_url,
                    company_name=company_label,
                    domain_hint=domain_hint,
                    signal_type="open_devops_security_role",
                    signal_category=SignalCategory.HIRING,
                    evidence_scope=EvidenceScope.JOB_POST,
                    raw_excerpt=f"{title} at {company_label} (open {days_open} days)",
                    structured_data={
                        "job_title": title,
                        "job_url": str(job_url),
                        "days_open": days_open,
                        "ats_provider": "ashby",
                        "platform": "ashby",
                        "board_slug": slug,
                        "org_profile": self._build_org_profile(
                            company_label, domain_hint, title
                        ),
                    },
                    captured_at=posted_at or now,
                )
            )
        return payloads

    async def _fetch_lever_board(
        self,
        client: httpx.AsyncClient,
        slug: str,
        now: datetime,
    ) -> list[RawSignalPayload]:
        try:
            resp = await client.get(f"https://api.lever.co/v0/postings/{slug}?mode=json")
            if resp.status_code != 200:
                return []
            jobs = resp.json()
        except (httpx.HTTPError, ValueError):
            return []
        if not isinstance(jobs, list):
            return []

        payloads: list[RawSignalPayload] = []
        for job in jobs:
            if not isinstance(job, dict):
                continue
            title = str(job.get("text") or "").strip()
            job_url = job.get("hostedUrl")
            if not title or not job_url or not _ROLE_RE.search(title):
                continue

            posted_at = _parse_iso_or_epoch(job.get("createdAt"))
            days_open = _compute_days_open(posted_at, now)
            company_label = slug.replace("-", " ").title()
            domain_hint = self._resolve_board_domain_hint(slug, job_url)

            payloads.append(
                RawSignalPayload(
                    source_name=self.source_name,
                    external_id=f"lever:{slug}:{job.get('id') or title}",
                    source_url=job_url,
                    company_name=company_label,
                    domain_hint=domain_hint,
                    signal_type="open_devops_security_role",
                    signal_category=SignalCategory.HIRING,
                    evidence_scope=EvidenceScope.JOB_POST,
                    raw_excerpt=f"{title} at {company_label} (open {days_open} days)",
                    structured_data={
                        "job_title": title,
                        "job_url": str(job_url),
                        "days_open": days_open,
                        "ats_provider": "lever",
                        "platform": "lever",
                        "board_slug": slug,
                        "org_profile": self._build_org_profile(
                            company_label, domain_hint, title
                        ),
                    },
                    captured_at=posted_at or now,
                )
            )
        return payloads

    async def fetch_new(self, since: datetime) -> list[RawSignalPayload]:
        """Fetch hiring signals from ATS boards (explicit + candidate slugs) & HN Algolia."""
        since_utc = since.replace(tzinfo=UTC) if since.tzinfo is None else since.astimezone(UTC)
        now = datetime.now(UTC)

        greenhouse_targets = list(
            dict.fromkeys([*self._greenhouse_slugs, *self._candidate_slugs])
        )
        ashby_targets = list(dict.fromkeys([*self._ashby_slugs, *self._candidate_slugs]))
        lever_targets = list(dict.fromkeys([*self._lever_slugs, *self._candidate_slugs]))

        payloads: list[RawSignalPayload] = []
        sem = asyncio.Semaphore(10)

        async def _guarded(coro: Any) -> list[RawSignalPayload]:
            async with sem:
                return await coro

        async with httpx.AsyncClient(
            transport=self._transport,
            timeout=self._timeout,
            headers={"User-Agent": _USER_AGENT, "Accept": "application/json"},
            follow_redirects=True,
        ) as client:
            tasks = [
                *[
                    _guarded(self._fetch_greenhouse_board(client, slug, now))
                    for slug in greenhouse_targets
                ],
                *[
                    _guarded(self._fetch_ashby_board(client, slug, now))
                    for slug in ashby_targets
                ],
                *[
                    _guarded(self._fetch_lever_board(client, slug, now))
                    for slug in lever_targets
                ],
                self._fetch_hn_algolia(client, since_utc, now),
            ]
            results = await asyncio.gather(*tasks, return_exceptions=True)
            for res in results:
                if isinstance(res, list):
                    payloads.extend(res)

        return payloads
