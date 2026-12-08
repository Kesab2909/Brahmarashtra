"""Batch 1 automated lead-discovery pipelines (Playbooks B1, B5, B7)."""

from __future__ import annotations

import html as html_lib
import logging
import re
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import quote_plus

import httpx

from app.connectors.base import BaseConnector, RawSignalPayload
from app.db.models import EvidenceScope, SignalCategory
from app.pipeline.normalizer import is_aggregator_domain, normalize_domain
from app.services.intent_filter import classify_payload

logger = logging.getLogger(__name__)

_USER_AGENT = "ProjectBrahmastra-EngineA/0.1 (passive-intent-communities)"

STACKEXCHANGE_SEARCH_URL = "https://api.stackexchange.com/2.3/search/excerpts"
STACKEXCHANGE_SITES: tuple[str, ...] = ("stackoverflow", "serverfault")
STACKEXCHANGE_QUERIES: tuple[str, ...] = (
    "AssumeRoleWithWebIdentity",
    "GitHub Actions OIDC",
    "id-token write AWS",
    "Vanta AWS",
    "Drata AWS",
)

DEVTO_TAG_FEEDS: tuple[str, ...] = (
    "https://dev.to/feed/tag/githubactions",
    "https://dev.to/feed/tag/aws",
    "https://dev.to/feed/tag/devsecops",
)

SECURITY_REVIEW_QUERIES: tuple[str, ...] = (
    "security questionnaire",
    "pass SOC 2",
    "first enterprise customer security",
    "Vanta Drata",
)

PRODUCT_HUNT_FEED_URL = "https://www.producthunt.com/feed"

_TROUBLESHOOTING_RE = re.compile(
    r"\b(?:error|fail(?:ed|ing|s)?|unable|cannot|can't|denied|unauthorized|"
    r"403|invalid|broken|troubleshoot\w*|help|issue|bug|oidc|iam|ci/cd|"
    r"assumerolewithwebidentity|id-token|vanta|drata|soc\s*2)\b",
    re.IGNORECASE,
)
_SECURITY_REVIEW_RE = re.compile(
    r"\b(?:security\s+questionnaire|soc\s*2|vanta|drata|sprinto|"
    r"enterprise\s+customer|security\s+review|compliance|iso\s*27001|vciso|audit)\b",
    re.IGNORECASE,
)
_B2B_SAAS_LAUNCH_RE = re.compile(
    r"\b(?:b2b|saas|developer\s*tools?|devtools?|cloud|aws|kubernetes|k8s|"
    r"terraform|github\s*actions|ci/cd|ai\s+infra\w*|infrastructure|devops|devsecops|"
    r"api|sdk|security|compliance|soc\s*2)\b",
    re.IGNORECASE,
)
_HTML_TAG_RE = re.compile(r"<[^>]+>")


def _strip_html(raw: str) -> str:
    return " ".join(html_lib.unescape(_HTML_TAG_RE.sub(" ", raw or "")).split())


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


def _extract_non_agg_domain(raw_url: Any) -> str | None:
    if not isinstance(raw_url, str) or not raw_url.strip():
        return None
    dom = normalize_domain(raw_url.strip())
    if dom is None or is_aggregator_domain(dom):
        return None
    return dom


class IntentCommunitiesConnector(BaseConnector):
    """Automated Batch 1 intent pipelines (StackExchange, Q&A RSS, HN/Reddit, Product Hunt)."""

    source_name = "intent_communities"

    def __init__(
        self,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 20.0,
        max_per_pipeline: int = 25,
    ) -> None:
        self._transport = transport
        self._timeout = timeout
        self._max_per_pipeline = max(1, max_per_pipeline)

    def _classify_and_accept(self, payload: RawSignalPayload) -> RawSignalPayload | None:
        """Route 100% of items through intent_filter.classify_payload before DB insertion."""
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
        return payload

    async def _fetch_stackexchange_errors(
        self,
        client: httpx.AsyncClient,
        now: datetime,
    ) -> list[RawSignalPayload]:
        """Pipeline 1: Stack Overflow & Server Fault Error Sniper (Playbook B1)."""
        results: list[RawSignalPayload] = []
        seen_ids: set[str] = set()
        for site in STACKEXCHANGE_SITES:
            base_host = (
                "https://stackoverflow.com" if site == "stackoverflow" else "https://serverfault.com"
            )
            for query in STACKEXCHANGE_QUERIES:
                if len(results) >= self._max_per_pipeline:
                    return results
                try:
                    resp = await client.get(
                        STACKEXCHANGE_SEARCH_URL,
                        params={
                            "site": site,
                            "q": query,
                            "pagesize": 25,
                            "sort": "creation",
                            "order": "desc",
                        },
                    )
                    if resp.status_code != 200:
                        continue
                    items = (resp.json() or {}).get("items") or []
                except (httpx.HTTPError, ValueError, TypeError):
                    continue

                for item in items:
                    if not isinstance(item, dict):
                        continue
                    qid = str(item.get("question_id") or "").strip()
                    title = _strip_html(str(item.get("title") or ""))
                    excerpt_text = _strip_html(str(item.get("excerpt") or ""))
                    if not qid or not title or f"{site}:{qid}" in seen_ids:
                        continue
                    seen_ids.add(f"{site}:{qid}")
                    is_answered = bool(item.get("is_answered"))
                    q_url = f"{base_host}/questions/{qid}"
                    tags = [str(t) for t in (item.get("tags") or []) if t]
                    raw_meta: dict[str, Any] = {
                        "site": site,
                        "question_id": qid,
                        "is_answered": is_answered,
                        "urgency": "high" if not is_answered else "normal",
                        "urgency_score_boost": 20 if not is_answered else 0,
                        "tags": tags,
                        "query": query,
                    }
                    raw = RawSignalPayload(
                        source_name=site,
                        external_id=f"{site}:{qid}",
                        source_url=q_url,
                        company_name=f"{site.title()} Error Lead ({qid})",
                        domain_hint=None,
                        signal_type="qa_error_pain",
                        signal_category=SignalCategory.ACTIVE_DEMAND,
                        evidence_scope=EvidenceScope.PUBLIC_FORUM_POST,
                        raw_excerpt=f"[{site.upper()}] {title} — {excerpt_text[:200]}"[:500],
                        structured_data={
                            "platform": site,
                            "channel": site,
                            "opportunity_type": "freelance",
                            "job_title": title,
                            "description": f"{title} {excerpt_text} {' '.join(tags)}"[:1000],
                            "is_answered": is_answered,
                            "urgency": raw_meta["urgency"],
                            "urgency_score_boost": raw_meta["urgency_score_boost"],
                            "raw_metadata": raw_meta,
                        },
                        captured_at=_parse_dt(item.get("creation_date"), now),
                    )
                    accepted = self._classify_and_accept(raw)
                    if accepted is not None:
                        results.append(accepted)
        return results

    async def _fetch_cloud_qa_rss(
        self,
        client: httpx.AsyncClient,
        now: datetime,
    ) -> list[RawSignalPayload]:
        """Pipeline 2: AWS re:Post / Dev.to Cloud Security Q&A Monitor (Playbook B1)."""
        results: list[RawSignalPayload] = []
        seen_urls: set[str] = set()
        for feed_url in DEVTO_TAG_FEEDS:
            try:
                resp = await client.get(feed_url)
                if resp.status_code != 200:
                    continue
                root = ET.fromstring(resp.text or "")
            except (httpx.HTTPError, ET.ParseError):
                continue

            for item in root.findall("./channel/item"):
                if len(results) >= self._max_per_pipeline:
                    return results
                title = _strip_html(item.findtext("title") or "")
                link = (item.findtext("link") or "").strip()
                desc = _strip_html(item.findtext("description") or "")
                pub_date = (item.findtext("pubDate") or "").strip()
                combined = f"{title} {desc}"
                if not title or not link or link in seen_urls:
                    continue
                if not _TROUBLESHOOTING_RE.search(combined):
                    continue
                seen_urls.add(link)
                raw = RawSignalPayload(
                    source_name="devto",
                    external_id=f"devto:{link}",
                    source_url=link,
                    company_name="Dev.to Cloud Security Lead",
                    domain_hint=_extract_non_agg_domain(link),
                    signal_type="cloud_qa_troubleshooting",
                    signal_category=SignalCategory.ACTIVE_DEMAND,
                    evidence_scope=EvidenceScope.PUBLIC_FORUM_POST,
                    raw_excerpt=f"[DEV.TO Q&A] {title} — {desc[:200]}"[:500],
                    structured_data={
                        "platform": "devto",
                        "channel": "devto",
                        "opportunity_type": "freelance",
                        "job_title": title,
                        "description": desc[:1000],
                    },
                    captured_at=_parse_dt(pub_date, now),
                )
                accepted = self._classify_and_accept(raw)
                if accepted is not None:
                    results.append(accepted)
        return results

    async def _fetch_security_review_intent(
        self,
        client: httpx.AsyncClient,
        now: datetime,
    ) -> list[RawSignalPayload]:
        """Pipeline 3: Startup 'Pass Security Review' Intent Monitor (HN Algolia + Reddit)."""
        results: list[RawSignalPayload] = []
        seen_urls: set[str] = set()

        for query in SECURITY_REVIEW_QUERIES:
            if len(results) >= self._max_per_pipeline:
                break
            # 1. Hacker News Algolia (story, ask_hn)
            try:
                hn_url = (
                    "https://hn.algolia.com/api/v1/search_by_date"
                    f"?tags=story,ask_hn&query={quote_plus(query)}&hitsPerPage=15"
                )
                resp = await client.get(hn_url)
                if resp.status_code == 200:
                    hits = (resp.json() or {}).get("hits") or []
                    for hit in hits:
                        if not isinstance(hit, dict):
                            continue
                        obj_id = str(hit.get("objectID") or "").strip()
                        title = _strip_html(str(hit.get("title") or ""))
                        story_text = _strip_html(str(hit.get("story_text") or ""))
                        item_url = (
                            str(hit.get("url") or "").strip()
                            or f"https://news.ycombinator.com/item?id={obj_id}"
                        )
                        if not title or not item_url or item_url in seen_urls:
                            continue
                        if not _SECURITY_REVIEW_RE.search(f"{title} {story_text}"):
                            continue
                        seen_urls.add(item_url)
                        raw = RawSignalPayload(
                            source_name="hn_algolia",
                            external_id=f"hn_sec:{obj_id or item_url}",
                            source_url=item_url,
                            company_name="HN Security Review Startup",
                            domain_hint=_extract_non_agg_domain(hit.get("url")),
                            signal_type="security_review_intent",
                            signal_category=SignalCategory.ACTIVE_DEMAND,
                            evidence_scope=EvidenceScope.PUBLIC_FORUM_POST,
                            raw_excerpt=f"[HN SECURITY] {title} — {story_text[:200]}"[:500],
                            structured_data={
                                "platform": "hacker_news",
                                "channel": "hacker_news",
                                "opportunity_type": "freelance",
                                "job_title": title,
                                "description": f"{title} {story_text}"[:1000],
                                "author": str(hit.get("author") or ""),
                                "query": query,
                            },
                            captured_at=_parse_dt(hit.get("created_at"), now),
                        )
                        accepted = self._classify_and_accept(raw)
                        if accepted is not None:
                            results.append(accepted)
            except (httpx.HTTPError, ValueError, TypeError):
                pass

            # 2. Reddit JSON search
            try:
                rd_url = (
                    "https://www.reddit.com/search.json"
                    f"?q={quote_plus(query)}&sort=new&t=week&limit=15"
                )
                resp = await client.get(rd_url)
                if resp.status_code == 200:
                    children = (((resp.json() or {}).get("data") or {}).get("children")) or []
                    for child in children:
                        post = (child or {}).get("data") if isinstance(child, dict) else None
                        if not isinstance(post, dict):
                            continue
                        pid = str(post.get("id") or "").strip()
                        title = _strip_html(str(post.get("title") or ""))
                        selftext = _strip_html(str(post.get("selftext") or ""))
                        permalink = str(post.get("permalink") or "").strip()
                        post_url = (
                            f"https://www.reddit.com{permalink}"
                            if permalink.startswith("/")
                            else str(post.get("url") or "").strip()
                        )
                        if not title or not post_url or post_url in seen_urls:
                            continue
                        if not _SECURITY_REVIEW_RE.search(f"{title} {selftext}"):
                            continue
                        seen_urls.add(post_url)
                        raw = RawSignalPayload(
                            source_name="reddit",
                            external_id=f"reddit_sec:{pid or post_url}",
                            source_url=post_url,
                            company_name="Reddit Security Review Lead",
                            domain_hint=None,
                            signal_type="security_review_intent",
                            signal_category=SignalCategory.ACTIVE_DEMAND,
                            evidence_scope=EvidenceScope.PUBLIC_FORUM_POST,
                            raw_excerpt=f"[REDDIT SECURITY] {title} — {selftext[:200]}"[:500],
                            structured_data={
                                "platform": "reddit",
                                "channel": "reddit",
                                "opportunity_type": "freelance",
                                "job_title": title,
                                "description": f"{title} {selftext}"[:1000],
                                "author": str(post.get("author") or ""),
                                "subreddit": str(post.get("subreddit") or ""),
                                "query": query,
                            },
                            captured_at=_parse_dt(post.get("created_utc"), now),
                        )
                        accepted = self._classify_and_accept(raw)
                        if accepted is not None:
                            results.append(accepted)
            except (httpx.HTTPError, ValueError, TypeError):
                pass

        return results

    async def _fetch_producthunt_launches(
        self,
        client: httpx.AsyncClient,
        now: datetime,
    ) -> list[RawSignalPayload]:
        """Pipeline 4: Product Hunt B2B / SaaS Launch Radar (Playbook B7)."""
        results: list[RawSignalPayload] = []
        try:
            resp = await client.get(PRODUCT_HUNT_FEED_URL)
            if resp.status_code != 200:
                return []
            root = ET.fromstring(resp.text or "")
        except (httpx.HTTPError, ET.ParseError):
            return []

        # Product Hunt feed can be Atom (<entry>) or RSS (<item>).
        atom_ns = "{http://www.w3.org/2005/Atom}"
        entries = root.findall(f".//{atom_ns}entry") or root.findall("./channel/item")
        for entry in entries:
            if len(results) >= self._max_per_pipeline:
                break
            is_atom = entry.tag.endswith("entry")
            if is_atom:
                title = _strip_html(entry.findtext(f"{atom_ns}title") or "")
                link_el = entry.find(f"{atom_ns}link")
                link = str(link_el.get("href") or "").strip() if link_el is not None else ""
                desc = _strip_html(
                    entry.findtext(f"{atom_ns}content")
                    or entry.findtext(f"{atom_ns}summary")
                    or ""
                )
                pub_raw = entry.findtext(f"{atom_ns}published") or entry.findtext(
                    f"{atom_ns}updated"
                )
            else:
                title = _strip_html(entry.findtext("title") or "")
                link = (entry.findtext("link") or "").strip()
                desc = _strip_html(entry.findtext("description") or "")
                pub_raw = entry.findtext("pubDate")

            combined = f"{title} {desc}"
            if not title or not link or not _B2B_SAAS_LAUNCH_RE.search(combined):
                continue

            raw = RawSignalPayload(
                source_name="producthunt",
                external_id=f"producthunt:{link}",
                source_url=link,
                company_name=title.split(" - ", 1)[0].split(":", 1)[0].strip()[:80] or title,
                domain_hint=_extract_non_agg_domain(link),
                signal_type="producthunt_b2b_launch",
                signal_category=SignalCategory.ACTIVE_DEMAND,
                evidence_scope=EvidenceScope.PUBLIC_FORUM_POST,
                raw_excerpt=f"[PRODUCT HUNT B2B] {title} — {desc[:200]}"[:500],
                structured_data={
                    "platform": "producthunt",
                    "channel": "producthunt",
                    "opportunity_type": "freelance",
                    "job_title": title,
                    "description": desc[:1000],
                },
                captured_at=_parse_dt(pub_raw, now),
            )
            accepted = self._classify_and_accept(raw)
            if accepted is not None:
                results.append(accepted)
        return results

    async def fetch_new(self, since: datetime) -> list[RawSignalPayload]:
        """Run Pipelines 1-4 in isolated try/except blocks."""
        _ = since
        now = datetime.now(UTC)
        payloads: list[RawSignalPayload] = []
        async with httpx.AsyncClient(
            transport=self._transport,
            timeout=self._timeout,
            headers={"User-Agent": _USER_AGENT},
            follow_redirects=True,
        ) as client:
            for name, coro in (
                ("stackexchange", self._fetch_stackexchange_errors(client, now)),
                ("cloud_qa_rss", self._fetch_cloud_qa_rss(client, now)),
                ("security_review_intent", self._fetch_security_review_intent(client, now)),
                ("producthunt", self._fetch_producthunt_launches(client, now)),
            ):
                try:
                    payloads.extend(await coro)
                except Exception as exc:
                    logger.warning("IntentCommunitiesConnector '%s' failed: %s", name, exc)
        return payloads
