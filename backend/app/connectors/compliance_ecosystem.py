"""Batch 2 automated compliance, funding, vCISO contractor, partner, and security.txt pipelines."""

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
from bs4 import BeautifulSoup

from app.connectors.base import BaseConnector, RawSignalPayload
from app.db.models import EvidenceScope, SignalCategory
from app.pipeline.normalizer import is_aggregator_domain, normalize_domain
from app.services.intent_filter import CORE_STACK_KEYWORDS, classify_payload

logger = logging.getLogger(__name__)

_USER_AGENT = "ProjectBrahmastra-EngineA/0.1 (passive-compliance-ecosystem)"

CRT_TRUST_QUERY_URL = "https://crt.sh/?q=%25trust%25&output=json"
TECHCRUNCH_STARTUPS_FEED = "https://techcrunch.com/category/startups/feed/"
HN_ALGOLIA_SEARCH_URL = "https://hn.algolia.com/api/v1/search_by_date"

PARTNER_DIRECTORY_URLS: tuple[tuple[str, str], ...] = (
    ("vanta", "https://www.vanta.com/partners"),
    ("drata", "https://drata.com/partners"),
    ("secureframe", "https://secureframe.com/partners"),
)

VCISO_ATS_SLUGS: dict[str, tuple[str, ...]] = {
    "greenhouse": ("vanta", "drata", "chainguard", "wiz", "snyk", "secureframe"),
    "ashby": ("sprinto", "anecdotes", "vanta", "drata"),
    "lever": ("cobalt", "bishopfox", "nccgroup"),
}

_SOC2_IN_PROGRESS_RE = re.compile(
    r"\b(?:soc\s*2\s+(?:in\s+progress|type\s*(?:i|1)\b|pending|roadmap)|"
    r"working\s+toward\s+soc\s*2)\b",
    re.IGNORECASE,
)
_FUNDING_STAGE_RE = re.compile(
    r"\b(pre-?seed|seed(?:\s+round)?|series\s+a)\b",
    re.IGNORECASE,
)
_CLOUD_AI_INFRA_RE = re.compile(
    r"\b(?:aws|cloud|kubernetes|k8s|terraform|github\s*actions|devsecops|devops|"
    r"ai\s+infra\w*|infrastructure|saas|b2b|api|security|compliance|soc\s*2)\b",
    re.IGNORECASE,
)
_VCISO_CONTRACTOR_RE = re.compile(
    r"\b(?:soc\s*2|vciso|fractional\s+ciso|compliance\s+engineer|grc|"
    r"security\s+compliance|audit\s+readiness)\b",
    re.IGNORECASE,
)
_SECURITY_TXT_CONTACT_RE = re.compile(r"^\s*Contact\s*:\s*(\S+)", re.IGNORECASE | re.MULTILINE)
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_CORE_STACK_LOWER: tuple[str, ...] = tuple(k.lower() for k in CORE_STACK_KEYWORDS)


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


def _matches_core_stack(text: str) -> bool:
    lower = text.lower()
    return any(kw in lower for kw in _CORE_STACK_LOWER)


async def resolve_security_txt_contact(
    domain: str | None,
    *,
    client: httpx.AsyncClient | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    timeout: float = 4.0,
) -> list[str]:
    """Pipeline 10: Fetch https://{domain}/.well-known/security.txt (4s timeout) for Contact:."""
    cleaned = (domain or "").strip().lower()
    if not cleaned or cleaned.startswith(("github-org:", "unverified:")) or "." not in cleaned:
        return []
    url = f"https://{cleaned}/.well-known/security.txt"

    async def _fetch(http_client: httpx.AsyncClient) -> list[str]:
        try:
            resp = await http_client.get(url, timeout=timeout)
            if resp.status_code != 200:
                return []
            contacts: list[str] = []
            for match in _SECURITY_TXT_CONTACT_RE.findall(resp.text or ""):
                val = match.strip()
                if val.lower().startswith("mailto:"):
                    val = val[7:].strip()
                if val and val not in contacts:
                    contacts.append(val)
            return contacts
        except (httpx.HTTPError, ValueError):
            return []

    if client is not None:
        return await _fetch(client)
    async with httpx.AsyncClient(
        transport=transport,
        timeout=timeout,
        headers={"User-Agent": _USER_AGENT},
        follow_redirects=True,
    ) as local_client:
        return await _fetch(local_client)


class ComplianceEcosystemConnector(BaseConnector):
    """Automated Batch 2 compliance, funding, vCISO, partner directory, and security.txt."""

    source_name = "compliance_ecosystem"

    def __init__(
        self,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 20.0,
        max_per_pipeline: int = 25,
        enrich_security_txt: bool = True,
    ) -> None:
        self._transport = transport
        self._timeout = timeout
        self._max_per_pipeline = max(1, max_per_pipeline)
        self._enrich_security_txt = enrich_security_txt

    def _classify_and_accept(self, payload: RawSignalPayload) -> RawSignalPayload | None:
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

    async def _attach_security_txt(
        self, client: httpx.AsyncClient, payload: RawSignalPayload
    ) -> None:
        if not self._enrich_security_txt or not payload.domain_hint:
            return
        contacts = await resolve_security_txt_contact(payload.domain_hint, client=client)
        if contacts:
            raw_meta = payload.structured_data.setdefault("raw_metadata", {})
            if isinstance(raw_meta, dict):
                raw_meta["security_contact"] = contacts[0]
                raw_meta["security_contacts"] = contacts
            payload.structured_data["security_contact"] = contacts[0]

    async def _fetch_trust_center_soc2(
        self, client: httpx.AsyncClient, now: datetime
    ) -> list[RawSignalPayload]:
        """Pipeline 6: Public Trust Center 'SOC 2 In Progress' Scanner (Playbook B3)."""
        results: list[RawSignalPayload] = []
        try:
            resp = await client.get(CRT_TRUST_QUERY_URL)
            if resp.status_code != 200:
                return []
            entries = resp.json()
        except (httpx.HTTPError, ValueError, TypeError):
            return []
        if not isinstance(entries, list):
            return []

        seen_hosts: set[str] = set()
        for row in entries[:50]:
            if len(results) >= self._max_per_pipeline or not isinstance(row, dict):
                break
            raw_name = str(row.get("common_name") or row.get("name_value") or "").strip().lower()
            host = raw_name.splitlines()[0].lstrip("*.")
            if not host.startswith("trust.") or host in seen_hosts:
                continue
            seen_hosts.add(host)
            base_domain = host.removeprefix("trust.")
            if is_aggregator_domain(base_domain):
                continue

            trust_url = f"https://{host}"
            try:
                page_resp = await client.get(trust_url, timeout=6.0)
                if page_resp.status_code != 200:
                    continue
                text = _strip_html(page_resp.text or "")
            except httpx.HTTPError:
                continue

            if not _SOC2_IN_PROGRESS_RE.search(text):
                continue

            company_name = base_domain.split(".", 1)[0].replace("-", " ").title()
            raw = RawSignalPayload(
                source_name="trust_center",
                external_id=f"trust_center:{host}",
                source_url=trust_url,
                company_name=company_name,
                domain_hint=base_domain,
                signal_type="trust_center_soc2_in_progress",
                signal_category=SignalCategory.ACTIVE_DEMAND,
                evidence_scope=EvidenceScope.PUBLIC_REPO_INDICATOR,
                raw_excerpt=f"[TRUST CENTER] {company_name} — SOC 2 In Progress ({host})"[:500],
                structured_data={
                    "platform": "trust_center",
                    "channel": "trust_center",
                    "opportunity_type": "freelance",
                    "job_title": f"{company_name} SOC 2 In Progress Remediation",
                    "description": f"SOC 2 In Progress AWS Cloud Security {text[:500]}",
                    "raw_metadata": {"trust_host": host, "soc2_status": "in_progress"},
                },
                captured_at=now,
            )
            accepted = self._classify_and_accept(raw)
            if accepted is not None:
                await self._attach_security_txt(client, accepted)
                results.append(accepted)
        return results

    async def _fetch_funding_triggers(
        self, client: httpx.AsyncClient, now: datetime
    ) -> list[RawSignalPayload]:
        """Pipeline 7: Seed / Series A Funding + AWS Trigger (Playbook A1 + B6)."""
        results: list[RawSignalPayload] = []
        seen_urls: set[str] = set()

        # 1. TechCrunch Startups RSS
        try:
            resp = await client.get(TECHCRUNCH_STARTUPS_FEED)
            if resp.status_code == 200:
                root = ET.fromstring(resp.text or "")
                for item in root.findall("./channel/item"):
                    if len(results) >= self._max_per_pipeline:
                        break
                    title = _strip_html(item.findtext("title") or "")
                    link = (item.findtext("link") or "").strip()
                    desc = _strip_html(item.findtext("description") or "")
                    combined = f"{title} {desc}"
                    stage_match = _FUNDING_STAGE_RE.search(combined)
                    if (
                        not title
                        or not link
                        or link in seen_urls
                        or not stage_match
                        or not _CLOUD_AI_INFRA_RE.search(combined)
                    ):
                        continue
                    seen_urls.add(link)
                    funding_stage = stage_match.group(1)
                    raw = RawSignalPayload(
                        source_name="funding_intel",
                        external_id=f"funding_tc:{link}",
                        source_url=link,
                        company_name=title.split(" raises ", 1)[0][:80] or "Funded Startup",
                        domain_hint=None,
                        signal_type="recent_funding_cloud_trigger",
                        signal_category=SignalCategory.ACTIVE_DEMAND,
                        evidence_scope=EvidenceScope.PUBLIC_FORUM_POST,
                        raw_excerpt=f"[FUNDING {funding_stage.upper()}] {title}"[:500],
                        structured_data={
                            "platform": "funding_intel",
                            "channel": "funding_intel",
                            "opportunity_type": "freelance",
                            "job_title": title,
                            "description": f"{title} {desc[:600]} AWS",
                            "raw_metadata": {
                                "funding_stage": funding_stage,
                                "signal": "recent_funding",
                            },
                        },
                        captured_at=_parse_dt(item.findtext("pubDate"), now),
                    )
                    accepted = self._classify_and_accept(raw)
                    if accepted is not None:
                        results.append(accepted)
        except (httpx.HTTPError, ET.ParseError):
            pass

        # 2. HN Launch HN / Show HN Algolia
        for q in ("Launch HN", "Show HN"):
            if len(results) >= self._max_per_pipeline:
                break
            try:
                resp = await client.get(
                    f"{HN_ALGOLIA_SEARCH_URL}?tags=story&query={quote_plus(q)}&hitsPerPage=15"
                )
                if resp.status_code != 200:
                    continue
                for hit in (resp.json() or {}).get("hits") or []:
                    if not isinstance(hit, dict):
                        continue
                    obj_id = str(hit.get("objectID") or "").strip()
                    title = _strip_html(str(hit.get("title") or ""))
                    story_text = _strip_html(str(hit.get("story_text") or ""))
                    item_url = (
                        str(hit.get("url") or "").strip()
                        or f"https://news.ycombinator.com/item?id={obj_id}"
                    )
                    combined = f"{title} {story_text}"
                    if (
                        not title
                        or item_url in seen_urls
                        or not _CLOUD_AI_INFRA_RE.search(combined)
                    ):
                        continue
                    stage_match = _FUNDING_STAGE_RE.search(combined)
                    funding_stage = stage_match.group(1) if stage_match else "Seed"
                    seen_urls.add(item_url)
                    domain_hint = _extract_non_agg_domain(hit.get("url"))
                    raw = RawSignalPayload(
                        source_name="hn_algolia",
                        external_id=f"hn_launch:{obj_id or item_url}",
                        source_url=item_url,
                        company_name=(
                            domain_hint.split(".", 1)[0].title()
                            if domain_hint
                            else "HN Funded Startup"
                        ),
                        domain_hint=domain_hint,
                        signal_type="recent_funding_cloud_trigger",
                        signal_category=SignalCategory.ACTIVE_DEMAND,
                        evidence_scope=EvidenceScope.PUBLIC_FORUM_POST,
                        raw_excerpt=f"[HN LAUNCH] {title}"[:500],
                        structured_data={
                            "platform": "hacker_news",
                            "channel": "hacker_news",
                            "opportunity_type": "freelance",
                            "job_title": title,
                            "description": f"{title} {story_text[:600]}",
                            "raw_metadata": {
                                "funding_stage": funding_stage,
                                "signal": "recent_funding",
                            },
                        },
                        captured_at=_parse_dt(hit.get("created_at"), now),
                    )
                    accepted = self._classify_and_accept(raw)
                    if accepted is not None:
                        await self._attach_security_txt(client, accepted)
                        results.append(accepted)
            except (httpx.HTTPError, ValueError, TypeError):
                continue

        return results

    async def _fetch_vciso_contractors(
        self, client: httpx.AsyncClient, now: datetime
    ) -> list[RawSignalPayload]:
        """Pipeline 8: SOC 2 Readiness Boutique & vCISO Contractor Monitor (Playbook A2+B16)."""
        results: list[RawSignalPayload] = []
        seen_urls: set[str] = set()
        endpoints = {
            "greenhouse": "https://boards-api.greenhouse.io/v1/boards/{slug}/jobs?content=true",
            "lever": "https://api.lever.co/v0/postings/{slug}?mode=json",
            "ashby": "https://api.ashbyhq.com/posting-api/job-board/{slug}",
        }
        for provider, slugs in VCISO_ATS_SLUGS.items():
            template = endpoints[provider]
            for slug in slugs:
                if len(results) >= self._max_per_pipeline:
                    return results
                try:
                    resp = await client.get(template.format(slug=slug))
                    if resp.status_code != 200:
                        continue
                    data = resp.json()
                    jobs = (
                        data
                        if provider == "lever" and isinstance(data, list)
                        else (data.get("jobs", []) if isinstance(data, dict) else [])
                    )
                except (httpx.HTTPError, ValueError, TypeError):
                    continue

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
                    desc = _strip_html(
                        str(
                            item.get("content")
                            or item.get("descriptionPlain")
                            or item.get("description")
                            or ""
                        )
                    )
                    combined = f"{title} {desc}"
                    if (
                        not title
                        or not job_url
                        or job_url in seen_urls
                        or not _VCISO_CONTRACTOR_RE.search(combined)
                    ):
                        continue
                    seen_urls.add(job_url)
                    company_display = slug.replace("-", " ").title()
                    raw = RawSignalPayload(
                        source_name=provider,
                        external_id=f"vciso:{provider}:{slug}:{item.get('id') or job_url}",
                        source_url=job_url,
                        company_name=company_display,
                        domain_hint=None,
                        signal_type="vciso_contractor_role",
                        signal_category=SignalCategory.HIRING,
                        evidence_scope=EvidenceScope.JOB_POST,
                        raw_excerpt=f"[vCISO/GRC] {title} at {company_display}"[:500],
                        structured_data={
                            "platform": provider,
                            "channel": provider,
                            "opportunity_type": "freelance",
                            "job_title": title,
                            "description": desc[:800],
                            "raw_metadata": {"role_focus": "vciso_compliance_overflow"},
                        },
                        captured_at=now,
                    )
                    accepted = self._classify_and_accept(raw)
                    if accepted is not None:
                        results.append(accepted)
        return results

    async def _fetch_partner_directories(
        self, client: httpx.AsyncClient, now: datetime
    ) -> list[RawSignalPayload]:
        """Pipeline 9: Vanta / Drata / Secureframe Partner Directory Harvester (Playbook B18)."""
        results: list[RawSignalPayload] = []
        seen_urls: set[str] = set()
        for vendor, dir_url in PARTNER_DIRECTORY_URLS:
            try:
                resp = await client.get(dir_url)
                if resp.status_code != 200:
                    continue
                soup = BeautifulSoup(resp.text or "", "html.parser")
            except httpx.HTTPError:
                continue

            for card in soup.select("article, div.partner-card, li.partner-item, a[href]")[:40]:
                if len(results) >= self._max_per_pipeline:
                    return results
                link = card if card.name == "a" else card.find("a", href=True)
                if link is None:
                    continue
                href = str(link.get("href") or "").strip()
                if not href.startswith("http") or href in seen_urls:
                    continue
                domain_hint = _extract_non_agg_domain(href)
                if not domain_hint or vendor in domain_hint:
                    continue
                name = " ".join(card.get_text(" ", strip=True).split())[:80] or domain_hint
                seen_urls.add(href)
                payload = RawSignalPayload(
                    source_name="compliance_partners",
                    external_id=f"partner_dir:{vendor}:{domain_hint}",
                    source_url=href,
                    company_name=name,
                    domain_hint=domain_hint,
                    signal_type="compliance_partner_directory",
                    signal_category=SignalCategory.ACTIVE_DEMAND,
                    evidence_scope=EvidenceScope.PARTNER_DIRECTORY,
                    raw_excerpt=f"[{vendor.upper()} PARTNER] {name} ({domain_hint})"[:500],
                    structured_data={
                        "platform": "compliance_partners",
                        "channel": "compliance_partners",
                        "opportunity_type": "PARTNER_DIRECTORY",
                        "partner_program": vendor,
                        "org_profile": {
                            "company_name": name,
                            "domain_hint": domain_hint,
                            "tech_stack": {"partner_boutique": True},
                        },
                    },
                    captured_at=now,
                )
                await self._attach_security_txt(client, payload)
                results.append(payload)
        return results

    async def fetch_new(self, since: datetime) -> list[RawSignalPayload]:
        """Run Pipelines 6-10 in isolated try/except blocks."""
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
                ("trust_center_soc2", self._fetch_trust_center_soc2(client, now)),
                ("funding_triggers", self._fetch_funding_triggers(client, now)),
                ("vciso_contractors", self._fetch_vciso_contractors(client, now)),
                ("partner_directories", self._fetch_partner_directories(client, now)),
            ):
                try:
                    payloads.extend(await coro)
                except Exception as exc:
                    logger.warning("ComplianceEcosystemConnector '%s' failed: %s", name, exc)
        return payloads
