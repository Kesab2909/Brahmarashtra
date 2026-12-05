"""Public-API, RSS, and server-rendered job board connectors."""

import html as html_lib
import json
import re
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urlparse

import httpx

from app.connectors.base import BaseConnector, RawSignalPayload
from app.db.models import EvidenceScope, SignalCategory
from app.pipeline.normalizer import is_aggregator_domain, normalize_domain

_USER_AGENT = "ProjectBrahmastra-EngineA/0.1 (contact@brahmastra.dev)"

_RELEVANT_ROLE_RE = re.compile(
    r"\b(devops|devsecops|secops|appsec|cloud\s*security|infosec|cyber\s*security|"
    r"security\s*engineer|platform\s*engineer|infrastructure|infra|sre|"
    r"site\s*reliability|aws|terraform|kubernetes|k8s|iam|oidc|soc\s*2|"
    r"ci/cd|github\s*actions|compliance|cloud\s*engineer|cloud\s*architect)\b",
    re.IGNORECASE,
)

_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)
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


def _infer_tech_stack(text: str) -> dict[str, Any]:
    lower = text.lower()
    return {
        "is_b2b_saas": True,
        "aws": "aws" in lower or "amazon web services" in lower,
        "github": "github" in lower or "ci/cd" in lower or "devops" in lower,
        "terraform": "terraform" in lower or "iac" in lower or "kubernetes" in lower,
    }


def _build_job_payload(
    *,
    platform: str,
    external_id: str,
    job_url: str,
    title: str,
    company_name: str,
    description_snippet: str,
    posted_at: datetime,
    now: datetime,
    domain_hint: str | None = None,
    location: str | None = None,
    salary: str | None = None,
    employee_count_est: int | None = None,
) -> RawSignalPayload:
    days_open = round(max(0.0, (now - posted_at).total_seconds() / 86400.0), 1)
    combined_text = f"{title} {description_snippet}"
    clean_desc = description_snippet[:240] if description_snippet else title
    excerpt = f"[{platform.upper()}] {title} at {company_name} — {clean_desc}"

    org_profile: dict[str, Any] = {
        "company_name": company_name,
        "domain_hint": domain_hint,
        "is_b2b_saas": True,
        "tech_stack": _infer_tech_stack(combined_text),
    }
    if employee_count_est is not None and employee_count_est > 0:
        org_profile["employee_count_est"] = employee_count_est

    return RawSignalPayload(
        source_name=platform,
        external_id=external_id,
        source_url=job_url,
        company_name=company_name,
        domain_hint=domain_hint,
        signal_type="open_devops_security_role",
        signal_category=SignalCategory.HIRING,
        evidence_scope=EvidenceScope.JOB_POST,
        raw_excerpt=excerpt[:500],
        structured_data={
            "platform": platform,
            "channel": platform,
            "job_title": title,
            "job_url": job_url,
            "company_name": company_name,
            "location": location,
            "salary": salary,
            "days_open": days_open,
            "posted_at": posted_at.isoformat(),
            "org_profile": org_profile,
        },
        captured_at=posted_at,
    )


def _is_relevant_job(title: str, extra_text: str = "") -> bool:
    if _RELEVANT_ROLE_RE.search(title):
        return True
    if extra_text and _RELEVANT_ROLE_RE.search(extra_text):
        # Require engineering/technical title context so bio text doesn't match non-tech roles.
        return bool(
            re.search(
                r"\b(engineer|architect|lead|manager|developer|specialist|admin|analyst|consultant)\b",
                title,
                re.IGNORECASE,
            )
        )
    return False


class RemotiveConnector(BaseConnector):
    """Fetch remote DevOps/cloud/security jobs from Remotive public JSON API."""

    source_name = "remotive"

    def __init__(
        self,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 20.0,
        max_items: int = 30,
    ) -> None:
        self._transport = transport
        self._timeout = timeout
        self._max_items = max_items

    async def fetch_new(self, since: datetime) -> list[RawSignalPayload]:
        _ = since
        now = datetime.now(UTC)
        urls = (
            "https://remotive.com/api/remote-jobs?category=devops-sysadmin&limit=50",
            "https://remotive.com/api/remote-jobs?search=security&limit=30",
        )
        payloads: list[RawSignalPayload] = []
        seen_urls: set[str] = set()

        async with httpx.AsyncClient(
            transport=self._transport,
            timeout=self._timeout,
            headers={"User-Agent": _USER_AGENT, "Accept": "application/json"},
            follow_redirects=True,
        ) as client:
            for url in urls:
                try:
                    resp = await client.get(url)
                    if resp.status_code != 200:
                        continue
                    jobs = resp.json().get("jobs", [])
                except (httpx.HTTPError, ValueError, AttributeError):
                    continue

                for job in jobs:
                    if not isinstance(job, dict):
                        continue
                    title = str(job.get("title") or "").strip()
                    job_url = str(job.get("url") or "").strip()
                    company = str(job.get("company_name") or "").strip()
                    if not title or not job_url or not company or job_url in seen_urls:
                        continue
                    tags = " ".join(str(t) for t in (job.get("tags") or []))
                    desc = _strip_html(str(job.get("description") or ""))
                    if not _is_relevant_job(title, f"{tags} {desc[:400]}"):
                        continue

                    seen_urls.add(job_url)
                    posted_at = _parse_dt(job.get("publication_date"), now)
                    payloads.append(
                        _build_job_payload(
                            platform=self.source_name,
                            external_id=f"remotive:{job.get('id') or job_url}",
                            job_url=job_url,
                            title=title,
                            company_name=company,
                            description_snippet=desc[:240],
                            posted_at=posted_at,
                            now=now,
                            location=str(job.get("candidate_required_location") or "") or None,
                            salary=str(job.get("salary") or "") or None,
                        )
                    )
                    if len(payloads) >= self._max_items:
                        return payloads
        return payloads


class RemoteOkConnector(BaseConnector):
    """Fetch remote DevOps/cloud/security roles from Remote OK public JSON API."""

    source_name = "remoteok"

    def __init__(
        self,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 20.0,
        max_items: int = 30,
    ) -> None:
        self._transport = transport
        self._timeout = timeout
        self._max_items = max_items

    async def fetch_new(self, since: datetime) -> list[RawSignalPayload]:
        _ = since
        now = datetime.now(UTC)
        payloads: list[RawSignalPayload] = []

        async with httpx.AsyncClient(
            transport=self._transport,
            timeout=self._timeout,
            headers={"User-Agent": _USER_AGENT, "Accept": "application/json"},
            follow_redirects=True,
        ) as client:
            try:
                resp = await client.get("https://remoteok.com/api")
                if resp.status_code != 200:
                    return []
                items = resp.json()
            except (httpx.HTTPError, ValueError):
                return []

        if not isinstance(items, list):
            return []

        for item in items:
            if not isinstance(item, dict) or not item.get("position"):
                continue
            title = str(item.get("position") or "").strip()
            company = str(item.get("company") or "").strip()
            job_url = str(item.get("url") or "").strip()
            if not title or not company or not job_url:
                continue
            if job_url.startswith("/"):
                job_url = f"https://remoteok.com{job_url}"
            tags = " ".join(str(t) for t in (item.get("tags") or []))
            desc = _strip_html(str(item.get("description") or ""))
            if not _is_relevant_job(title, f"{tags} {desc[:400]}"):
                continue

            domain_hint = _extract_non_agg_domain(item.get("apply_url"))
            posted_at = _parse_dt(item.get("epoch") or item.get("date"), now)
            s_min, s_max = item.get("salary_min"), item.get("salary_max")
            salary = f"${s_min}-${s_max}" if s_min and s_max else None

            payloads.append(
                _build_job_payload(
                    platform=self.source_name,
                    external_id=f"remoteok:{item.get('id') or job_url}",
                    job_url=job_url,
                    title=title,
                    company_name=company,
                    description_snippet=desc[:240],
                    posted_at=posted_at,
                    now=now,
                    domain_hint=domain_hint,
                    location=str(item.get("location") or "") or None,
                    salary=salary,
                )
            )
            if len(payloads) >= self._max_items:
                break
        return payloads


class HimalayasConnector(BaseConnector):
    """Fetch remote DevOps/cloud/security roles from Himalayas public JSON API."""

    source_name = "himalayas"

    def __init__(
        self,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 20.0,
        max_items: int = 30,
    ) -> None:
        self._transport = transport
        self._timeout = timeout
        self._max_items = max_items

    async def fetch_new(self, since: datetime) -> list[RawSignalPayload]:
        _ = since
        now = datetime.now(UTC)
        payloads: list[RawSignalPayload] = []

        async with httpx.AsyncClient(
            transport=self._transport,
            timeout=self._timeout,
            headers={"User-Agent": _USER_AGENT, "Accept": "application/json"},
            follow_redirects=True,
        ) as client:
            for offset in (0, 50, 100):
                try:
                    resp = await client.get(
                        "https://himalayas.app/jobs/api",
                        params={"limit": 50, "offset": offset},
                    )
                    if resp.status_code != 200:
                        break
                    jobs = resp.json().get("jobs", [])
                except (httpx.HTTPError, ValueError, AttributeError):
                    break

                if not isinstance(jobs, list) or not jobs:
                    break

                for job in jobs:
                    if not isinstance(job, dict):
                        continue
                    title = str(job.get("title") or "").strip()
                    company = str(job.get("companyName") or "").strip()
                    job_url = str(job.get("guid") or job.get("applicationLink") or "").strip()
                    if not title or not company or not job_url.startswith(("http://", "https://")):
                        continue
                    cats = " ".join(str(c) for c in (job.get("categories") or []))
                    desc = _strip_html(str(job.get("excerpt") or job.get("description") or ""))
                    if not _is_relevant_job(title, f"{cats} {desc[:400]}"):
                        continue

                    domain_hint = _extract_non_agg_domain(job.get("applicationLink"))
                    posted_at = _parse_dt(job.get("pubDate"), now)
                    payloads.append(
                        _build_job_payload(
                            platform=self.source_name,
                            external_id=f"himalayas:{job.get('guid') or title}:{company}",
                            job_url=job_url,
                            title=title,
                            company_name=company,
                            description_snippet=desc[:240],
                            posted_at=posted_at,
                            now=now,
                            domain_hint=domain_hint,
                        )
                    )
                    if len(payloads) >= self._max_items:
                        return payloads
        return payloads


class WorkingNomadsConnector(BaseConnector):
    """Fetch remote DevOps/cloud/security roles from Working Nomads public JSON API."""

    source_name = "workingnomads"

    def __init__(
        self,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 20.0,
        max_items: int = 30,
    ) -> None:
        self._transport = transport
        self._timeout = timeout
        self._max_items = max_items

    async def fetch_new(self, since: datetime) -> list[RawSignalPayload]:
        _ = since
        now = datetime.now(UTC)
        payloads: list[RawSignalPayload] = []

        async with httpx.AsyncClient(
            transport=self._transport,
            timeout=self._timeout,
            headers={"User-Agent": _USER_AGENT, "Accept": "application/json"},
            follow_redirects=True,
        ) as client:
            try:
                resp = await client.get("https://www.workingnomads.com/api/exposed_jobs/")
                if resp.status_code != 200:
                    return []
                items = resp.json()
            except (httpx.HTTPError, ValueError):
                return []

        if not isinstance(items, list):
            return []

        for item in items:
            if not isinstance(item, dict):
                continue
            title = str(item.get("title") or "").strip()
            company = str(item.get("company_name") or "").strip()
            job_url = str(item.get("url") or "").strip()
            if not title or not company or not job_url.startswith(("http://", "https://")):
                continue
            tags = str(item.get("tags") or "")
            cat = str(item.get("category_name") or "")
            desc = _strip_html(str(item.get("description") or ""))
            if not _is_relevant_job(title, f"{cat} {tags} {desc[:400]}"):
                continue

            posted_at = _parse_dt(item.get("pub_date"), now)
            payloads.append(
                _build_job_payload(
                    platform=self.source_name,
                    external_id=f"workingnomads:{job_url}",
                    job_url=job_url,
                    title=title,
                    company_name=company,
                    description_snippet=desc[:240],
                    posted_at=posted_at,
                    now=now,
                    location=str(item.get("location") or "") or None,
                )
            )
            if len(payloads) >= self._max_items:
                break
        return payloads


class _RssJobBoardConnector(BaseConnector):
    """Shared RSS 2.0 job-feed connector for We Work Remotely and Devo.zone."""

    feed_urls: tuple[str, ...] = ()

    def __init__(
        self,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 25.0,
        max_items: int = 30,
    ) -> None:
        self._transport = transport
        self._timeout = timeout
        self._max_items = max_items

    @staticmethod
    def _split_company_title(raw_title: str) -> tuple[str, str]:
        if ":" in raw_title:
            comp, role = raw_title.split(":", 1)
            if comp.strip() and role.strip():
                return comp.strip(), role.strip()
        if " at " in raw_title:
            role, comp = raw_title.rsplit(" at ", 1)
            if comp.strip() and role.strip():
                return comp.strip(), role.strip()
        return "Hiring Company", raw_title.strip()

    async def fetch_new(self, since: datetime) -> list[RawSignalPayload]:
        _ = since
        now = datetime.now(UTC)
        payloads: list[RawSignalPayload] = []
        seen_urls: set[str] = set()

        async with httpx.AsyncClient(
            transport=self._transport,
            timeout=self._timeout,
            headers={
                "User-Agent": _USER_AGENT,
                "Accept": "application/rss+xml,application/xml,*/*",
            },
            follow_redirects=True,
        ) as client:
            for feed_url in self.feed_urls:
                try:
                    resp = await client.get(feed_url)
                    if resp.status_code != 200:
                        continue
                    root = ET.fromstring(resp.text)
                except (httpx.HTTPError, ET.ParseError):
                    continue

                for item in root.findall("./channel/item"):
                    raw_title = html_lib.unescape((item.findtext("title") or "").strip())
                    link = (item.findtext("link") or item.findtext("guid") or "").strip()
                    if not raw_title or not link.startswith(("http://", "https://")):
                        continue
                    if link in seen_urls:
                        continue
                    company, title = self._split_company_title(raw_title)
                    desc = _strip_html(item.findtext("description") or "")
                    skills = (
                        f"{item.findtext('skills') or ''} {item.findtext('category') or ''}"
                    )
                    if not _is_relevant_job(title, f"{skills} {desc[:400]}"):
                        continue

                    seen_urls.add(link)
                    posted_at = _parse_dt(item.findtext("pubDate"), now)
                    payloads.append(
                        _build_job_payload(
                            platform=self.source_name,
                            external_id=f"{self.source_name}:{link}",
                            job_url=link,
                            title=title,
                            company_name=company,
                            description_snippet=desc[:240],
                            posted_at=posted_at,
                            now=now,
                            location=(item.findtext("region") or "").strip() or None,
                        )
                    )
                    if len(payloads) >= self._max_items:
                        return payloads
        return payloads


class WeWorkRemotelyConnector(_RssJobBoardConnector):
    """Fetch remote DevOps/Sysadmin/Programming jobs from We Work Remotely RSS."""

    source_name = "weworkremotely"
    feed_urls = (
        "https://weworkremotely.com/categories/remote-devops-sysadmin-jobs.rss",
        "https://weworkremotely.com/categories/remote-programming-jobs.rss",
    )


class DevoZoneConnector(_RssJobBoardConnector):
    """Fetch developer/DevOps jobs from Devo.zone public RSS feed."""

    source_name = "devo_zone"
    feed_urls = ("https://devo.zone/jobs.rss",)


class WorkAtAStartupConnector(BaseConnector):
    """Fetch YC hiring startups & infra/security jobs from Work at a Startup + YC OSS."""

    source_name = "workatastartup"

    def __init__(
        self,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 20.0,
        max_items: int = 30,
    ) -> None:
        self._transport = transport
        self._timeout = timeout
        self._max_items = max_items

    async def fetch_new(self, since: datetime) -> list[RawSignalPayload]:
        _ = since
        now = datetime.now(UTC)
        payloads: list[RawSignalPayload] = []
        seen_ids: set[str] = set()

        async with httpx.AsyncClient(
            transport=self._transport,
            timeout=self._timeout,
            headers={
                "User-Agent": _USER_AGENT,
                "Accept": "text/html,application/json,*/*",
            },
            follow_redirects=True,
        ) as client:
            # 1) Parse Inertia data-page jobs from workatastartup.com/companies
            try:
                resp = await client.get("https://www.workatastartup.com/companies")
                if resp.status_code == 200:
                    m = re.search(r'data-page="([^"]+)"', resp.text)
                    if m:
                        dp = json.loads(html_lib.unescape(m.group(1)))
                        for job in dp.get("props", {}).get("jobs", []):
                            if not isinstance(job, dict):
                                continue
                            title = str(job.get("title") or "").strip()
                            company = str(job.get("companyName") or "").strip()
                            slug = str(job.get("companySlug") or "").strip()
                            job_id = job.get("id")
                            if not title or not company:
                                continue
                            role_type = str(job.get("roleType") or "")
                            one_liner = str(job.get("companyOneLiner") or "")
                            if not _is_relevant_job(title, f"{role_type} {one_liner}"):
                                continue
                            job_url = (
                                f"https://www.workatastartup.com/companies/{slug}"
                                if slug
                                else f"https://www.workatastartup.com/jobs/{job_id}"
                            )
                            ext_id = f"workatastartup:job:{job_id or title}:{slug}"
                            if ext_id in seen_ids:
                                continue
                            seen_ids.add(ext_id)
                            payloads.append(
                                _build_job_payload(
                                    platform=self.source_name,
                                    external_id=ext_id,
                                    job_url=job_url,
                                    title=title,
                                    company_name=company,
                                    description_snippet=one_liner or role_type,
                                    posted_at=now,
                                    now=now,
                                    location=str(job.get("location") or "") or None,
                                    salary=str(job.get("salary") or "") or None,
                                )
                            )
                            if len(payloads) >= self._max_items:
                                return payloads
            except (httpx.HTTPError, ValueError):
                pass

            # 2) Supplement with YC OSS hiring directory for recent DevOps/Cloud/Security startups
            try:
                r2 = await client.get("https://yc-oss.github.io/api/companies/hiring.json")
                if r2.status_code == 200:
                    companies = r2.json()
                    if isinstance(companies, list):
                        for comp in companies:
                            if not isinstance(comp, dict) or not comp.get("isHiring"):
                                continue
                            batch = str(comp.get("batch") or "").upper()
                            if not any(b in batch for b in ("24", "25", "26")):
                                continue
                            name = str(comp.get("name") or "").strip()
                            slug = str(comp.get("slug") or "").strip()
                            one_liner = str(comp.get("one_liner") or "").strip()
                            long_desc = str(comp.get("long_description") or "").strip()
                            tags = " ".join(str(t) for t in (comp.get("tags") or []))
                            blob = f"{one_liner} {long_desc[:400]} {tags}"
                            if not name or not slug or not _RELEVANT_ROLE_RE.search(blob):
                                continue
                            waas_url = f"https://www.workatastartup.com/companies/{slug}"
                            ext_id = f"workatastartup:co:{slug}"
                            if ext_id in seen_ids:
                                continue
                            seen_ids.add(ext_id)
                            dom = _extract_non_agg_domain(comp.get("website"))
                            team_size = comp.get("team_size")
                            emp = (
                                int(team_size)
                                if isinstance(team_size, int) and team_size > 0
                                else None
                            )
                            payloads.append(
                                _build_job_payload(
                                    platform=self.source_name,
                                    external_id=ext_id,
                                    job_url=waas_url,
                                    title=f"YC {batch} Hiring Engineering/Infra ({name})",
                                    company_name=name,
                                    description_snippet=one_liner or long_desc[:220],
                                    posted_at=now,
                                    now=now,
                                    domain_hint=dom,
                                    location=str(comp.get("all_locations") or "") or None,
                                    employee_count_est=emp,
                                )
                            )
                            if len(payloads) >= self._max_items:
                                break
            except (httpx.HTTPError, ValueError):
                pass

        return payloads


class StartupJobsConnector(BaseConnector):
    """Fetch remote DevOps/security roles from Startup.jobs public HTML listings."""

    source_name = "startup_jobs"

    def __init__(
        self,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 20.0,
        max_items: int = 25,
    ) -> None:
        self._transport = transport
        self._timeout = timeout
        self._max_items = max_items

    async def fetch_new(self, since: datetime) -> list[RawSignalPayload]:
        _ = since
        now = datetime.now(UTC)
        payloads: list[RawSignalPayload] = []
        seen_urls: set[str] = set()
        urls = (
            "https://startup.jobs/remote-devops-jobs",
            "https://startup.jobs/?q=security",
        )
        card_re = re.compile(
            r'data-post-template-target="title"[^>]*href="([^"]+)"[^>]*>.*?'
            r'<div[^>]*>([^<]+)</div>.*?'
            r'data-post-template-target="companyName"[^>]*>([^<]+)<',
            re.S | re.IGNORECASE,
        )

        async with httpx.AsyncClient(
            transport=self._transport,
            timeout=self._timeout,
            headers={"User-Agent": _USER_AGENT, "Accept": "text/html,*/*"},
            follow_redirects=True,
        ) as client:
            for page_url in urls:
                try:
                    resp = await client.get(page_url)
                    if resp.status_code != 200:
                        continue
                except httpx.HTTPError:
                    continue

                for rel_href, raw_title, raw_comp in card_re.findall(resp.text):
                    title = html_lib.unescape(" ".join(raw_title.split()))
                    company = html_lib.unescape(" ".join(raw_comp.split()))
                    if not title or not company or not _is_relevant_job(title):
                        continue
                    job_url = (
                        rel_href
                        if rel_href.startswith(("http://", "https://"))
                        else f"https://startup.jobs{rel_href}"
                    )
                    if job_url in seen_urls:
                        continue
                    seen_urls.add(job_url)
                    payloads.append(
                        _build_job_payload(
                            platform=self.source_name,
                            external_id=f"startup_jobs:{job_url}",
                            job_url=job_url,
                            title=title,
                            company_name=company,
                            description_snippet=f"{title} at {company}",
                            posted_at=now,
                            now=now,
                        )
                    )
                    if len(payloads) >= self._max_items:
                        return payloads
        return payloads


class FoorillaConnector(BaseConnector):
    """Fetch DevOps/Security/AWS roles from Foorilla public HTMX job search."""

    source_name = "foorilla"

    def __init__(
        self,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 20.0,
        max_items: int = 25,
    ) -> None:
        self._transport = transport
        self._timeout = timeout
        self._max_items = max_items

    async def fetch_new(self, since: datetime) -> list[RawSignalPayload]:
        _ = since
        now = datetime.now(UTC)
        payloads: list[RawSignalPayload] = []
        seen_urls: set[str] = set()
        link_re = re.compile(
            r'hx-get="(/hiring/jobs/[a-z0-9-]+-(\d+)/)"[^>]*>([^<]+)<',
            re.IGNORECASE,
        )

        async with httpx.AsyncClient(
            transport=self._transport,
            timeout=self._timeout,
            headers={
                "User-Agent": _USER_AGENT,
                "HX-Request": "true",
                "Accept": "text/html,*/*",
            },
            follow_redirects=True,
        ) as client:
            for query in ("devops", "security", "aws"):
                try:
                    resp = await client.get(
                        "https://foorilla.com/hiring/jobs/",
                        params={"job_search": query},
                    )
                    if resp.status_code != 200:
                        continue
                except httpx.HTTPError:
                    continue

                for path, job_id, raw_title in link_re.findall(resp.text):
                    title = html_lib.unescape(" ".join(raw_title.split()))
                    if not title or not _is_relevant_job(title):
                        continue
                    job_url = f"https://foorilla.com{path}"
                    if job_url in seen_urls:
                        continue
                    seen_urls.add(job_url)
                    payloads.append(
                        _build_job_payload(
                            platform=self.source_name,
                            external_id=f"foorilla:{job_id}",
                            job_url=job_url,
                            title=title,
                            company_name=f"Foorilla Employer ({job_id})",
                            description_snippet=title,
                            posted_at=now,
                            now=now,
                        )
                    )
                    if len(payloads) >= self._max_items:
                        return payloads
        return payloads


class RemoteRocketshipConnector(BaseConnector):
    """Fetch remote DevOps/Security/SRE jobs from Remote Rocketship Next.js pages."""

    source_name = "remoterocketship"

    def __init__(
        self,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 20.0,
        max_items: int = 30,
    ) -> None:
        self._transport = transport
        self._timeout = timeout
        self._max_items = max_items

    async def fetch_new(self, since: datetime) -> list[RawSignalPayload]:
        _ = since
        now = datetime.now(UTC)
        payloads: list[RawSignalPayload] = []
        seen_ids: set[str] = set()
        pages = (
            "https://www.remoterocketship.com/jobs/devops",
            "https://www.remoterocketship.com/jobs/security-engineer",
            "https://www.remoterocketship.com/jobs/site-reliability-engineer",
        )

        async with httpx.AsyncClient(
            transport=self._transport,
            timeout=self._timeout,
            headers={"User-Agent": _USER_AGENT, "Accept": "text/html,*/*"},
            follow_redirects=True,
        ) as client:
            for page_url in pages:
                try:
                    resp = await client.get(page_url)
                    if resp.status_code != 200:
                        continue
                    m = re.search(
                        r'<script id="__NEXT_DATA__"[^>]*>(.*?)</script>',
                        resp.text,
                        re.S,
                    )
                    if not m:
                        continue
                    nd = json.loads(m.group(1))
                    jobs = (
                        nd.get("props", {})
                        .get("pageProps", {})
                        .get("initialJobOpenings", [])
                    )
                except (httpx.HTTPError, ValueError):
                    continue

                if not isinstance(jobs, list):
                    continue

                for job in jobs:
                    if not isinstance(job, dict):
                        continue
                    job_id = str(job.get("id") or "").strip()
                    title = str(job.get("roleTitle") or "").strip()
                    job_url = str(job.get("url") or "").strip()
                    comp_obj = job.get("company")
                    company = (
                        str(comp_obj.get("name") or "").strip()
                        if isinstance(comp_obj, dict)
                        else str(job.get("companyName") or "").strip()
                    )
                    if not job_id or not title or not company or job_id in seen_ids:
                        continue
                    if not job_url.startswith(("http://", "https://")):
                        slug = str(job.get("slug") or job_id)
                        job_url = f"https://www.remoterocketship.com/company/{slug}"

                    summary = str(job.get("twoLineJobDescriptionSummary") or "")
                    tech = " ".join(str(t) for t in (job.get("techStack") or []))
                    if not _is_relevant_job(title, f"{summary} {tech}"):
                        continue

                    seen_ids.add(job_id)
                    domain_hint = None
                    if isinstance(comp_obj, dict):
                        domain_hint = _extract_non_agg_domain(comp_obj.get("website"))
                    if domain_hint is None:
                        parsed = urlparse(job_url)
                        if parsed.netloc and not is_aggregator_domain(parsed.netloc):
                            # Only use direct company career domains when not generic ATS host
                            if not any(
                                host in parsed.netloc.lower()
                                for host in (
                                    "myworkdayjobs.com",
                                    "icims.com",
                                    "smartrecruiters.com",
                                )
                            ):
                                domain_hint = normalize_domain(job_url)

                    posted_at = _parse_dt(job.get("created_at"), now)
                    payloads.append(
                        _build_job_payload(
                            platform=self.source_name,
                            external_id=f"remoterocketship:{job_id}",
                            job_url=job_url,
                            title=title,
                            company_name=company,
                            description_snippet=summary or title,
                            posted_at=posted_at,
                            now=now,
                            domain_hint=domain_hint,
                            location=str(job.get("location") or "") or None,
                            salary=str(job.get("salaryRange") or "") or None,
                        )
                    )
                    if len(payloads) >= self._max_items:
                        return payloads
        return payloads
