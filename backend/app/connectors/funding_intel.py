"""Funding & startup trigger connector (SEC EDGAR Form D + YC recent funded startups)."""

import re
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from app.connectors.base import BaseConnector, RawSignalPayload
from app.connectors.launch_radar import _extract_commercial_domain
from app.db.models import EvidenceScope, SignalCategory

_USER_AGENT = "ProjectBrahmastra-EngineA/0.1 (contact@brahmastra.dev)"
SEC_EFTS_URL = "https://efts.sec.gov/LATEST/search-index"
YC_OSS_HIRING_URL = "https://yc-oss.github.io/api/companies/hiring.json"

_B2B_TECH_RE = re.compile(
    r"\b(saas|cloud|software|ai|security|cyber|infra|devops|platform|developer|data|fintech|api)\b",
    re.IGNORECASE,
)
_FUND_NOISE_RE = re.compile(
    r"\b(ventures|capital|fund|partners|lp|l\.p\.|holdings|real\s+estate|biotech|pharma)\b",
    re.IGNORECASE,
)


def _clean_sec_entity_name(display_name: str) -> str:
    return re.sub(r"\s*\(CIK\s*\d+\)\s*$", "", display_name).strip()


def _parse_date(raw: Any, fallback: datetime) -> datetime:
    if isinstance(raw, str) and raw.strip():
        try:
            dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
            return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
        except ValueError:
            pass
    return fallback


class FundingIntelConnector(BaseConnector):
    """Fetch recent Form D SaaS/AI filings (SEC EDGAR) and recent YC startups."""

    source_name = "funding_intel"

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
        now = datetime.now(UTC)
        since_utc = since.replace(tzinfo=UTC) if since.tzinfo is None else since.astimezone(UTC)
        start_dt = min(since_utc, now - timedelta(days=30)).strftime("%Y-%m-%d")
        end_dt = now.strftime("%Y-%m-%d")

        payloads: list[RawSignalPayload] = []
        seen_keys: set[str] = set()

        async with httpx.AsyncClient(
            transport=self._transport,
            timeout=self._timeout,
            headers={"User-Agent": _USER_AGENT, "Accept": "application/json"},
            follow_redirects=True,
        ) as client:
            # 1) SEC EDGAR Form D recent software/cloud/SaaS/AI filings
            try:
                resp = await client.get(
                    SEC_EFTS_URL,
                    params={
                        "forms": "D",
                        "dateRange": "custom",
                        "startdt": start_dt,
                        "enddt": end_dt,
                        "q": '"software" OR "cloud" OR "SaaS"',
                    },
                )
                if resp.status_code == 200:
                    hits = resp.json().get("hits", {}).get("hits", [])
                    for hit in hits:
                        if not isinstance(hit, dict):
                            continue
                        src = hit.get("_source") or {}
                        ciks = src.get("ciks") or []
                        names = src.get("display_names") or []
                        adsh = str(src.get("adsh") or "").strip()
                        file_date = str(src.get("file_date") or "").strip()
                        if not ciks or not names or not adsh:
                            continue
                        cik_raw = str(ciks[0]).strip()
                        cik_num = cik_raw.lstrip("0") or cik_raw
                        company = _clean_sec_entity_name(str(names[0]))
                        if not company or _FUND_NOISE_RE.search(company):
                            continue
                        key = f"sec:{cik_num}"
                        if key in seen_keys:
                            continue
                        seen_keys.add(key)

                        adsh_nodash = adsh.replace("-", "")
                        filing_url = (
                            f"https://www.sec.gov/Archives/edgar/data/{cik_num}/"
                            f"{adsh_nodash}/{adsh}-index.htm"
                        )
                        captured = _parse_date(file_date, now)
                        payloads.append(
                            RawSignalPayload(
                                source_name=self.source_name,
                                external_id=f"sec_form_d:{adsh}",
                                source_url=filing_url,
                                company_name=company,
                                signal_type="funding_sec_form_d",
                                signal_category=SignalCategory.COMMERCIAL_TRIGGER,
                                evidence_scope=EvidenceScope.WEBSITE_DISCOVERY,
                                raw_excerpt=(
                                    f"[SEC FORM D] {company} filed Form D ({file_date or 'recent'})"
                                ),
                                structured_data={
                                    "platform": "funding_intel",
                                    "channel": "funding_intel",
                                    "provider": "sec_form_d",
                                    "cik": cik_raw,
                                    "adsh": adsh,
                                    "file_date": file_date,
                                    "org_profile": {
                                        "company_name": company,
                                        "country_code": "US",
                                        "is_b2b_saas": True,
                                        "tech_stack": {"is_b2b_saas": True},
                                    },
                                },
                                captured_at=captured,
                            )
                        )
                        if len(payloads) >= self._max_items // 2:
                            break
            except (httpx.HTTPError, ValueError, AttributeError):
                pass

            # 2) Recent YC startups (W25/S25/W26/S26) building B2B SaaS / Cloud / Security
            try:
                yc_resp = await client.get(YC_OSS_HIRING_URL)
                if yc_resp.status_code == 200:
                    companies = yc_resp.json()
                    if isinstance(companies, list):
                        for comp in companies:
                            if not isinstance(comp, dict):
                                continue
                            batch = str(comp.get("batch") or "").upper()
                            if not any(b in batch for b in ("25", "26")):
                                continue
                            name = str(comp.get("name") or "").strip()
                            one_liner = str(comp.get("one_liner") or "").strip()
                            industry = str(comp.get("industry") or "").strip()
                            domain_hint = _extract_commercial_domain(comp.get("website"))
                            if not name or not domain_hint or domain_hint in seen_keys:
                                continue
                            if not _B2B_TECH_RE.search(f"{one_liner} {industry}"):
                                continue

                            seen_keys.add(domain_hint)
                            yc_url = str(comp.get("url") or "").strip() or f"https://{domain_hint}"
                            team_size = comp.get("team_size")
                            emp = (
                                int(team_size)
                                if isinstance(team_size, int) and team_size > 0
                                else None
                            )
                            payloads.append(
                                RawSignalPayload(
                                    source_name=self.source_name,
                                    external_id=f"yc_funding:{comp.get('slug') or domain_hint}",
                                    source_url=yc_url,
                                    company_name=name,
                                    domain_hint=domain_hint,
                                    signal_type="funding_yc_batch_startup",
                                    signal_category=SignalCategory.COMMERCIAL_TRIGGER,
                                    evidence_scope=EvidenceScope.WEBSITE_DISCOVERY,
                                    raw_excerpt=(
                                        f"[YC {batch}] {name} ({domain_hint}) — {one_liner[:180]}"
                                    ),
                                    structured_data={
                                        "platform": "funding_intel",
                                        "channel": "funding_intel",
                                        "provider": "yc_oss",
                                        "batch": batch,
                                        "industry": industry,
                                        "org_profile": {
                                            "company_name": name,
                                            "domain_hint": domain_hint,
                                            "country_code": "US",
                                            "employee_count_est": emp,
                                            "is_b2b_saas": True,
                                            "tech_stack": {
                                                "is_b2b_saas": True,
                                                "aws": "aws" in one_liner.lower(),
                                            },
                                        },
                                    },
                                    captured_at=now,
                                )
                            )
                            if len(payloads) >= self._max_items:
                                break
            except (httpx.HTTPError, ValueError):
                pass

        return payloads
