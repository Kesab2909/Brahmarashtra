"""Boutique vCISO, pentest, and SaaS MVP agency partner directory connector."""

import csv
import json
import re
from datetime import UTC, datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import httpx

from app.connectors.base import BaseConnector, RawSignalPayload
from app.db.models import EvidenceScope, SignalCategory
from app.pipeline.normalizer import is_aggregator_domain, normalize_domain

DEFAULT_PARTNER_FEEDS: tuple[str, ...] = (
    "https://www.vanta.com/partners",
    "https://www.drata.com/partners",
    "https://sprinto.com/partners",
)
_DATA_DIR: Path = Path(__file__).resolve().parents[2] / "data"
DEFAULT_PARTNER_SEED_FILE: Path = _DATA_DIR / "partner_seeds.json"
DEFAULT_PARTNER_IMPORT_FILE: Path = _DATA_DIR / "partner_import.csv"
_USER_AGENT = "ProjectBrahmastra-EngineA/0.1 (passive-partner-directory)"
_MAX_BOUTIQUE_STAFF = 25
WHOLESALE_OFFER_LABEL = "$0 upfront -> $350 on Vanta/Drata green"

_ENTERPRISE_BIG4_RE = re.compile(
    r"(?:"
    r"\b(?:deloitte|pwc|pricewaterhousecoopers|ey|kpmg|accenture|mckinsey|bcg|bain|"
    r"capgemini|cognizant|infosys|wipro|tcs|ibm|bdo|rsm|crowe|mazars|forvis|"
    r"protiviti|schellman|coalfire|kirkpatrickprice|optiv|guidepoint|mandiant)\b"
    r"|ernst\s*(?:&|and)\s*young"
    r"|tata\s+consultancy"
    r"|booz\s+allen"
    r"|grant\s+thornton"
    r"|baker\s*tilly"
    r"|ncc\s+group"
    r"|a-lign"
    r"|\b(?:enterprise|multinational|fortune\s*500|conglomerate|worldwide)\b"
    r"|big[\s-]*(?:4|four)"
    r"|global\s+(?:audit|consulting|advisory|assurance)"
    r"|international\s+audit"
    r")",
    re.IGNORECASE,
)
_RANGE_NUMBERS_RE = re.compile(r"\d+")


def _parse_staff_count(raw: Any) -> int | None:
    """Coerce staff/employee count values (including ranges like '11-50') into an int."""
    if isinstance(raw, bool) or raw is None:
        return None
    if isinstance(raw, int):
        return raw
    if isinstance(raw, float):
        return int(raw)
    if isinstance(raw, str):
        matches = _RANGE_NUMBERS_RE.findall(raw)
        if matches:
            # For ranges like "1-10" or "26-50", enforce the upper bound for strict <=25 filtering.
            return max(int(token) for token in matches)
    return None


def _coerce_bool(raw: Any, default: bool = False) -> bool:
    """Parse boolean values from JSON or CSV strings."""
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        val = raw.strip().lower()
        if val in {"true", "1", "yes", "y"}:
            return True
        if val in {"false", "0", "no", "n", ""}:
            return False
    return default


def _parse_compliance_focus(raw: Any) -> list[str]:
    """Normalize compliance_focus from JSON lists or delimited CSV strings."""
    if isinstance(raw, list):
        return [str(item).strip() for item in raw if str(item).strip()]
    if isinstance(raw, str):
        parts = re.split(r"[;|,]+", raw)
        return [part.strip() for part in parts if part.strip()]
    return []


def is_enterprise_or_big4(
    *texts: Any,
    staff_count: int | None = None,
) -> bool:
    """Return True if firm exceeds 25 staff or matches Big-4/enterprise keywords."""
    if staff_count is not None and (staff_count <= 0 or staff_count > _MAX_BOUTIQUE_STAFF):
        return True
    for text in texts:
        if text and _ENTERPRISE_BIG4_RE.search(str(text)):
            return True
    return False


def _normalize_partner_domain(raw: Any) -> str | None:
    """Normalize a partner domain/URL via `raw.lower().strip()` and root-domain parsing."""
    if not raw:
        return None
    cleaned = str(raw).lower().strip()
    if not cleaned:
        return None
    return normalize_domain(cleaned) or cleaned


def _resolve_source_url(
    entry: dict[str, Any], domain_norm: str | None, fallback_source: str
) -> str:
    """Ensure RawSignalPayload.source_url is always a valid HTTP(S) URL."""
    for key in ("listing_url", "url", "website", "domain"):
        candidate = str(entry.get(key) or "").strip()
        if candidate.startswith(("http://", "https://")):
            return candidate
    if domain_norm and "." in domain_norm and " " not in domain_norm:
        return f"https://{domain_norm}"
    return fallback_source


def _compute_partner_fit_score(
    *,
    staff_count: int | None,
    partner_type: str,
    compliance_focus: list[str],
    queued_client: bool,
) -> float:
    """Auto-score verified boutique partners at PARTNER_FIT >= 80 (Priority A)."""
    score = 80.0
    if staff_count is not None and 1 <= staff_count <= 20:
        score += 5.0
    if queued_client:
        score += 5.0
    focus_blob = " ".join(compliance_focus + [partner_type]).lower()
    if any(kw in focus_blob for kw in ("vanta", "drata", "secureframe", "soc 2", "pentest", "mvp")):
        score += 5.0
    return min(95.0, score)


def load_partner_seed_file(path: Path) -> list[dict[str, Any]]:
    """Load boutique partner seed entries from a local JSON or CSV file."""
    if not path.exists() or not path.is_file():
        return []

    suffix = path.suffix.lower()
    if suffix == ".csv":
        with path.open("r", encoding="utf-8", newline="") as handle:
            return [dict(row) for row in csv.DictReader(handle)]

    raw_text = path.read_text(encoding="utf-8").strip()
    if not raw_text:
        return []
    raw_json = json.loads(raw_text)
    if isinstance(raw_json, list):
        return [item for item in raw_json if isinstance(item, dict)]
    if isinstance(raw_json, dict):
        candidates = raw_json.get("partners") or raw_json.get("items") or []
        return [item for item in candidates if isinstance(item, dict)]
    return []


class _JsonLdScriptParser(HTMLParser):
    """Lightweight stdlib HTML parser extracting JSON-LD script blocks."""

    def __init__(self) -> None:
        super().__init__()
        self._in_jsonld = False
        self._buffer: list[str] = []
        self.blocks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "script":
            attr_map = {k.lower(): (v or "").lower() for k, v in attrs}
            if attr_map.get("type") == "application/ld+json":
                self._in_jsonld = True
                self._buffer = []

    def handle_data(self, data: str) -> None:
        if self._in_jsonld:
            self._buffer.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script" and self._in_jsonld:
            self._in_jsonld = False
            content = "".join(self._buffer).strip()
            if content:
                self.blocks.append(content)
            self._buffer = []


def _extract_partners_from_html(html: str) -> list[dict[str, Any]]:
    """Extract structured JSON-LD partner items from public HTML directory pages."""
    parser = _JsonLdScriptParser()
    parser.feed(html)
    results: list[dict[str, Any]] = []

    for raw_text in parser.blocks:
        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError:
            continue
        items = data if isinstance(data, list) else [data]
        for item in items:
            if not isinstance(item, dict):
                continue
            if item.get("@type") in {"Organization", "ProfessionalService", "LocalBusiness"}:
                results.append(
                    {
                        "name": item.get("name"),
                        "url": item.get("url"),
                        "website": item.get("url"),
                        "employee_count": _parse_staff_count(
                            (item.get("numberOfEmployees") or {}).get("value")
                            if isinstance(item.get("numberOfEmployees"), dict)
                            else item.get("numberOfEmployees")
                        ),
                    }
                )
    return results


class PartnerDirConnector(BaseConnector):
    """Passive connector for boutique partner seeds (1-25 staff), CSVs, and directories."""

    source_name = "partner_dir"

    def __init__(
        self,
        feed_urls: tuple[str, ...] | list[str] = DEFAULT_PARTNER_FEEDS,
        seed_files: tuple[Path | str, ...] | list[Path | str] | None = None,
        include_seeds: bool | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 20.0,
    ) -> None:
        self._feed_urls = tuple(feed_urls)
        if seed_files is not None:
            self._seed_files = tuple(Path(p) for p in seed_files)
        elif include_seeds is True or (
            include_seeds is None and self._feed_urls == DEFAULT_PARTNER_FEEDS
        ):
            resolved: list[Path] = []
            if DEFAULT_PARTNER_SEED_FILE.exists():
                resolved.append(DEFAULT_PARTNER_SEED_FILE)
            if DEFAULT_PARTNER_IMPORT_FILE.exists():
                resolved.append(DEFAULT_PARTNER_IMPORT_FILE)
            self._seed_files = tuple(resolved)
        else:
            self._seed_files = ()
        self._transport = transport
        self._timeout = timeout

    def _entry_to_payload(
        self,
        entry: dict[str, Any],
        *,
        fallback_source: str,
        now: datetime,
    ) -> tuple[str, RawSignalPayload] | None:
        name = str(entry.get("company_name") or entry.get("name") or "").strip()
        if not name:
            return None

        staff_count = _parse_staff_count(
            entry.get("employee_count") or entry.get("staff_count")
        )
        raw_domain = entry.get("domain") or entry.get("website") or entry.get("url")
        domain_norm = _normalize_partner_domain(raw_domain)
        if domain_norm and is_aggregator_domain(domain_norm):
            return None
        domain_hint = domain_norm if domain_norm and "." in domain_norm else None

        program = str(entry.get("program") or fallback_source).strip()
        partner_type = str(
            entry.get("partner_type")
            or entry.get("category")
            or program
            or "Boutique vCISO Consultancy"
        ).strip()
        pitch_angle = str(entry.get("pitch_angle") or "").strip()
        contact_title = str(entry.get("contact_title") or "Founder / Managing Partner").strip()
        compliance_focus = _parse_compliance_focus(entry.get("compliance_focus"))

        if is_enterprise_or_big4(
            name,
            domain_hint,
            partner_type,
            program,
            staff_count=staff_count,
        ):
            return None

        source_url = _resolve_source_url(entry, domain_hint, fallback_source)
        dedup_key = (domain_hint or name).lower().strip()

        raw_rate = entry.get("wholesale_rate_usd")
        try:
            wholesale_rate_usd = float(raw_rate) if raw_rate not in (None, "") else 350.0
        except (TypeError, ValueError):
            wholesale_rate_usd = 350.0

        country_code = str(entry.get("country_code") or "").strip().upper() or None
        is_b2b_saas = _coerce_bool(entry.get("is_b2b_saas"), default=True)
        queued_client = _coerce_bool(entry.get("queued_client"), default=True)
        partner_fit_score = _compute_partner_fit_score(
            staff_count=staff_count,
            partner_type=partner_type,
            compliance_focus=compliance_focus,
            queued_client=queued_client,
        )

        if not pitch_angle:
            focus_str = ", ".join(compliance_focus) if compliance_focus else "Vanta/Drata SOC 2"
            pitch_angle = (
                f"{WHOLESALE_OFFER_LABEL}: deterministic AWS OIDC & GitHub Actions remediation "
                f"for {focus_str} clients without pulling your lean team off advisory/delivery."
            )

        fit_reasons = [
            f"Verified boutique scale ({staff_count or '<=25'} staff <= 25 max; non-enterprise).",
            (
                f"Category '{partner_type}' relies on repeatable AWS/CI/CD remediation "
                "without a large DevSecOps bench."
            ),
            (
                f"Offer alignment ({WHOLESALE_OFFER_LABEL}) turns failing Vanta/Drata/pentest "
                "checks into zero-risk margin."
            ),
        ]
        if compliance_focus:
            fit_reasons.append(f"Active compliance focus: {', '.join(compliance_focus)}.")

        focus_summary = ", ".join(compliance_focus) if compliance_focus else "SOC 2 / Cloud"
        raw_excerpt = (
            f"Boutique partner {name} ({domain_hint or 'no-domain'}, "
            f"{staff_count or 'unknown'} staff, {partner_type}, {contact_title}) "
            f"focused on [{focus_summary}]. "
            f"PARTNER_FIT={partner_fit_score:.0f} (Priority A, {WHOLESALE_OFFER_LABEL}): "
            f"{pitch_angle}"
        )

        payload = RawSignalPayload(
            source_name=self.source_name,
            external_id=f"partner:{dedup_key}",
            source_url=source_url,
            company_name=name,
            domain_hint=domain_hint,
            signal_type="boutique_partner_listing",
            signal_category=SignalCategory.PARTNER_FIT,
            evidence_scope=EvidenceScope.PARTNER_DIRECTORY,
            raw_excerpt=raw_excerpt,
            structured_data={
                "company_name": name,
                "domain": domain_hint,
                "employee_count": staff_count,
                "partner_program": program,
                "partner_type": partner_type,
                "compliance_focus": compliance_focus,
                "contact_title": contact_title,
                "pitch_angle": pitch_angle,
                "wholesale_offer": WHOLESALE_OFFER_LABEL,
                "wholesale_rate_usd": wholesale_rate_usd,
                "partner_fit_score": partner_fit_score,
                "fit_evidence": {
                    "offer": WHOLESALE_OFFER_LABEL,
                    "target_tier": "Priority A",
                    "partner_fit_score": partner_fit_score,
                    "reasons": fit_reasons,
                },
                "linkedin_url": entry.get("linkedin_url"),
                "country_code": country_code,
                "queued_client": queued_client,
                "org_profile": {
                    "company_name": name,
                    "domain_hint": domain_hint,
                    "country_code": country_code,
                    "employee_count_est": staff_count,
                    "is_b2b_saas": is_b2b_saas,
                    "tech_stack": {
                        "is_b2b_saas": is_b2b_saas,
                        "partner_boutique": True,
                        "partner_type": partner_type,
                        "compliance_focus": compliance_focus,
                        "contact_title": contact_title,
                    },
                },
            },
            captured_at=now,
        )
        return dedup_key, payload

    async def fetch_new(self, since: datetime) -> list[RawSignalPayload]:
        """Load boutique seed files, optional CSV imports, and remote directories (<=25 staff)."""
        _ = since
        now = datetime.now(UTC)
        payloads_by_domain: dict[str, RawSignalPayload] = {}

        for seed_path in self._seed_files:
            for entry in load_partner_seed_file(seed_path):
                parsed = self._entry_to_payload(
                    entry,
                    fallback_source="https://brahmastra.local/partner-seeds",
                    now=now,
                )
                if parsed is not None:
                    dedup_key, payload = parsed
                    # Later sources (e.g. partner_import.csv) cleanly update earlier seed entries.
                    payloads_by_domain[dedup_key] = payload

        if not self._feed_urls:
            return list(payloads_by_domain.values())

        async with httpx.AsyncClient(
            transport=self._transport,
            timeout=self._timeout,
            headers={"User-Agent": _USER_AGENT},
            follow_redirects=True,
        ) as client:
            for feed_url in self._feed_urls:
                try:
                    resp = await client.get(feed_url)
                except httpx.HTTPError:
                    continue
                if resp.status_code != 200:
                    continue

                content_type = resp.headers.get("content-type", "").lower()
                entries: list[dict[str, Any]] = []
                if "application/json" in content_type or resp.text.lstrip().startswith(("{", "[")):
                    try:
                        raw_json = resp.json()
                    except ValueError:
                        raw_json = None
                    if isinstance(raw_json, list):
                        entries = [e for e in raw_json if isinstance(e, dict)]
                    elif isinstance(raw_json, dict):
                        candidates = raw_json.get("partners") or raw_json.get("items") or []
                        entries = [e for e in candidates if isinstance(e, dict)]
                else:
                    entries = _extract_partners_from_html(resp.text)

                for entry in entries:
                    parsed = self._entry_to_payload(
                        entry,
                        fallback_source=feed_url,
                        now=now,
                    )
                    if parsed is not None:
                        dedup_key, payload = parsed
                        # Keep curated seed data if domain exists; add new remote finds.
                        payloads_by_domain.setdefault(dedup_key, payload)

        return list(payloads_by_domain.values())
