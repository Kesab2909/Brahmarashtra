"""Deterministic channel normalization, label mapping, and discovery timestamp helpers."""

import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any

from app.db.models import OpportunityState

CANONICAL_CHANNEL_ORDER: tuple[str, ...] = (
    "github",
    "reddit",
    "hacker_news",
    "upwork",
    "fiverr",
    "himalayas",
    "wellfound",
    "contra",
    "bark",
    "peopleperhour",
    "codeur",
    "freelance_de",
    "infojobs",
    "addlance",
    "freelance_nl",
    "linkedin",
    "boutique",
)

KNOWN_CHANNEL_LABELS: dict[str, str] = {
    "github": "GitHub",
    "reddit": "Reddit",
    "hacker_news": "Hacker News",
    "upwork": "Upwork",
    "fiverr": "Fiverr",
    "himalayas": "Himalayas",
    "wellfound": "Wellfound",
    "contra": "Contra",
    "bark": "Bark",
    "peopleperhour": "PeoplePerHour",
    "codeur": "Codeur.com",
    "freelance_de": "freelance.de",
    "infojobs": "InfoJobs",
    "addlance": "AddLance",
    "freelance_nl": "freelance.nl",
    "linkedin": "LinkedIn",
    "boutique": "Boutique",
    "crt_trust": "CRT Trust",
    "hiring_ats": "Hiring ATS",
    "launch_radar": "Launch Radar",
    "kolabtree": "Kolabtree",
    "workatastartup": "Work at a Startup",
    "workingnomads": "Working Nomads",
    "devo_zone": "Devo.zone",
    "startup_jobs": "Startup.jobs",
    "weworkremotely": "We Work Remotely",
    "remoteok": "Remote OK",
    "remotive": "Remotive",
    "foorilla": "Foorilla",
    "remoterocketship": "Remote Rocketship",
    "jobsforge": "JobsForge",
    "lobsters": "Lobsters",
    "f5bot": "F5Bot",
    "blogtrottr": "Blogtrottr",
    "marketplace_alert": "Marketplace Alert",
    "marketplace_imap": "Marketplace IMAP",
    "live_discussion": "Live Discussion",
    "marketplace": "Marketplace",
    "funding_intel": "Funding Intel",
    "ashby": "Ashby",
    "greenhouse": "Greenhouse",
    "lever": "Lever",
    "vanta": "Vanta",
    "drata": "Drata",
    "sprinto": "Sprinto",
    "aws_partners": "AWS Partners",
    "clutch": "Clutch",
    "freelancer": "Freelancer",
    "stackoverflow": "Stack Overflow",
    "serverfault": "Server Fault",
    "devto": "Dev.to",
    "producthunt": "Product Hunt",
    "compliance_partners": "Compliance Partners",
    "trust_center": "Trust Center",
    "compliance_ecosystem": "Compliance Ecosystem",
}

_SOURCE_ALIASES: dict[str, str] = {
    "github": "github",
    "github_intel": "github",
    "github_advisories": "github",
    "github_issues": "github",
    "reddit": "reddit",
    "f5bot_reddit": "reddit",
    "hackernews": "hacker_news",
    "hacker_news": "hacker_news",
    "hn": "hacker_news",
    "f5bot_hn": "hacker_news",
    "hn_algolia": "hacker_news",
    "upwork": "upwork",
    "fiverr": "fiverr",
    "himalayas": "himalayas",
    "wellfound": "wellfound",
    "angel": "wellfound",
    "angelco": "wellfound",
    "contra": "contra",
    "bark": "bark",
    "peopleperhour": "peopleperhour",
    "people_per_hour": "peopleperhour",
    "codeur": "codeur",
    "codeur_com": "codeur",
    "freelance_de": "freelance_de",
    "freelancede": "freelance_de",
    "infojobs": "infojobs",
    "infojobs_net": "infojobs",
    "infojobs_it": "infojobs",
    "infojobs_es": "infojobs",
    "addlance": "addlance",
    "addlance_com": "addlance",
    "freelance_nl": "freelance_nl",
    "freelancenl": "freelance_nl",
    "linkedin": "linkedin",
    "linkedin_com": "linkedin",
    "linkedin_jobs": "linkedin",
    "boutique": "boutique",
    "partner_dir": "boutique",
    "partner": "boutique",
    "partner_boutique": "boutique",
    "compliance_ct": "crt_trust",
    "ashbyhq": "ashby",
    "f5bot_lobsters": "lobsters",
    "aws_partner_finder": "aws_partners",
    "sec_form_d": "funding_intel",
}

_ACQUISITION_CHANNEL_CODE_MAP: dict[str, str] = {
    "GITHUB_INTEL": "github",
    "PARTNER_DIR": "boutique",
    "COMPLIANCE_CT": "crt_trust",
    "HIRING_ATS": "hiring_ats",
    "LIVE_DISCUSSION": "live_discussion",
    "MARKETPLACE": "marketplace",
    "FUNDING_INTEL": "funding_intel",
}

_DOMAIN_URL_PATTERNS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("github", ("github.com",)),
    ("reddit", ("reddit.com",)),
    ("hacker_news", ("news.ycombinator.com", "hacker-news", "hackernews")),
    ("lobsters", ("lobste.rs",)),
    ("ashby", ("ashbyhq.com",)),
    ("greenhouse", ("greenhouse.io",)),
    ("lever", ("lever.co",)),
    ("remotive", ("remotive.com", "remotive.io")),
    ("remoteok", ("remoteok.com", "remoteok.io")),
    ("weworkremotely", ("weworkremotely.com",)),
    ("workingnomads", ("workingnomads.com",)),
    ("devo_zone", ("devo.zone",)),
    ("startup_jobs", ("startup.jobs",)),
    ("foorilla", ("foorilla.com",)),
    ("remoterocketship", ("remoterocketship.com",)),
    ("jobsforge", ("jobsforge.io",)),
    ("workatastartup", ("workatastartup.com",)),
    ("kolabtree", ("kolabtree.com",)),
    ("funding_intel", ("sec.gov", "ycombinator.com/companies")),
    ("aws_partners", ("partners.amazonaws.com", "partners.aws")),
    ("upwork", ("upwork.com", "upwork")),
    ("fiverr", ("fiverr.com", "fiverr")),
    ("himalayas", ("himalayas.app", "himalayas")),
    ("wellfound", ("wellfound.com", "angel.co", "wellfound")),
    ("contra", ("contra.com", "contra")),
    ("bark", ("bark.com", "bark")),
    ("peopleperhour", ("peopleperhour.com", "peopleperhour")),
    ("codeur", ("codeur.com", "codeur")),
    ("freelance_de", ("freelance.de", "freelance-de", "freelance_de")),
    ("infojobs", ("infojobs.net", "infojobs.it", "infojobs.es", "infojobs")),
    ("addlance", ("addlance.com", "addlance")),
    ("freelance_nl", ("freelance.nl", "freelance-nl", "freelance_nl")),
    ("linkedin", ("linkedin.com", "linkedin")),
)

_NON_ALNUM_SLUG_RE = re.compile(r"[^a-z0-9]+")
_UNVERIFIED_LEAD_RE = re.compile(r"^unverified:([a-z0-9-]+?)-lead-[a-z0-9-]+$", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class SignalEvidenceMeta:
    """Lightweight signal and linked evidence metadata for channel classification."""

    signal_type: str | None
    detected_at: datetime | None
    signal_source_name: str | None
    evidence_source_name: str | None
    source_url: str | None
    structured_data: dict[str, Any] | None


def normalize_channel_slug(raw: str) -> str:
    """Normalize any raw channel, source, or platform string into a lowercase slug."""
    cleaned = _NON_ALNUM_SLUG_RE.sub("_", raw.strip().lower()).strip("_")
    if not cleaned:
        return "direct"
    if cleaned in _SOURCE_ALIASES:
        return _SOURCE_ALIASES[cleaned]
    if cleaned.startswith("github"):
        return "github"
    if "reddit" in cleaned:
        return "reddit"
    if cleaned in {"hn", "hackernews", "hacker_news"} or "hacker_news" in cleaned:
        return "hacker_news"
    if "freelance_de" in cleaned or "freelancede" in cleaned:
        return "freelance_de"
    if "freelance_nl" in cleaned or "freelancenl" in cleaned:
        return "freelance_nl"
    for target in (
        "upwork",
        "fiverr",
        "himalayas",
        "wellfound",
        "contra",
        "bark",
        "peopleperhour",
        "codeur",
        "infojobs",
        "addlance",
        "linkedin",
    ):
        if target in cleaned:
            return target
    return cleaned


def get_channel_label(slug: str) -> str:
    """Return human-readable label for a normalized channel slug."""
    if slug in KNOWN_CHANNEL_LABELS:
        return KNOWN_CHANNEL_LABELS[slug]
    return slug.replace("_", " ").title()


def normalize_channel(raw: str) -> tuple[str, str]:
    """Return `(normalized_slug, human_label)` for any source or platform string."""
    slug = normalize_channel_slug(raw)
    return slug, get_channel_label(slug)


def get_configured_channel_labels(
    *,
    db_channel_codes: Sequence[str] = (),
    db_sources: Sequence[tuple[str, dict[str, Any] | None]] = (),
) -> dict[str, str]:
    """Return `{slug: label}` for every configured channel/platform across registries and DB."""
    from app.connectors.marketplace_imap import ALERT_DOMAIN_TAGS, BOARD_DISPLAY_NAMES
    from app.db.seed import ACQUISITION_CHANNELS_SEED, SOURCES_SEED

    labels: dict[str, str] = dict(KNOWN_CHANNEL_LABELS)

    def _register(raw: str | None, *, fallback_label: str | None = None) -> None:
        if not raw or not raw.strip():
            return
        slug = normalize_channel_slug(raw)
        if slug == "direct":
            return
        labels.setdefault(
            slug,
            KNOWN_CHANNEL_LABELS.get(slug) or fallback_label or get_channel_label(slug),
        )

    seeded_codes = [str(ch.get("code") or "") for ch in ACQUISITION_CHANNELS_SEED]
    for code in [*seeded_codes, *db_channel_codes]:
        cleaned = (code or "").strip().upper()
        if not cleaned:
            continue
        mapped = _ACQUISITION_CHANNEL_CODE_MAP.get(cleaned)
        _register(mapped or cleaned)

    all_sources: list[tuple[str, dict[str, Any] | None]] = [
        (str(src.get("name") or ""), src.get("config_json"))
        for src in SOURCES_SEED
    ]
    all_sources.extend(db_sources)
    for src_name, config in all_sources:
        _register(src_name)
        if isinstance(config, dict):
            for list_key in ("providers", "directories"):
                entries = config.get(list_key)
                if isinstance(entries, list):
                    for entry in entries:
                        _register(str(entry))

    for tag, display in BOARD_DISPLAY_NAMES.items():
        _register(tag, fallback_label=display)
    for tag in ALERT_DOMAIN_TAGS.values():
        _register(tag)

    return labels


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def compute_discovered_at(
    signal_timestamps: Sequence[datetime],
    opportunity_created_at: datetime,
) -> datetime:
    """Return earliest signal timestamp if present, else opportunity created_at."""
    if signal_timestamps:
        return min(_ensure_utc(ts) for ts in signal_timestamps)
    return _ensure_utc(opportunity_created_at)


def to_local_date(dt: datetime, tz_offset_minutes: int = 0) -> date:
    """Convert a UTC/aware datetime to a calendar date shifted by `tz_offset_minutes`."""
    shifted = _ensure_utc(dt) + timedelta(minutes=tz_offset_minutes)
    return shifted.date()


def derive_opportunity_channel(
    *,
    signals_meta: Sequence[SignalEvidenceMeta],
    extra_evidence_meta: Sequence[SignalEvidenceMeta] = (),
    canonical_domain: str,
    tech_stack: dict[str, Any] | None,
    state: OpportunityState,
    fit_score: float | None,
    tech_score: float | None,
    channel_code: str | None,
) -> tuple[str, str]:
    """Derive `(channel, channel_label)` from signal/platform metadata, domain, and state."""
    all_meta = [*signals_meta, *extra_evidence_meta]

    # 1. Derive from explicit signal/evidence `platform` / `source` / `channel` / `ats_provider`.
    for item in all_meta:
        sdata = item.structured_data or {}
        for key in ("platform", "source", "channel", "ats_provider"):
            raw_val = sdata.get(key)
            if isinstance(raw_val, str) and raw_val.strip():
                lowered = raw_val.strip().lower()
                if lowered not in {"marketplace_imap", "marketplace_alert", "hiring_ats"}:
                    return normalize_channel(lowered)

        # Split hiring_ats records by job URL domain if ats_provider was not recorded.
        src_url = (item.source_url or "").lower()
        if "ashbyhq.com" in src_url:
            return "ashby", get_channel_label("ashby")
        if "greenhouse.io" in src_url:
            return "greenhouse", get_channel_label("greenhouse")
        if "lever.co" in src_url:
            return "lever", get_channel_label("lever")

        for src_name in (item.signal_source_name, item.evidence_source_name):
            if src_name and src_name.strip():
                lowered_src = src_name.strip().lower()
                if lowered_src not in {"marketplace_imap", "hiring_ats"}:
                    return normalize_channel(lowered_src)

    # 2. Fall back to domain and evidence source_url rules.
    domain_lower = (canonical_domain or "").strip().lower()
    if domain_lower.startswith("github-org:"):
        return "github", get_channel_label("github")
    if domain_lower.startswith("unverified:reddit-lead-"):
        return "reddit", get_channel_label("reddit")
    if domain_lower.startswith(("unverified:hacker-news-lead-", "unverified:hackernews-lead-")):
        return "hacker_news", get_channel_label("hacker_news")

    url_blob = " ".join(
        part
        for item in all_meta
        for part in (
            (item.source_url or "").lower(),
            str((item.structured_data or {}).get("sender_domain") or "").lower(),
        )
        if part
    )
    domain_and_urls = f"{domain_lower} {url_blob}"
    for slug, needles in _DOMAIN_URL_PATTERNS:
        if any(needle in domain_and_urls for needle in needles):
            return slug, get_channel_label(slug)

    if unverified_match := _UNVERIFIED_LEAD_RE.match(domain_lower):
        return normalize_channel(unverified_match.group(1))

    # 3. Fall back to state and boutique partner scoring rules.
    if state == OpportunityState.VERIFIED_TECH_GAP:
        return "github", get_channel_label("github")

    stack = tech_stack or {}
    if stack.get("partner_boutique") or (
        fit_score is not None and fit_score >= 90.0 and (tech_score is None or tech_score == 0.0)
    ):
        return "boutique", get_channel_label("boutique")

    # 4. Fall back to AcquisitionChannel code, marketplace_imap wrapper, or signal_type.
    if channel_code and channel_code.strip():
        mapped = _ACQUISITION_CHANNEL_CODE_MAP.get(channel_code.strip().upper())
        if mapped:
            return mapped, get_channel_label(mapped)
        return normalize_channel(channel_code)

    for item in all_meta:
        if item.signal_source_name or item.evidence_source_name:
            return normalize_channel(item.signal_source_name or item.evidence_source_name or "")
    for item in signals_meta:
        if item.signal_type and item.signal_type.strip():
            return normalize_channel(item.signal_type)

    return "direct", "Direct"
