"""Deterministic multi-key entity resolution for target companies."""

import re
import uuid

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.connectors.base import RawSignalPayload
from app.db.models import Company
from app.pipeline.normalizer import (
    is_aggregator_domain,
    normalize_company_name,
    normalize_domain,
    normalize_github_org,
    normalize_linkedin_slug,
)

_SYNTHETIC_PREFIXES: tuple[str, ...] = ("github-org:", "unverified:")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")


def _extract_non_aggregator_domain(raw: str | None) -> str | None:
    """Normalize a domain/URL and discard known platform/aggregator hosts."""
    domain = normalize_domain(raw)
    if domain is None or is_aggregator_domain(domain):
        return None
    return domain


def _extract_country_code(payload: RawSignalPayload) -> str | None:
    """Extract normalized 2-letter ISO country code from structured_data if valid."""
    raw = payload.structured_data.get("country_code")
    if not isinstance(raw, str):
        return None
    code = raw.strip().upper()
    if len(code) == 2 and code.isalpha():
        return code
    return None


def _extract_linkedin_slug(payload: RawSignalPayload) -> str | None:
    """Extract normalized LinkedIn company slug from structured_data if present."""
    for key in ("linkedin_slug", "linkedin_url"):
        raw = payload.structured_data.get(key)
        if isinstance(raw, str):
            slug = normalize_linkedin_slug(raw)
            if slug is not None:
                return slug
    return None


def _build_synthetic_domain(
    github_org: str | None,
    linkedin_slug: str | None,
    company_name: str | None,
    external_id: str,
) -> str:
    """Generate a deterministic placeholder canonical_domain until a root domain arrives."""
    if github_org is not None:
        return f"github-org:{github_org}"
    if linkedin_slug is not None:
        return f"unverified:{linkedin_slug}"
    if company_name:
        norm = normalize_company_name(company_name)
        slug = _NON_ALNUM_RE.sub("-", norm).strip("-")
        if slug:
            return f"unverified:{slug}"
    ext_slug = _NON_ALNUM_RE.sub("-", external_id.lower()).strip("-") or "unknown"
    return f"unverified:{ext_slug}"


def _enrich_matched_company(
    company: Company,
    real_domain: str | None,
    github_org: str | None,
    linkedin_slug: str | None,
    country_code: str | None,
) -> None:
    """Upgrade synthetic canonical_domain and backfill missing identifiers on match."""
    if real_domain is not None and company.canonical_domain.startswith(_SYNTHETIC_PREFIXES):
        company.canonical_domain = real_domain
    if company.github_org is None and github_org is not None:
        company.github_org = github_org
    if company.linkedin_slug is None and linkedin_slug is not None:
        company.linkedin_slug = linkedin_slug
    if company.country_code is None and country_code is not None:
        company.country_code = country_code


async def resolve_company(
    db: AsyncSession,
    payload: RawSignalPayload,
) -> tuple[Company, bool]:
    """Resolve an existing Company via deterministic cascade or create a new one.

    Returns (company, is_new).
    """
    real_domain = _extract_non_aggregator_domain(payload.domain_hint)
    if real_domain is None:
        real_domain = _extract_non_aggregator_domain(str(payload.source_url))

    github_org = normalize_github_org(payload.github_org_hint)
    if github_org is None:
        github_org = normalize_github_org(str(payload.source_url))
    if github_org is None and isinstance(payload.structured_data.get("github_org"), str):
        github_org = normalize_github_org(payload.structured_data["github_org"])

    linkedin_slug = _extract_linkedin_slug(payload)
    country_code = _extract_country_code(payload)

    matched: Company | None = None

    # 1) Exact match on canonical_domain
    if real_domain is not None:
        matched = await db.scalar(
            select(Company).where(Company.canonical_domain == real_domain)
        )

    # 2) Exact match on github_org
    if matched is None and github_org is not None:
        matched = await db.scalar(select(Company).where(Company.github_org == github_org))

    # 3) Exact match on linkedin_slug
    if matched is None and linkedin_slug is not None:
        matched = await db.scalar(
            select(Company).where(Company.linkedin_slug == linkedin_slug)
        )

    # 4) Fuzzy fallback using pg_trgm similarity (> 0.92) + matching country_code
    if matched is None and payload.company_name:
        normalized_name = normalize_company_name(payload.company_name)
        if normalized_name:
            sim_expr = func.similarity(func.lower(Company.name), normalized_name)
            stmt = select(Company).where(sim_expr > 0.92)
            if country_code is not None:
                stmt = stmt.where(
                    (Company.country_code.is_(None))
                    | (Company.country_code == country_code)
                )
            stmt = stmt.order_by(sim_expr.desc()).limit(1)
            matched = await db.scalar(stmt)

    if matched is not None:
        _enrich_matched_company(
            matched,
            real_domain=real_domain,
            github_org=github_org,
            linkedin_slug=linkedin_slug,
            country_code=country_code,
        )
        await db.flush()
        return matched, False

    # 5) Create new Company row
    canonical_domain = real_domain or _build_synthetic_domain(
        github_org=github_org,
        linkedin_slug=linkedin_slug,
        company_name=payload.company_name,
        external_id=payload.external_id,
    )
    if canonical_domain.startswith("unverified:"):
        existing_synthetic = await db.scalar(
            select(Company.id).where(Company.canonical_domain == canonical_domain)
        )
        if existing_synthetic is not None:
            suffix = country_code.lower() if country_code else uuid.uuid4().hex[:8]
            canonical_domain = f"{canonical_domain}:{suffix}"
            if await db.scalar(
                select(Company.id).where(Company.canonical_domain == canonical_domain)
            ):
                canonical_domain = f"{canonical_domain}:{uuid.uuid4().hex[:8]}"
    display_name = (
        payload.company_name.strip()
        if payload.company_name and payload.company_name.strip()
        else (real_domain or github_org or linkedin_slug or canonical_domain)
    )

    company = Company(
        canonical_domain=canonical_domain,
        name=display_name,
        github_org=github_org,
        linkedin_slug=linkedin_slug,
        country_code=country_code,
    )
    db.add(company)
    await db.flush()
    return company, True
