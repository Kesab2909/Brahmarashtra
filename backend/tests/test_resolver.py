"""Unit and integration tests for normalization, entity resolution, and ingestion."""

from collections.abc import AsyncGenerator
from datetime import UTC, datetime

import pytest
import pytest_asyncio
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.config import settings
from app.connectors.base import RawSignalPayload
from app.db.models import (
    ActivityActor,
    ActivityLog,
    Company,
    Evidence,
    EvidenceScope,
    Opportunity,
    Signal,
    SignalCategory,
)
from app.db.seed import seed_registry
from app.pipeline.ingestion_service import ingest_payload
from app.pipeline.normalizer import (
    normalize_company_name,
    normalize_domain,
    normalize_github_org,
    normalize_linkedin_slug,
)
from tests.fixtures.entity_fixtures import (
    acme_cross_channel_payloads,
    beta_labs_upgrade_payloads,
)


@pytest_asyncio.fixture
async def db_session() -> AsyncGenerator[AsyncSession, None]:
    """Provide an isolated transactional AsyncSession rolled back after each test."""
    test_engine = create_async_engine(settings.DATABASE_URL, poolclass=NullPool)
    async with test_engine.connect() as conn:
        outer_tx = await conn.begin()
        async with AsyncSession(
            bind=conn,
            expire_on_commit=False,
            join_transaction_mode="create_savepoint",
        ) as session:
            await seed_registry(session)
            yield session
        await outer_tx.rollback()
    await test_engine.dispose()


def test_normalize_domain() -> None:
    """Verify domain normalization strips protocols, ports, paths, and subdomain prefixes."""
    assert normalize_domain("https://trust.acme-io.com/soc2?tab=1") == "acme-io.com"
    assert normalize_domain("HTTP://WWW.SECURITY.ACME.IO:8443/path") == "acme.io"
    assert normalize_domain("jobs.careers.veloce.dev") == "veloce.dev"
    assert normalize_domain("app.io") == "app.io"
    assert normalize_domain(None) is None
    assert normalize_domain("") is None
    assert normalize_domain("not a domain") is None


def test_normalize_github_org() -> None:
    """Verify GitHub organization extraction from URLs and org/repo strings."""
    assert normalize_github_org("https://github.com/Acme-IO/infra") == "acme-io"
    assert normalize_github_org("https://github.com/orgs/Beta-Labs/people") == "beta-labs"
    assert normalize_github_org("Acme-IO/infra") == "acme-io"
    assert normalize_github_org("Acme-IO") == "acme-io"
    assert normalize_github_org("https://github.com/search?q=aws") is None
    assert normalize_github_org(None) is None


def test_normalize_linkedin_slug() -> None:
    """Verify LinkedIn company slug extraction and personal profile rejection."""
    assert normalize_linkedin_slug("https://www.linkedin.com/company/acme-io/") == "acme-io"
    assert normalize_linkedin_slug("https://linkedin.com/company/Beta-Labs/about") == "beta-labs"
    assert normalize_linkedin_slug("acme-io") == "acme-io"
    assert normalize_linkedin_slug("https://www.linkedin.com/in/jane-doe/") is None
    assert normalize_linkedin_slug(None) is None


def test_normalize_company_name() -> None:
    """Verify company name normalization collapses whitespace and strips legal suffixes."""
    assert normalize_company_name("  Acme-IO,   Inc. ") == "acme-io"
    assert normalize_company_name("Beta Labs Co., Ltd.") == "beta labs"
    assert normalize_company_name("VeloceLedger Corporation") == "veloceledger"
    assert normalize_company_name("CloudForge GmbH") == "cloudforge"


@pytest.mark.asyncio
async def test_cross_channel_signals_merge_into_single_company_and_opportunity(
    db_session: AsyncSession,
) -> None:
    """Verify crt_trust, github_intel, and hiring_ats merge into 1 Company and 1 Opportunity."""
    payloads = acme_cross_channel_payloads()
    results = []
    for payload in payloads:
        results.append(await ingest_payload(db_session, payload))

    assert results[0].is_new_company is True
    assert results[0].is_new_opportunity is True
    assert results[1].is_new_company is False
    assert results[1].is_new_opportunity is False
    assert results[2].is_new_company is False
    assert results[2].is_new_opportunity is False

    company_ids = {r.company_id for r in results}
    opportunity_ids = {r.opportunity_id for r in results}
    assert len(company_ids) == 1
    assert len(opportunity_ids) == 1

    companies = (await db_session.scalars(select(Company))).all()
    opportunities = (await db_session.scalars(select(Opportunity))).all()
    signals = (await db_session.scalars(select(Signal))).all()
    evidences = (await db_session.scalars(select(Evidence))).all()
    logs = (await db_session.scalars(select(ActivityLog))).all()

    assert len(companies) == 1
    assert companies[0].canonical_domain == "acme-io.com"
    assert companies[0].github_org == "acme-io"
    assert len(opportunities) == 1
    assert len(signals) == 3
    assert len(evidences) == 3
    assert len({e.raw_excerpt for e in evidences}) == 3
    assert len(logs) == 3
    assert all(log.actor == ActivityActor.SYSTEM for log in logs)


@pytest.mark.asyncio
async def test_github_only_company_upgrades_canonical_domain(
    db_session: AsyncSession,
) -> None:
    """Verify github-org:<org> synthetic domain upgrades to real root domain on match."""
    github_only, trust_domain = beta_labs_upgrade_payloads()

    first = await ingest_payload(db_session, github_only)
    assert first.is_new_company is True

    company_after_first = await db_session.get(Company, first.company_id)
    assert company_after_first is not None
    assert company_after_first.canonical_domain == "github-org:beta-labs"
    assert company_after_first.github_org == "beta-labs"

    second = await ingest_payload(db_session, trust_domain)
    assert second.is_new_company is False
    assert second.company_id == first.company_id
    assert second.opportunity_id == first.opportunity_id

    await db_session.refresh(company_after_first)
    assert company_after_first.canonical_domain == "betalabs.io"
    assert await db_session.scalar(select(func.count()).select_from(Company)) == 1
    assert await db_session.scalar(select(func.count()).select_from(Signal)) == 2
    assert await db_session.scalar(select(func.count()).select_from(Evidence)) == 2


@pytest.mark.asyncio
async def test_reingesting_same_payload_produces_zero_duplicates(
    db_session: AsyncSession,
) -> None:
    """Verify exact payload re-ingestion returns duplicate=True with zero extra rows."""
    payload = acme_cross_channel_payloads()[0]

    first = await ingest_payload(db_session, payload)
    second = await ingest_payload(db_session, payload)

    assert first.duplicate is False
    assert second.duplicate is True
    assert second.evidence_id == first.evidence_id
    assert second.company_id == first.company_id
    assert second.opportunity_id == first.opportunity_id
    assert second.signal_id == first.signal_id

    assert await db_session.scalar(select(func.count()).select_from(Company)) == 1
    assert await db_session.scalar(select(func.count()).select_from(Opportunity)) == 1
    assert await db_session.scalar(select(func.count()).select_from(Signal)) == 1
    assert await db_session.scalar(select(func.count()).select_from(Evidence)) == 1
    assert await db_session.scalar(select(func.count()).select_from(ActivityLog)) == 1


@pytest.mark.asyncio
async def test_linkedin_slug_and_country_guarded_fuzzy_resolution(
    db_session: AsyncSession,
) -> None:
    """Verify LinkedIn slug match and country-code-guarded pg_trgm fallback."""
    now = datetime(2026, 11, 27, 14, 0, 0, tzinfo=UTC)
    first = RawSignalPayload(
        source_name="partner_dir",
        external_id="part-001",
        source_url="https://vanta.com/partners/shieldsec",
        company_name="ShieldSec Advisory",
        signal_type="partner_listing",
        signal_category=SignalCategory.PARTNERSHIP,
        evidence_scope=EvidenceScope.PARTNER_DIRECTORY,
        raw_excerpt="ShieldSec Advisory listed as Vanta partner",
        structured_data={
            "linkedin_url": "https://www.linkedin.com/company/shieldsec-advisory/",
            "country_code": "US",
        },
        captured_at=now,
    )
    second_via_linkedin = RawSignalPayload(
        source_name="hiring_ats",
        external_id="ats-shield-001",
        source_url="https://boards.greenhouse.io/shieldsec/jobs/123",
        company_name="ShieldSec",
        signal_type="open_security_role",
        signal_category=SignalCategory.HIRING,
        evidence_scope=EvidenceScope.PUBLIC_JOB_BOARD,
        raw_excerpt="Security Automation Engineer",
        structured_data={"linkedin_slug": "shieldsec-advisory"},
        captured_at=now,
    )
    third_different_country = RawSignalPayload(
        source_name="hiring_ats",
        external_id="ats-shield-uk-001",
        source_url="https://jobs.lever.co/shieldsec-uk/456",
        company_name="ShieldSec Advisory",
        signal_type="open_security_role",
        signal_category=SignalCategory.HIRING,
        evidence_scope=EvidenceScope.PUBLIC_JOB_BOARD,
        raw_excerpt="UK Cloud Security Engineer",
        structured_data={"country_code": "GB"},
        captured_at=now,
    )

    r1 = await ingest_payload(db_session, first)
    r2 = await ingest_payload(db_session, second_via_linkedin)
    r3 = await ingest_payload(db_session, third_different_country)

    assert r2.company_id == r1.company_id
    assert r3.company_id != r1.company_id
    assert await db_session.scalar(select(func.count()).select_from(Company)) == 2
