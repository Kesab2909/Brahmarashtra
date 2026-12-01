"""Database schema, Alembic migration, and constraint integration tests."""

import hashlib
import subprocess
import sys
from collections.abc import AsyncGenerator
from pathlib import Path

import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.config import settings
from app.db.models import (
    Company,
    Contact,
    ContactChannel,
    Evidence,
    EvidenceScope,
    Person,
    PersonaType,
)

BACKEND_DIR = Path(__file__).resolve().parents[1]

EXPECTED_CORE_TABLES = {
    "sources",
    "acquisition_channels",
    "companies",
    "people",
    "contacts",
    "opportunities",
    "signals",
    "evidence",
    "technical_findings",
    "activity_logs",
    "job_queue",
    "scoring_history",
    "outreach_messages",
    "follow_ups",
    "conversations",
    "discovery_calls",
    "proposals",
    "partnerships",
    "clients",
    "projects",
    "outcomes",
}

FORBIDDEN_CRM_TABLES: set[str] = set()


def _run_alembic(*args: str) -> subprocess.CompletedProcess[str]:
    """Execute an Alembic CLI command inside the backend directory."""
    return subprocess.run(
        [sys.executable, "-m", "alembic", *args],
        cwd=BACKEND_DIR,
        capture_output=True,
        text=True,
        check=True,
    )


@pytest_asyncio.fixture
async def db_session() -> AsyncGenerator[AsyncSession, None]:
    """Provide an isolated transactional AsyncSession that rolls back after each test."""
    test_engine = create_async_engine(settings.DATABASE_URL, poolclass=NullPool)
    async with test_engine.connect() as conn:
        outer_tx = await conn.begin()
        async with AsyncSession(
            bind=conn,
            expire_on_commit=False,
            join_transaction_mode="create_savepoint",
        ) as session:
            yield session
        await outer_tx.rollback()
    await test_engine.dispose()


@pytest.mark.asyncio
async def test_alembic_upgrade_downgrade_cycle_and_schema() -> None:
    """Verify alembic downgrade/upgrade creates exactly the 10 core tables and trgm index."""
    _run_alembic("downgrade", "base")

    test_engine = create_async_engine(settings.DATABASE_URL, poolclass=NullPool)
    try:
        async with test_engine.connect() as conn:
            result = await conn.execute(
                text(
                    "SELECT tablename FROM pg_tables "
                    "WHERE schemaname = 'public' AND tablename != 'alembic_version'"
                )
            )
            tables_after_downgrade = {row[0] for row in result.fetchall()}
            assert tables_after_downgrade == set()

        _run_alembic("upgrade", "head")

        async with test_engine.connect() as conn:
            result = await conn.execute(
                text(
                    "SELECT tablename FROM pg_tables "
                    "WHERE schemaname = 'public' AND tablename != 'alembic_version'"
                )
            )
            tables_after_upgrade = {row[0] for row in result.fetchall()}
            assert tables_after_upgrade == EXPECTED_CORE_TABLES
            assert tables_after_upgrade.isdisjoint(FORBIDDEN_CRM_TABLES)

            idx_result = await conn.execute(
                text(
                    "SELECT indexdef FROM pg_indexes "
                    "WHERE schemaname = 'public' "
                    "AND tablename = 'companies' "
                    "AND indexname = 'ix_companies_name_trgm'"
                )
            )
            indexdef = idx_result.scalar_one_or_none()
            assert indexdef is not None
            assert "USING gin" in indexdef
            assert "gin_trgm_ops" in indexdef
    finally:
        await test_engine.dispose()


@pytest.mark.asyncio
async def test_unique_constraint_companies_canonical_domain(
    db_session: AsyncSession,
) -> None:
    """Verify duplicate companies.canonical_domain is rejected by PostgreSQL."""
    first = Company(canonical_domain="veloceledger.io", name="VeloceLedger Inc.")
    db_session.add(first)
    await db_session.flush()

    duplicate = Company(canonical_domain="veloceledger.io", name="VeloceLedger Clone")
    db_session.add(duplicate)
    with pytest.raises(IntegrityError):
        await db_session.flush()
    await db_session.rollback()


@pytest.mark.asyncio
async def test_unique_constraint_evidence_content_hash(
    db_session: AsyncSession,
) -> None:
    """Verify duplicate evidence.content_hash is rejected by PostgreSQL."""
    digest = hashlib.sha256(b"immutable-workflow-snippet").hexdigest()
    first = Evidence(
        source_url="https://github.com/acme/infra/blob/main/.github/workflows/deploy.yml",
        evidence_scope=EvidenceScope.PUBLIC_REPO_INDICATOR,
        raw_excerpt="uses: aws-actions/configure-aws-credentials@v4",
        content_hash=digest,
    )
    db_session.add(first)
    await db_session.flush()

    duplicate = Evidence(
        source_url="https://github.com/acme/infra/blob/main/.github/workflows/ci.yml",
        evidence_scope=EvidenceScope.PUBLIC_REPO_INDICATOR,
        raw_excerpt="uses: aws-actions/configure-aws-credentials@v4",
        content_hash=digest,
    )
    db_session.add(duplicate)
    with pytest.raises(IntegrityError):
        await db_session.flush()
    await db_session.rollback()


@pytest.mark.asyncio
async def test_unique_constraint_contacts_channel_and_value(
    db_session: AsyncSession,
) -> None:
    """Verify contacts UNIQUE(channel, contact_value) allows distinct channels only."""
    company = Company(canonical_domain="acmecloud.dev", name="Acme Cloud")
    db_session.add(company)
    await db_session.flush()

    person = Person(
        company_id=company.id,
        full_name="Jane Doe",
        role_title="CTO",
        persona_type=PersonaType.CTO,
    )
    db_session.add(person)
    await db_session.flush()

    email_contact = Contact(
        person_id=person.id,
        channel=ContactChannel.EMAIL,
        contact_value="jane@acmecloud.dev",
        confidence_score=0.95,
    )
    db_session.add(email_contact)
    await db_session.flush()

    # Different channel with same string value should succeed.
    other_channel_contact = Contact(
        person_id=person.id,
        channel=ContactChannel.OTHER,
        contact_value="jane@acmecloud.dev",
        confidence_score=0.5,
    )
    db_session.add(other_channel_contact)
    await db_session.flush()

    # Identical (channel, contact_value) must fail.
    duplicate = Contact(
        person_id=person.id,
        channel=ContactChannel.EMAIL,
        contact_value="jane@acmecloud.dev",
        confidence_score=0.8,
    )
    db_session.add(duplicate)
    with pytest.raises(IntegrityError):
        await db_session.flush()
    await db_session.rollback()
