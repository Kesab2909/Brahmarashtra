"""Tests for SKIP LOCKED job queue, rate limiter, APScheduler, and Marketplace IMAP."""

import asyncio
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.config import settings
from app.connectors.marketplace_imap import (
    MarketplaceImapConnector,
    parse_marketplace_email,
)
from app.db.models import (
    EvidenceScope,
    JobQueue,
    JobStatus,
    Opportunity,
    OpportunityState,
    SignalCategory,
)
from app.db.seed import seed_registry
from app.main import app, lifespan
from app.pipeline.ingestion_service import ingest_payload
from app.pipeline.rate_limiter import (
    DEFAULT_BUCKETS,
    AsyncRateLimiter,
    BucketConfig,
    request_with_retry,
)
from app.workers.job_queue import claim_next_job, complete_job, enqueue_job, fail_job
from app.workers.scheduler import create_scheduler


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


def _build_upwork_multipart_email() -> bytes:
    """Create a realistic Upwork saved-search multipart/alternative alert email."""
    msg = EmailMessage()
    msg["Subject"] = "New Upwork jobs matching: GitHub Actions OIDC AWS"
    msg["From"] = "Upwork Notifications <notifications@upwork.com>"
    msg["To"] = "operator@brahmastra.dev"
    msg["Date"] = "Fri, 27 Nov 2026 16:00:00 +0000"
    msg["Message-ID"] = "<upwork-alert-991@upwork.com>"

    plain = (
        "New Upwork job posted:\n"
        "AWS + GitHub Actions OIDC Security Hardening & Terraform Checkov\n"
        "Fixed-price: $500 - $1,000 USD\n"
        "Looking to eliminate static AWS keys and prepare for SOC 2 Type I.\n"
        "https://www.upwork.com/jobs/~01abc999security?utm_source=email&utm_medium=alert\n"
    )
    html = """
    <html><body>
      <h2>New Upwork Job Match</h2>
      <div>
        <a href="https://www.upwork.com/jobs/~01abc999security?utm_source=email&utm_medium=alert">
          AWS + GitHub Actions OIDC Security Hardening &amp; Terraform Checkov
        </a>
        <p>Fixed-price: $500 - $1,000 USD</p>
        <p>Need OIDC federation, SHA pinning, and Checkov CI gates for SOC 2.</p>
      </div>
    </body></html>
    """
    msg.set_content(plain)
    msg.add_alternative(html, subtype="html")
    return msg.as_bytes()


def _build_contra_html_email() -> bytes:
    """Create a realistic Contra HTML opportunity notification email."""
    msg = EmailMessage()
    msg["Subject"] = "Contra: New Opportunity — DevSecOps AWS IAM & Trivy Audit"
    msg["From"] = "Contra Alerts <alerts@contra.com>"
    msg["To"] = "operator@brahmastra.dev"
    msg["Date"] = "Fri, 27 Nov 2026 16:30:00 +0000"
    msg["Message-ID"] = "<contra-alert-442@contra.com>"

    html = """
    <html><body>
      <h1>Contra Opportunity</h1>
      <p>Hourly: $85/hr</p>
      <p>Stack: GitHub Actions, AWS IAM, Trivy, Terraform.</p>
      <a href="https://contra.com/opportunity/aws-github-oidc-hardening?ref=digest">
        Harden GitHub Actions OIDC and AWS IAM Roles
      </a>
    </body></html>
    """
    msg.set_content(html, subtype="html")
    return msg.as_bytes()


@pytest.mark.asyncio
async def test_concurrent_skip_locked_claims_distinct_jobs() -> None:
    """Verify two concurrent workers using SKIP LOCKED never claim the same job."""
    engine = create_async_engine(settings.DATABASE_URL, poolclass=NullPool)
    session_factory = async_sessionmaker(
        bind=engine, class_=AsyncSession, expire_on_commit=False
    )
    created_ids = []

    try:
        async with session_factory() as db:
            job1 = await enqueue_job(db, "test_skip_locked", {"seq": 1})
            job2 = await enqueue_job(db, "test_skip_locked", {"seq": 2})
            created_ids.extend([job1.id, job2.id])

        worker1_claimed = asyncio.Event()
        release_worker1 = asyncio.Event()

        async def worker_one():
            async with session_factory() as s1:
                claimed = await claim_next_job(
                    s1, job_types=["test_skip_locked"], commit=False
                )
                worker1_claimed.set()
                await release_worker1.wait()
                await s1.commit()
                return claimed

        async def worker_two():
            await worker1_claimed.wait()
            async with session_factory() as s2:
                claimed = await claim_next_job(
                    s2, job_types=["test_skip_locked"], commit=True
                )
                release_worker1.set()
                return claimed

        c1, c2 = await asyncio.gather(worker_one(), worker_two())
        assert c1 is not None and c2 is not None
        assert c1.id != c2.id
        assert {c1.id, c2.id} == {job1.id, job2.id}

        async with session_factory() as s3:
            c3 = await claim_next_job(s3, job_types=["test_skip_locked"])
            assert c3 is None
            completed = await complete_job(s3, c1.id)
            assert completed.status == JobStatus.COMPLETED
    finally:
        if created_ids:
            async with session_factory() as cleanup_db:
                await cleanup_db.execute(
                    delete(JobQueue).where(JobQueue.id.in_(created_ids))
                )
                await cleanup_db.commit()
        await engine.dispose()


@pytest.mark.asyncio
async def test_fail_job_exponential_backoff_and_dead_letter() -> None:
    """Verify fail_job schedules 2s * 2^attempts backoff and transitions to DEAD_LETTER."""
    engine = create_async_engine(settings.DATABASE_URL, poolclass=NullPool)
    session_factory = async_sessionmaker(
        bind=engine, class_=AsyncSession, expire_on_commit=False
    )
    job_id = None

    try:
        async with session_factory() as db:
            job = await enqueue_job(db, "test_backoff", {"n": 1}, max_attempts=3)
            job_id = job.id

            claimed1 = await claim_next_job(db, job_types=["test_backoff"])
            assert claimed1 is not None and claimed1.status == JobStatus.RUNNING

            before_f1 = datetime.now(UTC)
            failed1 = await fail_job(db, job_id, "transient error 1")
            assert failed1.attempts == 1
            assert failed1.status == JobStatus.PENDING
            delay1 = (failed1.run_after - before_f1).total_seconds()
            assert delay1 >= 3.0

            # Future run_after prevents immediate re-claim
            assert await claim_next_job(db, job_types=["test_backoff"]) is None

            # Failure 2 (attempts=2 -> 2 * 2^2 = 8s backoff)
            before_f2 = datetime.now(UTC)
            failed2 = await fail_job(db, job_id, "transient error 2")
            assert failed2.attempts == 2
            assert failed2.status == JobStatus.PENDING
            delay2 = (failed2.run_after - before_f2).total_seconds()
            assert delay2 >= 7.0
            assert delay2 > delay1

            # Failure 3 reaches max_attempts=3 -> DEAD_LETTER
            failed3 = await fail_job(db, job_id, "fatal error 3")
            assert failed3.attempts == 3
            assert failed3.status == JobStatus.DEAD_LETTER
            assert failed3.last_error == "fatal error 3"
    finally:
        if job_id is not None:
            async with session_factory() as cleanup_db:
                await cleanup_db.execute(delete(JobQueue).where(JobQueue.id == job_id))
                await cleanup_db.commit()
        await engine.dispose()


@pytest.mark.asyncio
async def test_rate_limiter_respects_429_retry_after_and_token_bucket() -> None:
    """Verify token-bucket throttling and HTTP 429 Retry-After / 503 exponential backoff."""
    assert set(DEFAULT_BUCKETS) >= {"github_code_search", "github_core", "crt_sh"}
    assert DEFAULT_BUCKETS["github_code_search"].max_requests_per_minute == 8.0
    assert DEFAULT_BUCKETS["github_core"].max_requests_per_minute == 60.0
    assert DEFAULT_BUCKETS["crt_sh"].max_requests_per_minute == 10.0

    # 1) Token bucket unit test with deterministic virtual clock
    now = [100.0]
    bucket_sleeps: list[float] = []

    async def fake_bucket_sleep(secs: float) -> None:
        bucket_sleeps.append(secs)
        now[0] += secs

    limiter = AsyncRateLimiter(
        buckets={"tight": BucketConfig(max_requests_per_minute=60.0, capacity=2.0)},
        clock=lambda: now[0],
        sleep_fn=fake_bucket_sleep,
    )
    assert await limiter.acquire("tight") == 0.0
    assert await limiter.acquire("tight") == 0.0
    waited = await limiter.acquire("tight")
    assert waited == pytest.approx(1.0, abs=0.01)
    assert bucket_sleeps == [pytest.approx(1.0, abs=0.01)]

    # 2) HTTP retry wrapper test honoring 429 Retry-After and 503 exponential backoff
    attempts = 0
    retry_sleeps: list[float] = []

    async def fake_retry_sleep(secs: float) -> None:
        retry_sleeps.append(secs)

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(429, headers={"Retry-After": "3"})
        if attempts == 2:
            return httpx.Response(503)
        return httpx.Response(200, json={"ok": True})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        resp = await request_with_retry(
            client,
            "GET",
            "https://api.example.com/test",
            max_retries=3,
            base_backoff=2.0,
            sleep_fn=fake_retry_sleep,
            jitter_fn=lambda _a, _b: 0.0,
        )

    assert resp.status_code == 200
    assert attempts == 3
    assert retry_sleeps == [3.0, 4.0]


@pytest.mark.asyncio
async def test_upwork_and_contra_emails_parse_and_ingest_as_active_seeker(
    db_session: AsyncSession,
) -> None:
    """Verify Upwork/Contra MIME fixtures parse cleanly and create ACTIVE_SEEKER opps."""
    # Unconfigured IMAP connector returns [] gracefully
    unconfigured = MarketplaceImapConnector(host="", user="", password="")
    assert await unconfigured.fetch_new(datetime.now(UTC) - timedelta(days=1)) == []

    now = datetime(2026, 11, 27, 17, 0, 0, tzinfo=UTC)
    upwork_payloads = parse_marketplace_email(
        _build_upwork_multipart_email(), default_captured_at=now
    )
    contra_payloads = parse_marketplace_email(
        _build_contra_html_email(), default_captured_at=now
    )

    assert len(upwork_payloads) == 1
    assert len(contra_payloads) == 1

    up = upwork_payloads[0]
    assert str(up.source_url) == "https://www.upwork.com/jobs/~01abc999security"
    assert up.signal_category == SignalCategory.ACTIVE_SEEKER
    assert up.evidence_scope == EvidenceScope.MARKETPLACE_POST
    assert up.structured_data["platform"] == "upwork"
    assert "$500 - $1,000" in str(up.structured_data["budget_hint"])
    assert set(up.structured_data["keywords"]) >= {
        "GitHub Actions",
        "OIDC",
        "AWS",
        "Terraform",
        "Checkov",
        "SOC 2",
    }

    ct = contra_payloads[0]
    assert str(ct.source_url) == "https://contra.com/opportunity/aws-github-oidc-hardening"
    assert ct.signal_category == SignalCategory.ACTIVE_SEEKER
    assert ct.evidence_scope == EvidenceScope.MARKETPLACE_POST
    assert ct.structured_data["platform"] == "contra"
    assert "$85/hr" in str(ct.structured_data["budget_hint"])
    assert set(ct.structured_data["keywords"]) >= {
        "GitHub Actions",
        "OIDC",
        "AWS",
        "Trivy",
        "Terraform",
        "AWS IAM",
    }

    res_up = await ingest_payload(db_session, up)
    res_ct = await ingest_payload(db_session, ct)

    assert res_up.opportunity_id is not None
    assert res_ct.opportunity_id is not None

    opp_up = await db_session.get(Opportunity, res_up.opportunity_id)
    opp_ct = await db_session.get(Opportunity, res_ct.opportunity_id)
    assert opp_up is not None and opp_up.state == OpportunityState.ACTIVE_SEEKER
    assert opp_ct is not None and opp_ct.state == OpportunityState.ACTIVE_SEEKER


@pytest.mark.asyncio
async def test_scheduler_registers_all_schedules_and_respects_test_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify APScheduler job registration and FastAPI lifespan disabling in test env."""
    scheduler = create_scheduler()
    job_ids = {job.id for job in scheduler.get_jobs()}
    assert job_ids == {
        "marketplace_imap_15m",
        "github_intel_2h",
        "public_boards_6h",
        "daily_discovery_0600_utc",
        "daily_partner_issues_advisories_0700_utc",
    }

    monkeypatch.setattr(settings, "ENVIRONMENT", "test")
    async with lifespan(app):
        # Should enter and exit cleanly without starting scheduler/worker in test mode.
        pass