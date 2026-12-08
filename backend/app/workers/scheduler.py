"""APScheduler cron/interval schedules, startup seed sync, and SKIP LOCKED worker."""

import asyncio
import logging
import time
import uuid
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from typing import Any

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.connectors.base import BaseConnector
from app.connectors.compliance_ecosystem import ComplianceEcosystemConnector
from app.connectors.crt_trust import CrtTrustConnector
from app.connectors.funding_intel import FundingIntelConnector
from app.connectors.github_advisories import GitHubAdvisoriesConnector
from app.connectors.github_intel import GitHubIntelConnector
from app.connectors.github_issues import GitHubIssuesConnector
from app.connectors.hiring_ats import HiringAtsConnector, derive_candidate_slugs
from app.connectors.intent_communities import IntentCommunitiesConnector
from app.connectors.job_boards import (
    DevoZoneConnector,
    FoorillaConnector,
    HimalayasConnector,
    RemoteOkConnector,
    RemoteRocketshipConnector,
    RemotiveConnector,
    StartupJobsConnector,
    WeWorkRemotelyConnector,
    WorkAtAStartupConnector,
    WorkingNomadsConnector,
)
from app.connectors.launch_radar import LaunchRadarConnector
from app.connectors.lobsters import LobstersConnector
from app.connectors.marketplace_imap import MarketplaceImapConnector
from app.connectors.partner_dir import PartnerDirConnector
from app.connectors.stealth_marketplaces import StealthMarketplacesConnector
from app.db.models import Company, JobQueue, JobStatus
from app.db.seed import seed_registry
from app.db.session import AsyncSessionLocal
from app.pipeline.ingestion_service import ingest_payload
from app.pipeline.scorer import score_opportunity
from app.workers.job_queue import claim_next_job, complete_job, enqueue_job, fail_job

logger = logging.getLogger(__name__)

_worker_wake_event: asyncio.Event | None = None


def notify_worker() -> None:
    """Wake the in-process SKIP LOCKED worker loop without polling Postgres."""
    if _worker_wake_event is not None:
        _worker_wake_event.set()


_STATIC_CONNECTORS: dict[str, type[BaseConnector]] = {
    "marketplace_imap": MarketplaceImapConnector,
    "crt_trust": CrtTrustConnector,
    "github_intel": GitHubIntelConnector,
    "github_issues": GitHubIssuesConnector,
    "partner_dir": PartnerDirConnector,
    "launch_radar": LaunchRadarConnector,
    "github_advisories": GitHubAdvisoriesConnector,
    "lobsters": LobstersConnector,
    "funding_intel": FundingIntelConnector,
    "remotive": RemotiveConnector,
    "remoteok": RemoteOkConnector,
    "weworkremotely": WeWorkRemotelyConnector,
    "himalayas": HimalayasConnector,
    "workingnomads": WorkingNomadsConnector,
    "devo_zone": DevoZoneConnector,
    "workatastartup": WorkAtAStartupConnector,
    "startup_jobs": StartupJobsConnector,
    "foorilla": FoorillaConnector,
    "remoterocketship": RemoteRocketshipConnector,
    "stealth_marketplaces": StealthMarketplacesConnector,
    "intent_communities": IntentCommunitiesConnector,
    "compliance_ecosystem": ComplianceEcosystemConnector,
}


async def _build_connector_for_job(
    db: AsyncSession, job_type: str, payload: dict[str, Any]
) -> BaseConnector:
    """Instantiate the connector matching `job_type` or `payload['connector']`."""
    raw_name = str(payload.get("connector") or job_type)
    name = raw_name.removeprefix("connector_")
    if name == "hiring_ats":
        stmt = select(Company.canonical_domain).where(Company.is_disqualified.is_(False))
        domains = [d for d in (await db.scalars(stmt)).all() if d]
        slugs, domain_map = derive_candidate_slugs(domains)
        return HiringAtsConnector(candidate_slugs=slugs, candidate_domains=domain_map)
    factory = _STATIC_CONNECTORS.get(name)
    if factory is not None:
        return factory()
    raise ValueError(f"Unsupported job connector '{raw_name}'")


async def execute_claimed_job(db: AsyncSession, job: JobQueue) -> dict[str, int]:
    """Execute a claimed JobQueue item and return ingestion/scoring counters."""
    connector = await _build_connector_for_job(db, job.job_type, job.payload)
    since_hours = int(job.payload.get("since_hours", 24 * 7))
    limit = int(job.payload.get("limit", 40))
    since = datetime.now(UTC) - timedelta(hours=since_hours)

    fetch_timeout = 45.0 if isinstance(connector, StealthMarketplacesConnector) else 30.0
    start_mono = time.monotonic()
    try:
        if isinstance(connector, GitHubIntelConnector):
            payloads = await asyncio.wait_for(
                connector.fetch_new(since, limit=limit),
                timeout=fetch_timeout,
            )
        else:
            payloads = await asyncio.wait_for(
                connector.fetch_new(since),
                timeout=fetch_timeout,
            )
    except TimeoutError:
        elapsed_ms = round((time.monotonic() - start_mono) * 1000.0, 1)
        logger.warning(
            "connector_job_summary connector=%s fetched_count=0 "
            "cloudflare_blocked_count=0 elapsed_ms=%.1f error=timeout_after_%ds",
            connector.source_name,
            elapsed_ms,
            int(fetch_timeout),
        )
        raise

    elapsed_ms = round((time.monotonic() - start_mono) * 1000.0, 1)
    cf_blocked = int(getattr(connector, "last_stats", {}).get("cloudflare_blocked_count", 0))
    logger.info(
        "connector_job_summary connector=%s fetched_count=%d "
        "cloudflare_blocked_count=%d elapsed_ms=%.1f error=None",
        connector.source_name,
        len(payloads),
        cf_blocked,
        elapsed_ms,
    )

    ingested = 0
    duplicates = 0
    rejected = 0
    touched_opps: set[uuid.UUID] = set()

    for raw_payload in payloads:
        res = await ingest_payload(db, raw_payload)
        if res.rejected:
            rejected += 1
        elif res.duplicate:
            duplicates += 1
        else:
            ingested += 1
            if res.opportunity_id is not None:
                touched_opps.add(res.opportunity_id)

    for opp_id in touched_opps:
        await score_opportunity(db, opp_id)

    return {
        "ingested": ingested,
        "duplicates": duplicates,
        "rejected": rejected,
        "scored": len(touched_opps),
    }


async def process_next_job(session_factory=AsyncSessionLocal) -> bool:
    """Claim and execute a single queued job. Returns True if a job was processed."""
    async with session_factory() as claim_db:
        job = await claim_next_job(claim_db)
        if job is None:
            return False
        job_id = job.id

    async with session_factory() as exec_db:
        claimed = await exec_db.get(JobQueue, job_id)
        if claimed is None:
            return False
        try:
            await execute_claimed_job(exec_db, claimed)
        except Exception as exc:
            logger.exception("Job %s (%s) failed: %s", job_id, claimed.job_type, exc)
            await fail_job(exec_db, job_id, str(exc))
        else:
            await complete_job(exec_db, job_id)
    return True


async def worker_loop(
    stop_event: asyncio.Event,
    *,
    poll_interval: float = 3600.0,
    session_factory=AsyncSessionLocal,
) -> None:
    """Drain PostgreSQL SKIP LOCKED queue on wakeup, then sleep without DB polling."""
    global _worker_wake_event
    wake_event = asyncio.Event()
    _worker_wake_event = wake_event
    try:
        while not stop_event.is_set():
            wake_event.clear()
            processed = False
            try:
                processed = await process_next_job(session_factory=session_factory)
            except Exception as exc:
                logger.exception("Worker loop error: %s", exc)

            if processed:
                continue

            stop_task = asyncio.create_task(stop_event.wait())
            wake_task = asyncio.create_task(wake_event.wait())
            try:
                _done, pending = await asyncio.wait(
                    {stop_task, wake_task},
                    timeout=poll_interval,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                for task in pending:
                    task.cancel()
                    with suppress(asyncio.CancelledError):
                        await task
            except asyncio.CancelledError:
                for task in (stop_task, wake_task):
                    task.cancel()
                    with suppress(asyncio.CancelledError):
                        await task
                raise
    finally:
        if _worker_wake_event is wake_event:
            _worker_wake_event = None


async def enqueue_marketplace_imap_job(session_factory=AsyncSessionLocal) -> None:
    """Check 20-domain IMAP alerts every 15 minutes; skip DB writes when 0 arrive."""
    connector = MarketplaceImapConnector()
    since = datetime.now(UTC) - timedelta(hours=24)
    try:
        payloads = await connector.fetch_new(since)
    except Exception as exc:
        logger.warning("marketplace_imap sweep failed before DB open: %s", exc)
        return

    if not payloads:
        logger.debug("marketplace_imap sweep found 0 new emails; skipping Postgres write.")
        return

    touched_opps: set[uuid.UUID] = set()
    async with session_factory() as db:
        for raw_payload in payloads:
            res = await ingest_payload(db, raw_payload)
            if not res.duplicate and not res.rejected and res.opportunity_id is not None:
                touched_opps.add(res.opportunity_id)
        for opp_id in touched_opps:
            await score_opportunity(db, opp_id)


async def enqueue_github_intel_job(session_factory=AsyncSessionLocal) -> None:
    """Enqueue 2-hour GitHub workflow security discovery sweep (100-150+ leads/day)."""
    async with session_factory() as db:
        await enqueue_job(
            db,
            "connector_github_intel",
            {"connector": "github_intel", "since_hours": 24 * 7, "limit": 40},
        )
    notify_worker()


_PUBLIC_BOARD_CONNECTORS: tuple[str, ...] = (
    "crt_trust",
    "lobsters",
    "remotive",
    "remoteok",
    "weworkremotely",
    "himalayas",
    "workingnomads",
    "devo_zone",
    "workatastartup",
    "startup_jobs",
    "foorilla",
    "remoterocketship",
    "stealth_marketplaces",
    "intent_communities",
    "compliance_ecosystem",
)


async def enqueue_daily_discovery_jobs(session_factory=AsyncSessionLocal) -> None:
    """Enqueue daily 06:00 UTC crt_trust, hiring_ats, and funding_intel sweeps."""
    async with session_factory() as db:
        for job_type, connector_name, since_hours in (
            ("connector_crt_trust", "crt_trust", 24 * 7),
            ("connector_hiring_ats", "hiring_ats", 24 * 7),
            ("connector_funding_intel", "funding_intel", 24 * 30),
        ):
            await enqueue_job(
                db,
                job_type,
                {"connector": connector_name, "since_hours": since_hours},
            )
    notify_worker()


async def enqueue_public_board_jobs(session_factory=AsyncSessionLocal) -> None:
    """Enqueue 6-hour public-API, RSS, web job-board, and community sweeps."""
    async with session_factory() as db:
        for name in _PUBLIC_BOARD_CONNECTORS:
            await enqueue_job(
                db,
                f"connector_{name}",
                {"connector": name, "since_hours": 24 * 7},
            )
    notify_worker()


async def enqueue_daily_partner_and_issue_jobs(
    session_factory=AsyncSessionLocal,
) -> None:
    """Enqueue daily partner_dir, github_issues, launch_radar, and GitHub Advisory sweeps."""
    async with session_factory() as db:
        for job_type, connector_name, since_hours in (
            ("connector_partner_dir", "partner_dir", 24 * 7),
            ("connector_github_issues", "github_issues", 24 * 7),
            ("connector_launch_radar", "launch_radar", 24 * 14),
            ("connector_github_advisories", "github_advisories", 24 * 7),
        ):
            await enqueue_job(
                db,
                job_type,
                {"connector": connector_name, "since_hours": since_hours},
            )
    notify_worker()


async def enqueue_startup_sync_jobs(session_factory=AsyncSessionLocal) -> None:
    """Seed registry and trigger immediate sync across all non-IMAP & IMAP connectors."""
    startup_specs: tuple[tuple[str, str, int, dict[str, Any]], ...] = (
        ("connector_github_intel", "github_intel", 24 * 7, {"limit": 25}),
        ("connector_intent_communities", "intent_communities", 24 * 7, {}),
        ("connector_compliance_ecosystem", "compliance_ecosystem", 24 * 7, {}),
        ("connector_hiring_ats", "hiring_ats", 24 * 7, {}),
        ("connector_partner_dir", "partner_dir", 24 * 7, {}),
        ("connector_github_issues", "github_issues", 24 * 7, {}),
        ("connector_github_advisories", "github_advisories", 24 * 7, {}),
        ("connector_launch_radar", "launch_radar", 24 * 14, {}),
        ("connector_funding_intel", "funding_intel", 24 * 30, {}),
        *[
            (f"connector_{name}", name, 24 * 7, {})
            for name in _PUBLIC_BOARD_CONNECTORS
            if name not in {"intent_communities", "compliance_ecosystem", "stealth_marketplaces"}
        ],
        ("connector_marketplace_imap", "marketplace_imap", 24 * 7, {}),
        ("connector_stealth_marketplaces", "stealth_marketplaces", 24 * 7, {}),
    )
    async with session_factory() as db:
        await seed_registry(db)
        await db.commit()
        active_types = set(
            (
                await db.scalars(
                    select(JobQueue.job_type).where(
                        JobQueue.job_type.in_([spec[0] for spec in startup_specs]),
                        JobQueue.status.in_([JobStatus.PENDING, JobStatus.RUNNING]),
                    )
                )
            ).all()
        )
        for job_type, connector_name, since_hours, extra_payload in startup_specs:
            if job_type not in active_types:
                await enqueue_job(
                    db,
                    job_type,
                    {"connector": connector_name, "since_hours": since_hours, **extra_payload},
                )
    notify_worker()


def create_scheduler(session_factory=AsyncSessionLocal) -> AsyncIOScheduler:
    """Create and configure APScheduler AsyncIOScheduler with Engine A schedules."""
    scheduler = AsyncIOScheduler(timezone=UTC)
    scheduler.add_job(
        enqueue_marketplace_imap_job,
        trigger=IntervalTrigger(minutes=15, timezone=UTC),
        id="marketplace_imap_15m",
        replace_existing=True,
        kwargs={"session_factory": session_factory},
    )
    scheduler.add_job(
        enqueue_github_intel_job,
        trigger=IntervalTrigger(hours=2, timezone=UTC),
        id="github_intel_2h",
        replace_existing=True,
        kwargs={"session_factory": session_factory},
    )
    scheduler.add_job(
        enqueue_public_board_jobs,
        trigger=IntervalTrigger(hours=6, timezone=UTC),
        id="public_boards_6h",
        replace_existing=True,
        kwargs={"session_factory": session_factory},
    )
    scheduler.add_job(
        enqueue_daily_discovery_jobs,
        trigger=CronTrigger(hour=6, minute=0, timezone=UTC),
        id="daily_discovery_0600_utc",
        replace_existing=True,
        kwargs={"session_factory": session_factory},
    )
    scheduler.add_job(
        enqueue_daily_partner_and_issue_jobs,
        trigger=CronTrigger(hour=7, minute=0, timezone=UTC),
        id="daily_partner_issues_advisories_0700_utc",
        replace_existing=True,
        kwargs={"session_factory": session_factory},
    )
    return scheduler
