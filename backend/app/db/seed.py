"""Idempotent seed script for acquisition channels and initial source registry."""

import asyncio
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import AcquisitionChannel, ChannelType, Source
from app.db.session import AsyncSessionLocal, engine

ACQUISITION_CHANNELS_SEED: list[dict[str, Any]] = [
    {
        "code": "MARKETPLACE",
        "name": "Existing-Demand Marketplaces (Upwork / Contra)",
        "tier": 1,
        "daily_cap": 25,
    },
    {
        "code": "GITHUB_INTEL",
        "name": "GitHub Technical Intelligence",
        "tier": 1,
        "daily_cap": 50,
    },
    {
        "code": "PARTNER_DIR",
        "name": "Boutique Partnership Intelligence (vCISO / Pentest / AWS)",
        "tier": 1,
        "daily_cap": 20,
    },
    {
        "code": "LIVE_DISCUSSION",
        "name": "Live Problem Interception (HN / Slack / Discord / Issues)",
        "tier": 1,
        "daily_cap": 30,
    },
    {
        "code": "HIRING_ATS",
        "name": "Hiring Intelligence (ATS Boards / Wellfound / HN)",
        "tier": 2,
        "daily_cap": 40,
    },
    {
        "code": "COMPLIANCE_CT",
        "name": "Compliance & Enterprise-Readiness (crt.sh / Trust Centers)",
        "tier": 2,
        "daily_cap": 40,
    },
    {
        "code": "FUNDING_INTEL",
        "name": "Funding & Startup Intelligence (SEC Form D / YC / Activate)",
        "tier": 3,
        "daily_cap": 30,
    },
]

SOURCES_SEED: list[dict[str, Any]] = [
    {
        "name": "crt_trust",
        "channel_type": ChannelType.COMPLIANCE_CERT,
        "config_json": {
            "endpoint": "https://crt.sh/?q=trust.%25&output=json",
            "poll_interval_minutes": 360,
        },
        "is_active": True,
    },
    {
        "name": "github_advisories",
        "channel_type": ChannelType.GITHUB_TECH,
        "config_json": {
            "ecosystem": "actions",
            "per_page": 30,
            "poll_interval_minutes": 1440,
        },
        "is_active": True,
    },
    {
        "name": "github_intel",
        "channel_type": ChannelType.GITHUB_TECH,
        "config_json": {
            "queries": [
                (
                    'path:.github/workflows '
                    '"aws-actions/configure-aws-credentials" "aws-access-key-id"'
                ),
                'path:.github/workflows "pull_request_target" "actions/checkout"',
                'path:.github/workflows "permissions: write-all"',
                'path:.github/workflows "terraform apply" NOT "checkov" NOT "trivy"',
            ],
            "poll_interval_minutes": 180,
        },
        "is_active": True,
    },
    {
        "name": "hiring_ats",
        "channel_type": ChannelType.HIRING_INTEL,
        "config_json": {
            "providers": ["ashby", "greenhouse", "lever"],
            "min_open_days": 21,
            "poll_interval_minutes": 720,
        },
        "is_active": True,
    },
    {
        "name": "partner_dir",
        "channel_type": ChannelType.PARTNERSHIP,
        "config_json": {
            "seed_file": "data/partner_seeds.json",
            "directories": ["vanta", "drata", "sprinto", "aws_partners", "clutch"],
            "max_staff": 25,
            "poll_interval_minutes": 1440,
        },
        "is_active": True,
    },
    {
        "name": "marketplace_imap",
        "channel_type": ChannelType.MARKETPLACE,
        "config_json": {
            "protocol": "imap",
            "folder": "Brahmastra-Alerts",
            "fallback_folder": "INBOX",
            "providers": [
                "upwork",
                "contra",
                "wellfound",
                "peopleperhour",
                "bark",
                "kolabtree",
                "workatastartup",
                "workingnomads",
                "devo_zone",
                "startup_jobs",
                "f5bot",
                "blogtrottr",
                "himalayas",
                "weworkremotely",
                "remoteok",
                "remotive",
                "foorilla",
                "remoterocketship",
                "jobsforge",
                "fiverr",
                "codeur",
                "freelance_de",
                "infojobs",
                "addlance",
                "freelance_nl",
                "linkedin",
            ],
            "poll_interval_minutes": 15,
        },
        "is_active": True,
    },
    {
        "name": "github_issues",
        "channel_type": ChannelType.LIVE_INTERCEPTION,
        "config_json": {
            "repos": [
                "bridgecrewio/checkov",
                "aquasecurity/trivy",
                "woodruffw/zizmor",
                "aws-actions/configure-aws-credentials",
            ],
            "poll_interval_minutes": 1440,
        },
        "is_active": True,
    },
    {
        "name": "launch_radar",
        "channel_type": ChannelType.LIVE_INTERCEPTION,
        "config_json": {
            "triggers": [
                "migrated off Heroku",
                "moved off Heroku",
                "leaving Heroku",
                "Vercel to AWS",
                "migrated to AWS",
                "AWS ECS",
                "Fargate",
                "AWS Marketplace",
                "SOC 2 Type I",
                "SOC 2 Type II",
            ],
            "lookback_days": 14,
            "poll_interval_minutes": 1440,
        },
        "is_active": True,
    },
    {
        "name": "lobsters",
        "channel_type": ChannelType.LIVE_INTERCEPTION,
        "config_json": {
            "feeds": ["security", "devops", "newest"],
            "poll_interval_minutes": 360,
        },
        "is_active": True,
    },
    {
        "name": "funding_intel",
        "channel_type": ChannelType.FUNDING_INTEL,
        "config_json": {
            "sources": ["sec_form_d", "yc_oss"],
            "poll_interval_minutes": 1440,
        },
        "is_active": True,
    },
    *[
        {
            "name": board_name,
            "channel_type": ChannelType.HIRING_INTEL,
            "config_json": {"poll_interval_minutes": 360},
            "is_active": True,
        }
        for board_name in (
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
        )
    ],
]


async def _upsert_registry(session: AsyncSession) -> dict[str, int]:
    """Upsert acquisition channels and sources using PostgreSQL ON CONFLICT."""
    for channel_data in ACQUISITION_CHANNELS_SEED:
        stmt = insert(AcquisitionChannel).values(**channel_data)
        stmt = stmt.on_conflict_do_update(
            index_elements=[AcquisitionChannel.code],
            set_={
                "name": stmt.excluded.name,
                "tier": stmt.excluded.tier,
                "daily_cap": stmt.excluded.daily_cap,
            },
        )
        await session.execute(stmt)

    for source_data in SOURCES_SEED:
        stmt = insert(Source).values(**source_data)
        stmt = stmt.on_conflict_do_update(
            index_elements=[Source.name],
            set_={
                "channel_type": stmt.excluded.channel_type,
                "config_json": stmt.excluded.config_json,
            },
        )
        await session.execute(stmt)

    await session.flush()

    channels_count = await session.scalar(select(func.count()).select_from(AcquisitionChannel))
    sources_count = await session.scalar(select(func.count()).select_from(Source))
    return {
        "acquisition_channels": int(channels_count or 0),
        "sources": int(sources_count or 0),
    }


async def seed_registry(session: AsyncSession | None = None) -> dict[str, int]:
    """Idempotently seed acquisition channels and initial sources."""
    if session is not None:
        return await _upsert_registry(session)

    async with AsyncSessionLocal() as own_session:
        counts = await _upsert_registry(own_session)
        await own_session.commit()
        return counts


async def _main() -> None:
    """CLI entrypoint for seeding the source and channel registry."""
    try:
        counts = await seed_registry()
        print(
            f"Seeded registry: {counts['acquisition_channels']} acquisition_channels, "
            f"{counts['sources']} sources."
        )
    finally:
        await engine.dispose()


if __name__ == "__main__":
    asyncio.run(_main())
