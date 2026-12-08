"""CLI discovery runner executing connectors, multi-signal corroboration, and scoring."""

import argparse
import asyncio
import logging
import time
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import select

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
from app.db.models import Company, Opportunity, PriorityTier
from app.db.seed import seed_registry
from app.db.session import AsyncSessionLocal, engine
from app.pipeline.ingestion_service import ingest_payload
from app.pipeline.scorer import score_opportunity

logger = logging.getLogger(__name__)

_FAST_PRIORITY_ORDER: tuple[str, ...] = (
    "github_intel",
    "intent_communities",
    "compliance_ecosystem",
    "remotive",
)

CONNECTOR_FACTORIES: dict[str, type[BaseConnector]] = {
    "crt_trust": CrtTrustConnector,
    "devo_zone": DevoZoneConnector,
    "foorilla": FoorillaConnector,
    "funding_intel": FundingIntelConnector,
    "github_advisories": GitHubAdvisoriesConnector,
    "github_intel": GitHubIntelConnector,
    "github_issues": GitHubIssuesConnector,
    "himalayas": HimalayasConnector,
    "hiring_ats": HiringAtsConnector,
    "intent_communities": IntentCommunitiesConnector,
    "compliance_ecosystem": ComplianceEcosystemConnector,
    "launch_radar": LaunchRadarConnector,
    "lobsters": LobstersConnector,
    "marketplace_imap": MarketplaceImapConnector,
    "partner_dir": PartnerDirConnector,
    "remoteok": RemoteOkConnector,
    "remoterocketship": RemoteRocketshipConnector,
    "remotive": RemotiveConnector,
    "startup_jobs": StartupJobsConnector,
    "stealth_marketplaces": StealthMarketplacesConnector,
    "weworkremotely": WeWorkRemotelyConnector,
    "workatastartup": WorkAtAStartupConnector,
    "workingnomads": WorkingNomadsConnector,
}


async def _build_hiring_corroboration_connector() -> HiringAtsConnector:
    """Build HiringAtsConnector seeded with slugs derived from active Company domains."""
    async with AsyncSessionLocal() as db:
        domains = list(
            (
                await db.scalars(
                    select(Company.canonical_domain).where(
                        Company.is_disqualified.is_(False)
                    )
                )
            ).all()
        )
    candidate_slugs, candidate_domains = derive_candidate_slugs(domains)
    return HiringAtsConnector(
        candidate_slugs=candidate_slugs,
        candidate_domains=candidate_domains,
    )


async def run_discovery(
    connector_names: list[str],
    limit: int | None = None,
    since_days: int = 7,
) -> dict[str, int]:
    """Run primary connectors first, corroborate via Hiring ATS, ingest, and re-score."""
    await seed_registry()

    since = datetime.now(UTC) - timedelta(days=since_days)
    ingested_count = 0
    duplicate_count = 0
    rejected_count = 0
    error_count = 0
    touched_opportunities: set[uuid.UUID] = set()
    default_remote_limit = 20

    # Run fast unblocked API/RSS connectors first, then hiring_ats, and stealth_marketplaces last.
    priority_first = [n for n in _FAST_PRIORITY_ORDER if n in connector_names]
    middle = [
        n
        for n in connector_names
        if n not in _FAST_PRIORITY_ORDER and n not in {"hiring_ats", "stealth_marketplaces"}
    ]
    ordered_names = priority_first + middle
    if "hiring_ats" in connector_names:
        ordered_names.append("hiring_ats")
    if "stealth_marketplaces" in connector_names:
        ordered_names.append("stealth_marketplaces")

    for name in ordered_names:
        factory = CONNECTOR_FACTORIES.get(name)
        if factory is None:
            print(f"[WARN] Unknown connector '{name}', skipping.")
            continue

        if name == "hiring_ats":
            connector: BaseConnector = await _build_hiring_corroboration_connector()
        else:
            connector = factory()

        connector_limit = (
            limit
            if limit is not None
            else (0 if name in {"partner_dir", "github_advisories"} else default_remote_limit)
        )
        fetch_timeout = 45.0 if name == "stealth_marketplaces" else 30.0
        start_mono = time.monotonic()
        cf_blocked = 0
        fetch_err: str | None = None
        try:
            if isinstance(connector, GitHubIntelConnector):
                payloads = await asyncio.wait_for(
                    connector.fetch_new(
                        since,
                        limit=connector_limit if connector_limit > 0 else default_remote_limit,
                    ),
                    timeout=fetch_timeout,
                )
            else:
                payloads = await asyncio.wait_for(
                    connector.fetch_new(since),
                    timeout=fetch_timeout,
                )
            cf_blocked = int(
                getattr(connector, "last_stats", {}).get("cloudflare_blocked_count", 0)
            )
        except TimeoutError:
            error_count += 1
            fetch_err = f"timeout_after_{int(fetch_timeout)}s"
            elapsed_ms = round((time.monotonic() - start_mono) * 1000.0, 1)
            logger.warning(
                "connector_run_summary connector=%s fetched_count=0 "
                "cloudflare_blocked_count=%d elapsed_ms=%.1f error=%s",
                name,
                cf_blocked,
                elapsed_ms,
                fetch_err,
            )
            print(f"[WARN] Connector '{name}' timed out after {fetch_timeout:.0f}s.")
            continue
        except Exception as exc:
            error_count += 1
            fetch_err = str(exc)
            elapsed_ms = round((time.monotonic() - start_mono) * 1000.0, 1)
            logger.warning(
                "connector_run_summary connector=%s fetched_count=0 "
                "cloudflare_blocked_count=%d elapsed_ms=%.1f error=%s",
                name,
                cf_blocked,
                elapsed_ms,
                fetch_err,
            )
            print(f"[WARN] Connector '{name}' failed: {exc}")
            continue

        elapsed_ms = round((time.monotonic() - start_mono) * 1000.0, 1)
        logger.info(
            "connector_run_summary connector=%s fetched_count=%d "
            "cloudflare_blocked_count=%d elapsed_ms=%.1f error=%s",
            name,
            len(payloads),
            cf_blocked,
            elapsed_ms,
            fetch_err,
        )

        if connector_limit > 0:
            payloads = payloads[:connector_limit]

        print(f"[INFO] Connector '{name}' returned {len(payloads)} payloads.")

        async with AsyncSessionLocal() as db:
            for payload in payloads:
                try:
                    result = await ingest_payload(db, payload)
                except Exception as exc:
                    error_count += 1
                    print(f"[WARN] Failed ingesting {payload.external_id}: {exc}")
                    continue

                if result.rejected:
                    rejected_count += 1
                elif result.duplicate:
                    duplicate_count += 1
                else:
                    ingested_count += 1
                    if result.opportunity_id is not None:
                        touched_opportunities.add(result.opportunity_id)

    async with AsyncSessionLocal() as db:
        for opp_id in touched_opportunities:
            await score_opportunity(db, opp_id)

        rows = (
            await db.execute(
                select(Opportunity, Company)
                .join(Company, Opportunity.company_id == Company.id)
                .where(
                    Opportunity.priority_tier.in_([PriorityTier.A, PriorityTier.B])
                )
                .order_by(Opportunity.total_score.desc())
            )
        ).all()

    print("\n=== Priority A & Priority B Opportunities ===")
    if not rows:
        print("(none yet)")
    else:
        print(f"{'Tier':<6} {'Score':<7} {'Company':<30} {'Domain':<28} {'Demo Module'}")
        print("-" * 105)
        for opp, company in rows:
            tier_label = opp.priority_tier.value if opp.priority_tier else "-"
            score_val = f"{opp.total_score:.2f}" if opp.total_score is not None else "0.00"
            print(
                f"{tier_label:<6} {score_val:<7} {company.name[:28]:<30} "
                f"{company.canonical_domain[:26]:<28} {opp.recommended_demo_module or '-'}"
            )

    print(
        f"\nSummary: ingested={ingested_count}, duplicates={duplicate_count}, "
        f"rejected={rejected_count}, scored={len(touched_opportunities)}, errors={error_count}"
    )
    return {
        "ingested": ingested_count,
        "duplicates": duplicate_count,
        "rejected": rejected_count,
        "scored": len(touched_opportunities),
        "errors": error_count,
    }


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Project Brahmāstra Engine A — Passive Discovery CLI"
    )
    parser.add_argument(
        "--connectors",
        default="crt_trust,github_intel,hiring_ats",
        help=(
            "Comma-separated connector names "
            "(crt_trust,github_intel,github_issues,hiring_ats,launch_radar,partner_dir,marketplace_imap)"
        ),
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Maximum payloads to ingest per connector (default: 20, unlimited for partner_dir)",
    )
    parser.add_argument(
        "--since-days",
        type=int,
        default=7,
        help="Lookback window in days (default: 7)",
    )
    return parser.parse_args()


async def _main() -> None:
    args = _parse_args()
    names = [part.strip() for part in args.connectors.split(",") if part.strip()]
    try:
        await run_discovery(names, limit=args.limit, since_days=args.since_days)
    finally:
        await engine.dispose()


if __name__ == "__main__":
    asyncio.run(_main())
