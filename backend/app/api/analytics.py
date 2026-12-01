"""Protected Phase 11 acquisition funnel, channel ROI, and hourly rate analytics."""

from typing import Annotated

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require_operator
from app.db.models import (
    AcquisitionChannel,
    ChannelType,
    Opportunity,
    OpportunityStatus,
    Outcome,
    PriorityTier,
    Source,
)
from app.db.session import get_db

router = APIRouter(
    prefix="/analytics",
    tags=["analytics"],
    dependencies=[Depends(require_operator)],
)

FUNNEL_STAGES: tuple[OpportunityStatus, ...] = (
    OpportunityStatus.NEW,
    OpportunityStatus.OUTREACH_SENT,
    OpportunityStatus.REPLIED,
    OpportunityStatus.CALL_BOOKED,
    OpportunityStatus.PROPOSAL_SENT,
    OpportunityStatus.WON,
)

_CHANNEL_CODE_TO_TYPE: dict[str, ChannelType] = {
    "MARKETPLACE": ChannelType.MARKETPLACE,
    "GITHUB_INTEL": ChannelType.GITHUB_TECH,
    "PARTNER_DIR": ChannelType.PARTNERSHIP,
    "LIVE_DISCUSSION": ChannelType.LIVE_INTERCEPTION,
    "HIRING_ATS": ChannelType.HIRING_INTEL,
    "COMPLIANCE_CT": ChannelType.COMPLIANCE_CERT,
    "FUNDING_INTEL": ChannelType.FUNDING_INTEL,
}


class FunnelStageCount(BaseModel):
    """Count of opportunities at a funnel stage."""

    stage: str
    count: int


class ChannelRoiItem(BaseModel):
    """Per-channel precision, conversion rate, and revenue breakdown."""

    channel_code: str
    channel_name: str
    tier: int
    opportunities_count: int
    qualified_count: int
    won_count: int
    precision_rate: float
    conversion_rate: float
    revenue_usd: float


class AnalyticsOverviewResponse(BaseModel):
    """Conversion funnel, channel ROI, and effective hourly rate metrics."""

    total_opportunities: int
    funnel: list[FunnelStageCount]
    funnel_counts: dict[str, int]
    channels: list[ChannelRoiItem]
    total_revenue_usd: float
    total_hours_spent: float
    effective_hourly_rate: float
    won_deals_count: int


@router.get("/overview", response_model=AnalyticsOverviewResponse)
async def get_analytics_overview(
    db: Annotated[AsyncSession, Depends(get_db)],
) -> AnalyticsOverviewResponse:
    """Compute conversion funnel, per-channel ROI, and effective hourly rate."""
    status_rows = (
        await db.execute(
            select(Opportunity.status, func.count(Opportunity.id)).group_by(
                Opportunity.status
            )
        )
    ).all()
    counts_by_status = {st.value: int(cnt) for st, cnt in status_rows}
    total_opportunities = sum(counts_by_status.values())

    funnel_counts = {
        stage.value: counts_by_status.get(stage.value, 0) for stage in FUNNEL_STAGES
    }
    funnel = [
        FunnelStageCount(stage=stage.value, count=funnel_counts[stage.value])
        for stage in FUNNEL_STAGES
    ]

    channels = (
        await db.scalars(
            select(AcquisitionChannel).order_by(
                AcquisitionChannel.tier.asc(), AcquisitionChannel.code.asc()
            )
        )
    ).all()
    sources = (await db.scalars(select(Source))).all()
    opps = (await db.scalars(select(Opportunity))).all()
    outcomes = (await db.scalars(select(Outcome))).all()

    opp_channel_map = {opp.id: opp.channel_id for opp in opps}
    source_precision_by_type: dict[ChannelType, list[float]] = {}
    for src in sources:
        if src.precision_rate is not None:
            source_precision_by_type.setdefault(src.channel_type, []).append(
                src.precision_rate
            )

    revenue_by_channel: dict[object, float] = {}
    total_revenue_usd = 0.0
    total_hours_spent = 0.0
    won_deals_count = 0

    for out in outcomes:
        total_revenue_usd += float(out.revenue_usd or 0.0)
        total_hours_spent += float(out.hours_spent or 0.0)
        if out.result.upper() == "WON":
            won_deals_count += 1
        ch_id = opp_channel_map.get(out.opportunity_id)
        if ch_id is not None:
            revenue_by_channel[ch_id] = revenue_by_channel.get(ch_id, 0.0) + float(
                out.revenue_usd or 0.0
            )

    channel_items: list[ChannelRoiItem] = []
    for ch in channels:
        ch_opps = [o for o in opps if o.channel_id == ch.id]
        opp_count = len(ch_opps)
        qualified_count = sum(
            1
            for o in ch_opps
            if o.priority_tier in {PriorityTier.A, PriorityTier.B}
            or (o.total_score is not None and o.total_score >= 52.0)
        )
        won_count = sum(1 for o in ch_opps if o.status == OpportunityStatus.WON)

        ch_type = _CHANNEL_CODE_TO_TYPE.get(ch.code)
        src_precisions = source_precision_by_type.get(ch_type, []) if ch_type else []
        if src_precisions:
            precision_rate = round(sum(src_precisions) / len(src_precisions), 4)
        elif opp_count > 0:
            precision_rate = round(qualified_count / opp_count, 4)
        else:
            precision_rate = 0.0

        conversion_rate = round(won_count / opp_count, 4) if opp_count > 0 else 0.0
        channel_items.append(
            ChannelRoiItem(
                channel_code=ch.code,
                channel_name=ch.name,
                tier=ch.tier,
                opportunities_count=opp_count,
                qualified_count=qualified_count,
                won_count=won_count,
                precision_rate=precision_rate,
                conversion_rate=conversion_rate,
                revenue_usd=round(revenue_by_channel.get(ch.id, 0.0), 2),
            )
        )

    effective_hourly_rate = (
        round(total_revenue_usd / total_hours_spent, 2)
        if total_hours_spent > 0
        else 0.0
    )

    return AnalyticsOverviewResponse(
        total_opportunities=total_opportunities,
        funnel=funnel,
        funnel_counts=funnel_counts,
        channels=channel_items,
        total_revenue_usd=round(total_revenue_usd, 2),
        total_hours_spent=round(total_hours_spent, 2),
        effective_hourly_rate=effective_hourly_rate,
        won_deals_count=won_deals_count,
    )
