"""Authenticated REST endpoints for opportunities, scoring details, and company suppression."""

import uuid
from datetime import date, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.outreach_agent import OutreachAgent, OutreachGatedError
from app.api.deps import get_outreach_agent, require_operator
from app.db.models import (
    AcquisitionChannel,
    ActivityLog,
    ActorType,
    ApprovalStatus,
    Company,
    Contact,
    Evidence,
    Opportunity,
    OpportunityState,
    OpportunityStatus,
    OutreachMessage,
    Person,
    PriorityTier,
    ScoringHistory,
    Signal,
    Source,
    TechnicalFinding,
)
from app.db.session import get_db
from app.services.channel_resolver import (
    SignalEvidenceMeta,
    compute_discovered_at,
    derive_opportunity_channel,
    get_channel_label,
    get_configured_channel_labels,
    normalize_channel_slug,
    to_local_date,
)
from app.services.followup_engine import (
    CANCELLATION_STATUSES,
    cancel_pending_follow_ups,
)
from app.services.intent_filter import (
    VALID_OPPORTUNITY_TRACKS,
    classify_existing_opportunity,
)

router = APIRouter(
    tags=["opportunities"],
    dependencies=[Depends(require_operator)],
)


class CompanySummaryOut(BaseModel):
    """Serialized company representation."""

    id: uuid.UUID
    canonical_domain: str
    name: str
    github_org: str | None
    linkedin_slug: str | None
    employee_count_est: int | None
    funding_stage: str | None
    country_code: str | None
    tech_stack: dict[str, Any]
    is_disqualified: bool
    disqualification_reason: str | None


class SignalOut(BaseModel):
    """Serialized signal summary."""

    id: uuid.UUID
    signal_type: str
    signal_category: str
    weight: float | None
    detected_at: datetime


class ContactOut(BaseModel):
    """Serialized reachable contact endpoint."""

    id: uuid.UUID
    person_id: uuid.UUID
    channel: str
    contact_value: str
    confidence_score: float | None
    verification_status: str


class PersonOut(BaseModel):
    """Serialized decision-maker associated with a company."""

    id: uuid.UUID
    full_name: str
    role_title: str | None
    persona_type: str | None
    linkedin_url: str | None
    github_username: str | None


class EvidenceOut(BaseModel):
    """Serialized immutable evidence record."""

    id: uuid.UUID
    signal_id: uuid.UUID | None
    source_url: str
    evidence_scope: str
    raw_excerpt: str
    structured_data: dict[str, Any]
    content_hash: str
    captured_at: datetime


class TechnicalFindingOut(BaseModel):
    """Serialized technical security finding."""

    id: uuid.UUID
    evidence_id: uuid.UUID
    repo_name: str | None
    file_path: str | None
    finding_type: str
    severity: str
    remediation_summary: str | None


class ScoringHistoryOut(BaseModel):
    """Serialized score audit entry."""

    id: uuid.UUID
    previous_score: float | None
    new_score: float
    reason: str | None
    scored_at: datetime


class OutreachMessageOut(BaseModel):
    """Serialized outreach message candidate."""

    id: uuid.UUID
    opportunity_id: uuid.UUID
    person_id: uuid.UUID | None
    contact_id: uuid.UUID | None
    workflow_type: str
    subject_line: str | None
    body_text: str
    candidate_rank: int
    selection_rationale: str | None
    grounded_evidence_ids: list[str]
    grounding_verified: bool
    approval_status: ApprovalStatus
    approved_by_human_at: datetime | None
    sent_at: datetime | None
    created_at: datetime


class OpportunityListItemOut(BaseModel):
    """Paginated opportunity feed item."""

    id: uuid.UUID
    company: CompanySummaryOut
    channel_code: str | None
    channel: str
    channel_label: str
    discovered_at: datetime
    state: OpportunityState
    priority_tier: PriorityTier | None
    fit_score: float | None
    tech_score: float | None
    intent_score: float | None
    urgency_score: float | None
    contact_score: float | None
    total_score: float | None
    score_explanation: str | None
    recommended_demo_module: str | None
    status: OpportunityStatus
    opportunity_type: str = "job"
    signal_reason: str | None = None
    signals: list[SignalOut]
    evidence_count: int
    pending_outreach_count: int
    created_at: datetime
    updated_at: datetime


class OpportunityListResponse(BaseModel):
    """Paginated opportunities response."""

    items: list[OpportunityListItemOut]
    total: int
    limit: int
    offset: int
    channel_counts: dict[str, int]
    channel_labels: dict[str, str]
    track_counts: dict[str, int]
    available_dates: list[str]


class ChannelCountOut(BaseModel):
    """Channel summary item for feed tab counts."""

    channel: str
    label: str
    count: int


class OpportunityChannelsResponse(BaseModel):
    """Distinct channels and opportunity counts across the dataset."""

    channels: list[ChannelCountOut]
    channel_counts: dict[str, int]
    track_counts: dict[str, int]
    total: int


class PruneNoiseResponse(BaseModel):
    """Summary returned after retroactively pruning noise and backfilling tracks."""

    scanned: int
    deleted_noise: int
    updated_tracks: int
    remaining: int
    track_counts: dict[str, int]
    deleted_reasons: dict[str, int]


class OpportunityDetailOut(BaseModel):
    """Full opportunity inspection payload."""

    id: uuid.UUID
    company: CompanySummaryOut
    channel_code: str | None
    channel: str
    channel_label: str
    discovered_at: datetime
    state: OpportunityState
    priority_tier: PriorityTier | None
    fit_score: float | None
    tech_score: float | None
    intent_score: float | None
    urgency_score: float | None
    contact_score: float | None
    total_score: float | None
    score_explanation: str | None
    recommended_demo_module: str | None
    status: OpportunityStatus
    opportunity_type: str = "job"
    signal_reason: str | None = None
    people: list[PersonOut]
    contacts: list[ContactOut]
    signals: list[SignalOut]
    evidence: list[EvidenceOut]
    technical_findings: list[TechnicalFindingOut]
    scoring_history: list[ScoringHistoryOut]
    outreach_messages: list[OutreachMessageOut]
    created_at: datetime
    updated_at: datetime


class GenerateOutreachRequest(BaseModel):
    """Optional target person/contact overrides for outreach generation."""

    person_id: uuid.UUID | None = None
    contact_id: uuid.UUID | None = None


class UpdateOpportunityStatusRequest(BaseModel):
    """Request body for operator opportunity status transitions."""

    status: OpportunityStatus


class SuppressCompanyResponse(BaseModel):
    """Result returned after suppressing a company DO_NOT_CONTACT."""

    company_id: uuid.UUID
    is_disqualified: bool
    disqualification_reason: str
    rejected_outreach_count: int


def _serialize_company(company: Company) -> CompanySummaryOut:
    return CompanySummaryOut(
        id=company.id,
        canonical_domain=company.canonical_domain,
        name=company.name,
        github_org=company.github_org,
        linkedin_slug=company.linkedin_slug,
        employee_count_est=company.employee_count_est,
        funding_stage=company.funding_stage,
        country_code=company.country_code,
        tech_stack=company.tech_stack or {},
        is_disqualified=company.is_disqualified,
        disqualification_reason=company.disqualification_reason,
    )


def _serialize_outreach(msg: OutreachMessage) -> OutreachMessageOut:
    return OutreachMessageOut(
        id=msg.id,
        opportunity_id=msg.opportunity_id,
        person_id=msg.person_id,
        contact_id=msg.contact_id,
        workflow_type=msg.workflow_type,
        subject_line=msg.subject_line,
        body_text=msg.body_text,
        candidate_rank=msg.candidate_rank,
        selection_rationale=msg.selection_rationale,
        grounded_evidence_ids=list(msg.grounded_evidence_ids or []),
        grounding_verified=msg.grounding_verified,
        approval_status=msg.approval_status,
        approved_by_human_at=msg.approved_by_human_at,
        sent_at=msg.sent_at,
        created_at=msg.created_at,
    )


async def _classify_opportunities(
    db: AsyncSession,
    rows: list[tuple[Opportunity, Company, str | None]],
) -> tuple[
    dict[uuid.UUID, tuple[str, str, datetime]],
    dict[uuid.UUID, list[SignalOut]],
]:
    """Derive `(channel, channel_label, discovered_at)` and serialized signals per opportunity."""
    classifications: dict[uuid.UUID, tuple[str, str, datetime]] = {}
    signals_by_opp: dict[uuid.UUID, list[SignalOut]] = {}
    if not rows:
        return classifications, signals_by_opp

    opp_ids = [opp.id for opp, _, _ in rows]
    company_ids = list({comp.id for _, comp, _ in rows})

    sig_rows = (
        await db.execute(
            select(Signal, Source.name)
            .outerjoin(Source, Signal.source_id == Source.id)
            .where(Signal.opportunity_id.in_(opp_ids))
            .order_by(Signal.detected_at.asc())
        )
    ).all()

    ev_rows = (
        await db.execute(
            select(
                Evidence.signal_id,
                Evidence.company_id,
                Evidence.source_url,
                Evidence.structured_data,
                Source.name,
            )
            .outerjoin(Source, Evidence.source_id == Source.id)
            .where(Evidence.company_id.in_(company_ids))
            .order_by(Evidence.captured_at.asc())
        )
    ).all()

    ev_by_signal: dict[
        uuid.UUID,
        list[tuple[str | None, dict[str, Any] | None, str | None]],
    ] = {}
    ev_by_company: dict[
        uuid.UUID,
        list[tuple[uuid.UUID | None, str | None, dict[str, Any] | None, str | None]],
    ] = {}
    for sig_id, comp_id, source_url, structured_data, ev_source_name in ev_rows:
        if sig_id is not None:
            ev_by_signal.setdefault(sig_id, []).append(
                (source_url, structured_data, ev_source_name)
            )
        if comp_id is not None:
            ev_by_company.setdefault(comp_id, []).append(
                (sig_id, source_url, structured_data, ev_source_name)
            )

    raw_signals_by_opp: dict[uuid.UUID, list[tuple[Signal, str | None]]] = {}
    for sig, sig_source_name in sig_rows:
        if sig.opportunity_id is not None:
            raw_signals_by_opp.setdefault(sig.opportunity_id, []).append((sig, sig_source_name))

    for opp, company, channel_code in rows:
        opp_sigs = raw_signals_by_opp.get(opp.id, [])
        # Serialize newest-first for API display while keeping earliest-first for classification.
        signals_by_opp[opp.id] = [
            SignalOut(
                id=sig.id,
                signal_type=sig.signal_type,
                signal_category=sig.signal_category.value,
                weight=sig.weight,
                detected_at=sig.detected_at,
            )
            for sig, _ in reversed(opp_sigs)
        ]

        sig_meta: list[SignalEvidenceMeta] = []
        sig_ids_seen: set[uuid.UUID] = set()
        sig_timestamps: list[datetime] = []
        for sig, sig_source_name in opp_sigs:
            sig_ids_seen.add(sig.id)
            sig_timestamps.append(sig.detected_at)
            linked_ev = ev_by_signal.get(sig.id, [])
            if linked_ev:
                for source_url, structured_data, ev_source_name in linked_ev:
                    sig_meta.append(
                        SignalEvidenceMeta(
                            signal_type=sig.signal_type,
                            detected_at=sig.detected_at,
                            signal_source_name=sig_source_name,
                            evidence_source_name=ev_source_name,
                            source_url=source_url,
                            structured_data=structured_data,
                        )
                    )
            else:
                sig_meta.append(
                    SignalEvidenceMeta(
                        signal_type=sig.signal_type,
                        detected_at=sig.detected_at,
                        signal_source_name=sig_source_name,
                        evidence_source_name=None,
                        source_url=None,
                        structured_data=None,
                    )
                )

        extra_meta = [
            SignalEvidenceMeta(
                signal_type=None,
                detected_at=None,
                signal_source_name=None,
                evidence_source_name=ev_source_name,
                source_url=source_url,
                structured_data=structured_data,
            )
            for sig_id, source_url, structured_data, ev_source_name in ev_by_company.get(
                company.id, []
            )
            if sig_id not in sig_ids_seen
        ]

        ch_slug, ch_label = derive_opportunity_channel(
            signals_meta=sig_meta,
            extra_evidence_meta=extra_meta,
            canonical_domain=company.canonical_domain,
            tech_stack=company.tech_stack,
            state=opp.state,
            fit_score=opp.fit_score,
            tech_score=opp.tech_score,
            channel_code=channel_code,
        )
        discovered_at = compute_discovered_at(sig_timestamps, opp.created_at)
        classifications[opp.id] = (ch_slug, ch_label, discovered_at)

    return classifications, signals_by_opp


def _sort_channel_counts(
    counts: dict[str, int],
    labels: dict[str, str],
) -> list[ChannelCountOut]:
    """Order channels by count descending, then alphabetically by label."""

    def _sort_key(slug: str) -> tuple[int, str, str]:
        label = (labels.get(slug) or get_channel_label(slug)).lower()
        return (-counts.get(slug, 0), label, slug)

    return [
        ChannelCountOut(
            channel=slug,
            label=labels.get(slug) or get_channel_label(slug),
            count=counts[slug],
        )
        for slug in sorted(counts.keys(), key=_sort_key)
    ]


async def _load_configured_channel_labels(db: AsyncSession) -> dict[str, str]:
    """Merge static configured channel registries with live AcquisitionChannel and Source rows."""
    channel_rows = (await db.execute(select(AcquisitionChannel.code))).all()
    source_rows = (await db.execute(select(Source.name, Source.config_json))).all()
    db_codes = [row[0] for row in channel_rows if row and row[0]]
    db_sources = [(row[0], row[1]) for row in source_rows if row and row[0]]
    return get_configured_channel_labels(
        db_channel_codes=db_codes,
        db_sources=db_sources,
    )


def _resolve_opportunity_type(opp: Opportunity) -> str:
    raw = str(getattr(opp, "opportunity_type", "") or "").strip().lower()
    if raw in VALID_OPPORTUNITY_TRACKS:
        return raw
    return "job"


def _normalize_opportunity_type_param(raw: str | None) -> str | None:
    if raw is None:
        return None
    cleaned = raw.strip().lower()
    if not cleaned or cleaned == "all":
        return None
    if cleaned not in VALID_OPPORTUNITY_TRACKS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Invalid opportunity_type '{raw}'. Must be one of: freelance, job, internship.",
        )
    return cleaned


def _compute_track_counts(rows: list[tuple[Opportunity, Company, str | None]]) -> dict[str, int]:
    counts: dict[str, int] = {
        "all": len(rows),
        "freelance": 0,
        "job": 0,
        "internship": 0,
    }
    for opp, _company, _channel_code in rows:
        track = _resolve_opportunity_type(opp)
        counts[track] = counts.get(track, 0) + 1
    return counts


def _apply_company_filter(filters: list[Any], company: str | None) -> None:
    if not company or not company.strip():
        return
    cleaned = company.strip()
    try:
        comp_uuid = uuid.UUID(cleaned)
    except ValueError:
        pattern = f"%{cleaned}%"
        filters.append(
            or_(
                Company.name.ilike(pattern),
                Company.canonical_domain.ilike(pattern),
            )
        )
    else:
        filters.append(Company.id == comp_uuid)


@router.get("/opportunities", response_model=OpportunityListResponse)
async def list_opportunities(
    db: Annotated[AsyncSession, Depends(get_db)],
    priority_tier: PriorityTier | None = None,
    state: OpportunityState | None = None,
    opp_status: Annotated[OpportunityStatus | None, Query(alias="status")] = None,
    opportunity_type: str | None = None,
    channel: str | None = None,
    company: str | None = None,
    date_from: date | None = None,
    date_to: date | None = None,
    tz_offset_minutes: int = Query(0, ge=-840, le=840),
    search: str | None = None,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> OpportunityListResponse:
    """List paginated opportunities with track, channel, company, date filters, and counts."""
    norm_track = _normalize_opportunity_type_param(opportunity_type)

    base_stmt = (
        select(Opportunity, Company, AcquisitionChannel.code)
        .join(Company, Opportunity.company_id == Company.id)
        .outerjoin(AcquisitionChannel, Opportunity.channel_id == AcquisitionChannel.id)
    )

    filters: list[Any] = []
    if priority_tier is not None:
        filters.append(Opportunity.priority_tier == priority_tier)
    if state is not None:
        filters.append(Opportunity.state == state)
    if opp_status is not None:
        filters.append(Opportunity.status == opp_status)
    _apply_company_filter(filters, company)
    if search and search.strip():
        pattern = f"%{search.strip()}%"
        filters.append(
            or_(
                Company.name.ilike(pattern),
                Company.canonical_domain.ilike(pattern),
            )
        )

    for flt in filters:
        base_stmt = base_stmt.where(flt)

    all_rows = (
        await db.execute(
            base_stmt.order_by(
                Opportunity.total_score.desc().nulls_last(),
                Opportunity.created_at.desc(),
            )
        )
    ).all()

    classifications, signals_by_opp = await _classify_opportunities(db, list(all_rows))

    configured_labels = await _load_configured_channel_labels(db)
    channel_labels: dict[str, str] = dict(configured_labels)
    base_channel_set: set[str] = set(configured_labels.keys())
    available_date_set: set[str] = set()
    date_filtered_rows: list[tuple[Opportunity, Company, str | None]] = []

    for opp, comp, channel_code in all_rows:
        ch_slug, ch_label, discovered_at = classifications[opp.id]
        channel_labels[ch_slug] = ch_label
        base_channel_set.add(ch_slug)
        local_day = to_local_date(discovered_at, tz_offset_minutes)
        available_date_set.add(local_day.isoformat())
        if date_from is not None and local_day < date_from:
            continue
        if date_to is not None and local_day > date_to:
            continue
        date_filtered_rows.append((opp, comp, channel_code))

    # Channel counts reflect active track + company + search + date filters (before channel filter).
    rows_for_channel_counts = (
        [row for row in date_filtered_rows if _resolve_opportunity_type(row[0]) == norm_track]
        if norm_track is not None
        else date_filtered_rows
    )
    channel_counts: dict[str, int] = {slug: 0 for slug in sorted(base_channel_set)}
    for opp, _comp, _channel_code in rows_for_channel_counts:
        ch_slug, ch_label, _discovered_at = classifications[opp.id]
        channel_labels[ch_slug] = ch_label
        channel_counts[ch_slug] = channel_counts.get(ch_slug, 0) + 1

    if channel and channel.strip():
        req_slug = normalize_channel_slug(channel)
        req_raw_upper = channel.strip().upper()
        channel_matched_rows = [
            (opp, comp, channel_code)
            for opp, comp, channel_code in date_filtered_rows
            if classifications[opp.id][0] == req_slug
            or (channel_code is not None and channel_code.upper() == req_raw_upper)
        ]
    else:
        channel_matched_rows = date_filtered_rows

    # Per-track counts respect active Company/Channel/Date/Search filters.
    track_counts = _compute_track_counts(channel_matched_rows)

    if norm_track is not None:
        matched_rows = [
            row for row in channel_matched_rows if _resolve_opportunity_type(row[0]) == norm_track
        ]
    else:
        matched_rows = channel_matched_rows

    total = len(matched_rows)
    page_rows = matched_rows[offset : offset + limit]

    opp_ids = [opp.id for opp, _, _ in page_rows]
    company_ids = list({comp.id for _, comp, _ in page_rows})

    evidence_counts: dict[uuid.UUID, int] = {}
    pending_counts: dict[uuid.UUID, int] = {}

    if opp_ids:
        ev_rows = (
            await db.execute(
                select(Evidence.company_id, func.count(Evidence.id))
                .where(Evidence.company_id.in_(company_ids))
                .group_by(Evidence.company_id)
            )
        ).all()
        for comp_id, cnt in ev_rows:
            if comp_id is not None:
                evidence_counts[comp_id] = int(cnt)

        msg_rows = (
            await db.execute(
                select(OutreachMessage.opportunity_id, func.count(OutreachMessage.id))
                .where(
                    OutreachMessage.opportunity_id.in_(opp_ids),
                    OutreachMessage.approval_status == ApprovalStatus.PENDING_APPROVAL,
                )
                .group_by(OutreachMessage.opportunity_id)
            )
        ).all()
        for opp_id, cnt in msg_rows:
            pending_counts[opp_id] = int(cnt)

    items = []
    for opp, company, channel_code in page_rows:
        ch_slug, ch_label, discovered_at = classifications[opp.id]
        items.append(
            OpportunityListItemOut(
                id=opp.id,
                company=_serialize_company(company),
                channel_code=channel_code,
                channel=ch_slug,
                channel_label=ch_label,
                discovered_at=discovered_at,
                state=opp.state,
                priority_tier=opp.priority_tier,
                fit_score=opp.fit_score,
                tech_score=opp.tech_score,
                intent_score=opp.intent_score,
                urgency_score=opp.urgency_score,
                contact_score=opp.contact_score,
                total_score=opp.total_score,
                score_explanation=opp.score_explanation,
                recommended_demo_module=opp.recommended_demo_module,
                status=opp.status,
                opportunity_type=_resolve_opportunity_type(opp),
                signal_reason=getattr(opp, "signal_reason", None),
                signals=signals_by_opp.get(opp.id, []),
                evidence_count=evidence_counts.get(company.id, 0),
                pending_outreach_count=pending_counts.get(opp.id, 0),
                created_at=opp.created_at,
                updated_at=opp.updated_at,
            )
        )

    available_dates = sorted(available_date_set, reverse=True)[:90]
    return OpportunityListResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        channel_counts=channel_counts,
        channel_labels=channel_labels,
        track_counts=track_counts,
        available_dates=available_dates,
    )


@router.get("/opportunities/channels", response_model=OpportunityChannelsResponse)
async def list_opportunity_channels(
    db: Annotated[AsyncSession, Depends(get_db)],
    opportunity_type: str | None = None,
    company: str | None = None,
) -> OpportunityChannelsResponse:
    """Return exact opportunity counts and labels for every channel and track."""
    norm_track = _normalize_opportunity_type_param(opportunity_type)
    stmt = (
        select(Opportunity, Company, AcquisitionChannel.code)
        .join(Company, Opportunity.company_id == Company.id)
        .outerjoin(AcquisitionChannel, Opportunity.channel_id == AcquisitionChannel.id)
    )
    filters: list[Any] = []
    _apply_company_filter(filters, company)
    for flt in filters:
        stmt = stmt.where(flt)

    rows = list((await db.execute(stmt)).all())
    track_counts = _compute_track_counts(rows)
    filtered_rows = (
        [r for r in rows if _resolve_opportunity_type(r[0]) == norm_track]
        if norm_track is not None
        else rows
    )

    classifications, _ = await _classify_opportunities(db, filtered_rows)
    configured_labels = await _load_configured_channel_labels(db)
    counts: dict[str, int] = {slug: 0 for slug in sorted(configured_labels.keys())}
    labels: dict[str, str] = dict(configured_labels)
    for opp, _company, _channel_code in filtered_rows:
        ch_slug, ch_label, _ = classifications[opp.id]
        counts[ch_slug] = counts.get(ch_slug, 0) + 1
        labels[ch_slug] = ch_label

    return OpportunityChannelsResponse(
        channels=_sort_channel_counts(counts, labels),
        channel_counts=counts,
        track_counts=track_counts,
        total=len(filtered_rows),
    )


@router.post("/opportunities/prune-noise", response_model=PruneNoiseResponse)
async def prune_noise_opportunities(
    db: Annotated[AsyncSession, Depends(get_db)],
) -> PruneNoiseResponse:
    """Retroactively classify existing opportunities, purge NOISE_REJECT, and backfill tracks."""
    rows = list(
        (
            await db.execute(
                select(Opportunity, Company, AcquisitionChannel.code)
                .join(Company, Opportunity.company_id == Company.id)
                .outerjoin(AcquisitionChannel, Opportunity.channel_id == AcquisitionChannel.id)
            )
        ).all()
    )
    classifications, _ = await _classify_opportunities(db, rows)

    opp_ids = [opp.id for opp, _, _ in rows]
    company_ids = list({comp.id for _, comp, _ in rows})

    sig_by_opp: dict[uuid.UUID, list[tuple[str, str, str | None, uuid.UUID]]] = {}
    ev_by_signal: dict[
        uuid.UUID, list[tuple[str, str, dict[str, Any] | None, str | None, str | None]]
    ] = {}
    ev_by_company: dict[
        uuid.UUID, list[tuple[str, str, dict[str, Any] | None, str | None, str | None]]
    ] = {}

    if opp_ids:
        sig_rows = (
            await db.execute(
                select(Signal, Source.name)
                .outerjoin(Source, Signal.source_id == Source.id)
                .where(Signal.opportunity_id.in_(opp_ids))
            )
        ).all()
        for sig, src_name in sig_rows:
            if sig.opportunity_id is not None:
                sig_by_opp.setdefault(sig.opportunity_id, []).append(
                    (sig.signal_type, sig.signal_category.value, src_name, sig.id)
                )

        ev_rows = (
            await db.execute(
                select(
                    Evidence.signal_id,
                    Evidence.company_id,
                    Evidence.evidence_scope,
                    Evidence.raw_excerpt,
                    Evidence.structured_data,
                    Source.name,
                    Evidence.source_url,
                )
                .outerjoin(Source, Evidence.source_id == Source.id)
                .where(Evidence.company_id.in_(company_ids))
            )
        ).all()
        for sig_id, comp_id, ev_scope, raw_excerpt, sdata, ev_src_name, ev_url in ev_rows:
            scope_val = ev_scope.value if hasattr(ev_scope, "value") else str(ev_scope)
            item = (scope_val, raw_excerpt or "", sdata, ev_src_name, ev_url)
            if sig_id is not None:
                ev_by_signal.setdefault(sig_id, []).append(item)
            if comp_id is not None:
                ev_by_company.setdefault(comp_id, []).append(item)

    deleted_noise = 0
    updated_tracks = 0
    deleted_reasons: dict[str, int] = {}
    surviving_rows: list[tuple[Opportunity, Company, str | None]] = []
    affected_companies: dict[uuid.UUID, Company] = {}

    for opp, company, channel_code in rows:
        opp_sigs = sig_by_opp.get(opp.id, [])
        opp_evs: list[tuple[str, str, dict[str, Any] | None, str | None, str | None]] = []
        for _st, _sc, _sn, sig_id in opp_sigs:
            opp_evs.extend(ev_by_signal.get(sig_id, []))
        if not opp_evs:
            opp_evs = ev_by_company.get(company.id, [])

        ch_slug = classifications.get(opp.id, ("direct", "Direct", opp.created_at))[0]
        opp_state_val = opp.state.value if hasattr(opp.state, "value") else str(opp.state)
        intent = classify_existing_opportunity(
            company_name=company.name,
            opportunity_state=opp_state_val,
            signals=[(st, sc, sn) for st, sc, sn, _ in opp_sigs],
            evidences=opp_evs,
            channel_slug=ch_slug,
        )
        if intent.is_rejected:
            reason = intent.reject_reason or "noise_reject"
            deleted_reasons[reason] = deleted_reasons.get(reason, 0) + 1
            deleted_noise += 1
            affected_companies[company.id] = company
            await db.delete(opp)
        else:
            changed = False
            if getattr(opp, "opportunity_type", None) != intent.track:
                opp.opportunity_type = intent.track
                changed = True
            if intent.signal_reason and getattr(opp, "signal_reason", None) != intent.signal_reason:
                opp.signal_reason = intent.signal_reason
                changed = True
            if changed:
                updated_tracks += 1
            surviving_rows.append((opp, company, channel_code))

    if deleted_noise > 0:
        await db.flush()
        surviving_company_ids = {comp.id for _o, comp, _c in surviving_rows}
        for comp_id, comp in affected_companies.items():
            if comp_id in surviving_company_ids:
                continue
            rem_count = await db.scalar(
                select(func.count(Opportunity.id)).where(Opportunity.company_id == comp_id)
            )
            if not rem_count:
                await db.delete(comp)

    await db.commit()
    return PruneNoiseResponse(
        scanned=len(rows),
        deleted_noise=deleted_noise,
        updated_tracks=updated_tracks,
        remaining=len(surviving_rows),
        track_counts=_compute_track_counts(surviving_rows),
        deleted_reasons=deleted_reasons,
    )


@router.get("/opportunities/{opportunity_id}", response_model=OpportunityDetailOut)
async def get_opportunity_detail(
    opportunity_id: uuid.UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> OpportunityDetailOut:
    """Fetch full opportunity detail with provenance, findings, history, and drafts."""
    row = (
        await db.execute(
            select(Opportunity, Company, AcquisitionChannel.code)
            .join(Company, Opportunity.company_id == Company.id)
            .outerjoin(AcquisitionChannel, Opportunity.channel_id == AcquisitionChannel.id)
            .where(Opportunity.id == opportunity_id)
        )
    ).first()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Opportunity not found")

    opp, company, channel_code = row
    classifications, _ = await _classify_opportunities(db, [(opp, company, channel_code)])
    ch_slug, ch_label, discovered_at = classifications[opp.id]

    people = (
        await db.scalars(select(Person).where(Person.company_id == company.id))
    ).all()
    person_ids = [p.id for p in people]
    contacts = (
        (
            await db.scalars(
                select(Contact).where(Contact.person_id.in_(person_ids))
            )
        ).all()
        if person_ids
        else []
    )
    signals = (
        await db.scalars(
            select(Signal)
            .where(Signal.company_id == company.id)
            .order_by(Signal.detected_at.desc())
        )
    ).all()
    evidence = (
        await db.scalars(
            select(Evidence)
            .where(Evidence.company_id == company.id)
            .order_by(Evidence.captured_at.desc())
        )
    ).all()
    findings = (
        await db.scalars(
            select(TechnicalFinding).where(TechnicalFinding.company_id == company.id)
        )
    ).all()
    history = (
        await db.scalars(
            select(ScoringHistory)
            .where(ScoringHistory.opportunity_id == opp.id)
            .order_by(ScoringHistory.scored_at.desc())
        )
    ).all()
    outreach = (
        await db.scalars(
            select(OutreachMessage)
            .where(OutreachMessage.opportunity_id == opp.id)
            .order_by(OutreachMessage.candidate_rank.asc(), OutreachMessage.created_at.desc())
        )
    ).all()

    return OpportunityDetailOut(
        id=opp.id,
        company=_serialize_company(company),
        channel_code=channel_code,
        channel=ch_slug,
        channel_label=ch_label,
        discovered_at=discovered_at,
        state=opp.state,
        priority_tier=opp.priority_tier,
        fit_score=opp.fit_score,
        tech_score=opp.tech_score,
        intent_score=opp.intent_score,
        urgency_score=opp.urgency_score,
        contact_score=opp.contact_score,
        total_score=opp.total_score,
        score_explanation=opp.score_explanation,
        recommended_demo_module=opp.recommended_demo_module,
        status=opp.status,
        opportunity_type=_resolve_opportunity_type(opp),
        signal_reason=getattr(opp, "signal_reason", None),
        people=[
            PersonOut(
                id=p.id,
                full_name=p.full_name,
                role_title=p.role_title,
                persona_type=p.persona_type.value if p.persona_type else None,
                linkedin_url=p.linkedin_url,
                github_username=p.github_username,
            )
            for p in people
        ],
        contacts=[
            ContactOut(
                id=c.id,
                person_id=c.person_id,
                channel=c.channel.value,
                contact_value=c.contact_value,
                confidence_score=c.confidence_score,
                verification_status=c.verification_status.value,
            )
            for c in contacts
        ],
        signals=[
            SignalOut(
                id=s.id,
                signal_type=s.signal_type,
                signal_category=s.signal_category.value,
                weight=s.weight,
                detected_at=s.detected_at,
            )
            for s in signals
        ],
        evidence=[
            EvidenceOut(
                id=ev.id,
                signal_id=ev.signal_id,
                source_url=ev.source_url,
                evidence_scope=ev.evidence_scope.value,
                raw_excerpt=ev.raw_excerpt,
                structured_data=ev.structured_data or {},
                content_hash=ev.content_hash,
                captured_at=ev.captured_at,
            )
            for ev in evidence
        ],
        technical_findings=[
            TechnicalFindingOut(
                id=f.id,
                evidence_id=f.evidence_id,
                repo_name=f.repo_name,
                file_path=f.file_path,
                finding_type=f.finding_type.value,
                severity=f.severity.value,
                remediation_summary=f.remediation_summary,
            )
            for f in findings
        ],
        scoring_history=[
            ScoringHistoryOut(
                id=h.id,
                previous_score=h.previous_score,
                new_score=h.new_score,
                reason=h.reason,
                scored_at=h.scored_at,
            )
            for h in history
        ],
        outreach_messages=[_serialize_outreach(m) for m in outreach],
        created_at=opp.created_at,
        updated_at=opp.updated_at,
    )


@router.post(
    "/opportunities/{opportunity_id}/generate-outreach",
    response_model=list[OutreachMessageOut],
)
async def generate_opportunity_outreach(
    opportunity_id: uuid.UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
    agent: Annotated[OutreachAgent, Depends(get_outreach_agent)],
    body: GenerateOutreachRequest | None = None,
) -> list[OutreachMessageOut]:
    """Trigger gated OutreachAgent (score >= 52) to create PENDING_APPROVAL drafts."""
    try:
        messages = await agent.generate_for_opportunity(
            db,
            opportunity_id,
            person_id=body.person_id if body else None,
            contact_id=body.contact_id if body else None,
        )
    except OutreachGatedError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc

    return [_serialize_outreach(msg) for msg in messages]


@router.patch("/opportunities/{opportunity_id}/status")
async def update_opportunity_status(
    opportunity_id: uuid.UUID,
    body: UpdateOpportunityStatusRequest,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> dict[str, Any]:
    """Transition opportunity lifecycle status and log operator ActivityLog."""
    opp = await db.get(Opportunity, opportunity_id)
    if opp is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Opportunity not found")

    previous_status = opp.status
    opp.status = body.status

    if body.status in CANCELLATION_STATUSES:
        await cancel_pending_follow_ups(
            db,
            opp.id,
            reason=f"status:{body.status.value}",
        )

    db.add(
        ActivityLog(
            entity_type="opportunity",
            entity_id=opp.id,
            actor=ActorType.HUMAN_OPERATOR,
            action="OPPORTUNITY_STATUS_UPDATED",
            metadata_json={
                "previous_status": previous_status.value,
                "new_status": body.status.value,
            },
        )
    )
    await db.commit()
    await db.refresh(opp)

    return {
        "id": str(opp.id),
        "previous_status": previous_status.value,
        "status": opp.status.value,
    }


@router.post(
    "/companies/{company_id}/suppress",
    response_model=SuppressCompanyResponse,
)
async def suppress_company(
    company_id: uuid.UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> SuppressCompanyResponse:
    """Mark company DO_NOT_CONTACT, reject pending drafts, and block future sends."""
    company = await db.get(Company, company_id)
    if company is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Company not found")

    company.is_disqualified = True
    company.disqualification_reason = "DO_NOT_CONTACT"

    opp_ids = list(
        (
            await db.scalars(
                select(Opportunity.id).where(Opportunity.company_id == company.id)
            )
        ).all()
    )

    rejected_count = 0
    if opp_ids:
        opps = (
            await db.scalars(select(Opportunity).where(Opportunity.id.in_(opp_ids)))
        ).all()
        for opp in opps:
            opp.status = OpportunityStatus.DISQUALIFIED

        pending_msgs = (
            await db.scalars(
                select(OutreachMessage).where(
                    OutreachMessage.opportunity_id.in_(opp_ids),
                    OutreachMessage.approval_status == ApprovalStatus.PENDING_APPROVAL,
                )
            )
        ).all()
        for msg in pending_msgs:
            msg.approval_status = ApprovalStatus.REJECTED
            msg.approved_by_human_at = None
            rejected_count += 1

    db.add(
        ActivityLog(
            entity_type="company",
            entity_id=company.id,
            actor=ActorType.HUMAN_OPERATOR,
            action="COMPANY_SUPPRESSED",
            metadata_json={
                "reason": "DO_NOT_CONTACT",
                "rejected_outreach_count": rejected_count,
            },
        )
    )
    await db.commit()

    return SuppressCompanyResponse(
        company_id=company.id,
        is_disqualified=company.is_disqualified,
        disqualification_reason=company.disqualification_reason or "DO_NOT_CONTACT",
        rejected_outreach_count=rejected_count,
    )
