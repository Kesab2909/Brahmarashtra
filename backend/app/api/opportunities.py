"""Authenticated REST endpoints for opportunities, scoring details, and company suppression."""

import uuid
from datetime import datetime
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
    TechnicalFinding,
)
from app.db.session import get_db
from app.services.followup_engine import (
    CANCELLATION_STATUSES,
    cancel_pending_follow_ups,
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


class OpportunityDetailOut(BaseModel):
    """Full opportunity inspection payload."""

    id: uuid.UUID
    company: CompanySummaryOut
    channel_code: str | None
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


@router.get("/opportunities", response_model=OpportunityListResponse)
async def list_opportunities(
    db: Annotated[AsyncSession, Depends(get_db)],
    priority_tier: PriorityTier | None = None,
    state: OpportunityState | None = None,
    opp_status: Annotated[OpportunityStatus | None, Query(alias="status")] = None,
    channel: str | None = None,
    search: str | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> OpportunityListResponse:
    """List paginated opportunities with nested company, signals, and counts."""
    base_stmt = (
        select(Opportunity, Company, AcquisitionChannel.code)
        .join(Company, Opportunity.company_id == Company.id)
        .outerjoin(AcquisitionChannel, Opportunity.channel_id == AcquisitionChannel.id)
    )
    count_stmt = (
        select(func.count(Opportunity.id))
        .join(Company, Opportunity.company_id == Company.id)
        .outerjoin(AcquisitionChannel, Opportunity.channel_id == AcquisitionChannel.id)
    )

    filters = []
    if priority_tier is not None:
        filters.append(Opportunity.priority_tier == priority_tier)
    if state is not None:
        filters.append(Opportunity.state == state)
    if opp_status is not None:
        filters.append(Opportunity.status == opp_status)
    if channel:
        filters.append(AcquisitionChannel.code == channel.strip().upper())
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
        count_stmt = count_stmt.where(flt)

    total = int((await db.scalar(count_stmt)) or 0)
    rows = (
        await db.execute(
            base_stmt.order_by(
                Opportunity.total_score.desc().nulls_last(),
                Opportunity.created_at.desc(),
            )
            .limit(limit)
            .offset(offset)
        )
    ).all()

    opp_ids = [opp.id for opp, _, _ in rows]
    company_ids = [comp.id for _, comp, _ in rows]

    signals_by_opp: dict[uuid.UUID, list[SignalOut]] = {}
    evidence_counts: dict[uuid.UUID, int] = {}
    pending_counts: dict[uuid.UUID, int] = {}

    if opp_ids:
        sig_rows = (
            await db.scalars(
                select(Signal)
                .where(Signal.opportunity_id.in_(opp_ids))
                .order_by(Signal.detected_at.desc())
            )
        ).all()
        for sig in sig_rows:
            if sig.opportunity_id is not None:
                signals_by_opp.setdefault(sig.opportunity_id, []).append(
                    SignalOut(
                        id=sig.id,
                        signal_type=sig.signal_type,
                        signal_category=sig.signal_category.value,
                        weight=sig.weight,
                        detected_at=sig.detected_at,
                    )
                )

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

    items = [
        OpportunityListItemOut(
            id=opp.id,
            company=_serialize_company(company),
            channel_code=channel_code,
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
            signals=signals_by_opp.get(opp.id, []),
            evidence_count=evidence_counts.get(company.id, 0),
            pending_outreach_count=pending_counts.get(opp.id, 0),
            created_at=opp.created_at,
            updated_at=opp.updated_at,
        )
        for opp, company, channel_code in rows
    ]
    return OpportunityListResponse(items=items, total=total, limit=limit, offset=offset)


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
