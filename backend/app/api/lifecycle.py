"""Protected Phase 11 lifecycle CRM endpoints: follow-ups, partners, calls, proposals, delivery."""

import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.brief_agent import (
    BriefAgent,
    PackageTier,
    render_locked_sow_markdown,
)
from app.ai.client import LLMConfigurationError
from app.ai.outreach_agent import OutreachGatedError
from app.api.deps import get_brief_agent, require_operator
from app.db.models import (
    ActivityLog,
    ActorType,
    ApprovalStatus,
    Client,
    Company,
    DiscoveryCall,
    Evidence,
    FollowUp,
    Opportunity,
    OpportunityStatus,
    Outcome,
    Partnership,
    Project,
    Proposal,
    TechnicalFinding,
)
from app.db.session import get_db
from app.pipeline.normalizer import normalize_domain
from app.services.followup_engine import cancel_pending_follow_ups
from app.services.mailer import dispatch_approved_followup

router = APIRouter(
    tags=["lifecycle"],
    dependencies=[Depends(require_operator)],
)


class FollowUpOut(BaseModel):
    """Serialized follow-up item joined with company context."""

    id: uuid.UUID
    outreach_message_id: uuid.UUID
    opportunity_id: uuid.UUID
    company_name: str
    canonical_domain: str
    opportunity_status: OpportunityStatus
    step_number: int
    scheduled_for: datetime
    body_text: str
    approval_status: ApprovalStatus
    approved_by_human_at: datetime | None
    sent_at: datetime | None
    created_at: datetime


class SendFollowUpResponse(BaseModel):
    """Confirmation returned after sending a human-approved follow-up."""

    id: uuid.UUID
    approval_status: ApprovalStatus
    sent_at: datetime
    dispatch_mode: str
    recipient: str | None = None


class CreatePartnershipRequest(BaseModel):
    """Request payload to create a boutique partnership record."""

    company_id: uuid.UUID | None = None
    company_name: str | None = None
    canonical_domain: str | None = None
    partner_type: str = Field(..., min_length=1)
    wholesale_rate_usd: float = Field(default=350.0, ge=0.0)
    nda_signed: bool = False
    status: str = "PROSPECT"
    referrals_count: int = Field(default=0, ge=0)


class UpdatePartnershipRequest(BaseModel):
    """Request payload to update partnership NDA, rate, status, or referrals."""

    partner_type: str | None = None
    wholesale_rate_usd: float | None = Field(default=None, ge=0.0)
    nda_signed: bool | None = None
    status: str | None = None
    referrals_count: int | None = Field(default=None, ge=0)


class PartnershipOut(BaseModel):
    """Serialized partnership row with company label."""

    id: uuid.UUID
    company_id: uuid.UUID
    company_name: str
    canonical_domain: str
    partner_type: str
    wholesale_rate_usd: float
    nda_signed: bool
    status: str
    referrals_count: int


class DiscoveryCallRequest(BaseModel):
    """Optional parameters for booking a discovery call & generating its brief."""

    person_id: uuid.UUID | None = None
    scheduled_at: datetime | None = None
    call_notes: str | None = None
    outcome: str | None = "SCHEDULED"
    package_tier: PackageTier = "founding"


class DiscoveryCallOut(BaseModel):
    """Serialized discovery call with pre-call technical brief markdown."""

    id: uuid.UUID
    opportunity_id: uuid.UUID
    person_id: uuid.UUID | None
    company_name: str
    canonical_domain: str
    scheduled_at: datetime
    pre_call_brief_md: str
    call_notes: str | None
    outcome: str | None


class ProposalRequest(BaseModel):
    """Request body for generating a locked-pricing SOW proposal."""

    package_tier: PackageTier = "founding"
    status: str = "SENT"
    mark_sent: bool = True


class ProposalOut(BaseModel):
    """Serialized SOW proposal."""

    id: uuid.UUID
    opportunity_id: uuid.UUID
    company_name: str
    canonical_domain: str
    package_tier: str
    amount_usd: float
    sow_markdown: str
    sent_at: datetime | None
    status: str


class CloseWonRequest(BaseModel):
    """Atomic close-won payload creating Client, Project, and Outcome."""

    revenue_usd: float = Field(..., gt=0.0)
    hours_spent: float = Field(..., gt=0.0)
    target_repo: str | None = None
    pr_url: str | None = None
    verification_passed: bool = False
    partnership_id: uuid.UUID | None = None
    proposal_id: uuid.UUID | None = None
    testimonial_status: str = "PENDING"


class ClientOut(BaseModel):
    """Serialized client record."""

    id: uuid.UUID
    company_id: uuid.UUID
    company_name: str
    canonical_domain: str
    partnership_id: uuid.UUID | None
    acquired_via_channel_id: uuid.UUID | None
    total_paid_usd: float
    testimonial_status: str


class ProjectOut(BaseModel):
    """Serialized delivery project record."""

    id: uuid.UUID
    client_id: uuid.UUID
    proposal_id: uuid.UUID | None
    company_name: str
    target_repo: str | None
    pr_url: str | None
    verification_passed: bool
    status: str


class OutcomeOut(BaseModel):
    """Serialized commercial outcome record."""

    id: uuid.UUID
    opportunity_id: uuid.UUID
    company_name: str
    result: str
    loss_reason: str | None
    revenue_usd: float
    hours_spent: float
    recorded_at: datetime


class CloseWonResponse(BaseModel):
    """Atomic close-won result bundle."""

    opportunity_id: uuid.UUID
    opportunity_status: OpportunityStatus
    client: ClientOut
    project: ProjectOut
    outcome: OutcomeOut


class PipelineOverviewResponse(BaseModel):
    """Aggregated calls, proposals, projects, clients, and outcomes for /pipeline."""

    discovery_calls: list[DiscoveryCallOut]
    proposals: list[ProposalOut]
    projects: list[ProjectOut]
    clients: list[ClientOut]
    outcomes: list[OutcomeOut]


async def _build_deterministic_pre_call_brief(
    db: AsyncSession,
    opp: Opportunity,
    company: Company,
) -> str:
    """Fallback deterministic 1-page pre-call brief when no LLM key is configured."""
    ev_rows = (
        await db.scalars(select(Evidence).where(Evidence.company_id == company.id))
    ).all()
    findings = (
        await db.scalars(
            select(TechnicalFinding).where(TechnicalFinding.company_id == company.id)
        )
    ).all()

    proof_asset = opp.recommended_demo_module or "modules/aws-oidc-federation"
    score_str = f"{opp.total_score:.2f}" if opp.total_score is not None else "N/A"
    tier_str = opp.priority_tier.value if opp.priority_tier else "-"

    finding_lines = (
        "\n".join(
            f"- **{f.severity.value}** `{f.finding_type.value}` in "
            f"`{f.repo_name or 'repo'}/{f.file_path or 'workflow'}`"
            for f in findings
        )
        or "- Public indicators captured; confirm workflow layout on call."
    )
    evidence_lines = (
        "\n".join(
            f"- [{ev.evidence_scope.value}] {ev.source_url}: `{ev.raw_excerpt[:140]}`"
            for ev in ev_rows[:5]
        )
        or "- (none)"
    )

    return (
        f"# Pre-Call Technical Brief — {company.name}\n\n"
        f"**Domain:** {company.canonical_domain} | "
        f"**Score:** {score_str} (Tier {tier_str})\n"
        f"**Recommended Proof Module:** `{proof_asset}`\n\n"
        f"## Observed Public Findings\n{finding_lines}\n\n"
        f"## Evidence Provenance\n{evidence_lines}\n\n"
        "## Discovery Questions\n"
        "- Which AWS deployment account and GitHub repository are highest priority?\n"
        "- Do you have an upcoming SOC 2 or enterprise vendor questionnaire deadline?\n"
    )


@router.get("/follow-ups", response_model=list[FollowUpOut])
async def list_follow_ups(
    db: Annotated[AsyncSession, Depends(get_db)],
    approval_status: ApprovalStatus | None = None,
) -> list[FollowUpOut]:
    """List scheduled Day-3/7/11 follow-ups joined with company metadata."""
    stmt = (
        select(FollowUp, Opportunity, Company)
        .join(Opportunity, FollowUp.opportunity_id == Opportunity.id)
        .join(Company, Opportunity.company_id == Company.id)
        .order_by(FollowUp.scheduled_for.asc(), FollowUp.step_number.asc())
    )
    if approval_status is not None:
        stmt = stmt.where(FollowUp.approval_status == approval_status)

    rows = (await db.execute(stmt)).all()
    return [
        FollowUpOut(
            id=fu.id,
            outreach_message_id=fu.outreach_message_id,
            opportunity_id=fu.opportunity_id,
            company_name=company.name,
            canonical_domain=company.canonical_domain,
            opportunity_status=opp.status,
            step_number=fu.step_number,
            scheduled_for=fu.scheduled_for,
            body_text=fu.body_text,
            approval_status=fu.approval_status,
            approved_by_human_at=fu.approved_by_human_at,
            sent_at=fu.sent_at,
            created_at=fu.created_at,
        )
        for fu, opp, company in rows
    ]


@router.post("/follow-ups/{follow_up_id}/approve", response_model=FollowUpOut)
async def approve_follow_up(
    follow_up_id: uuid.UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> FollowUpOut:
    """Human-approve a scheduled follow-up before outbound dispatch."""
    row = (
        await db.execute(
            select(FollowUp, Opportunity, Company)
            .join(Opportunity, FollowUp.opportunity_id == Opportunity.id)
            .join(Company, Opportunity.company_id == Company.id)
            .where(FollowUp.id == follow_up_id)
        )
    ).first()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Follow-up not found"
        )

    fu, opp, company = row
    if fu.approval_status == ApprovalStatus.SENT:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Follow-up has already been sent",
        )

    fu.approval_status = ApprovalStatus.APPROVED
    fu.approved_by_human_at = datetime.now(UTC)

    db.add(
        ActivityLog(
            entity_type="follow_up",
            entity_id=fu.id,
            actor=ActorType.HUMAN_OPERATOR,
            action="FOLLOW_UP_APPROVED",
            metadata_json={"opportunity_id": str(opp.id), "step_number": fu.step_number},
        )
    )
    await db.commit()
    await db.refresh(fu)

    return FollowUpOut(
        id=fu.id,
        outreach_message_id=fu.outreach_message_id,
        opportunity_id=fu.opportunity_id,
        company_name=company.name,
        canonical_domain=company.canonical_domain,
        opportunity_status=opp.status,
        step_number=fu.step_number,
        scheduled_for=fu.scheduled_for,
        body_text=fu.body_text,
        approval_status=fu.approval_status,
        approved_by_human_at=fu.approved_by_human_at,
        sent_at=fu.sent_at,
        created_at=fu.created_at,
    )


@router.post("/follow-ups/{follow_up_id}/send", response_model=SendFollowUpResponse)
async def send_follow_up(
    follow_up_id: uuid.UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> SendFollowUpResponse:
    """Enforce mandatory human approval DB lock before sending any follow-up."""
    exists = await db.get(FollowUp, follow_up_id)
    if exists is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Follow-up not found"
        )

    approved_fu = await db.scalar(
        select(FollowUp).where(
            FollowUp.id == follow_up_id,
            FollowUp.approval_status == ApprovalStatus.APPROVED,
            FollowUp.approved_by_human_at.is_not(None),
        )
    )
    if approved_fu is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "Mandatory human approval gate: follow-up must have "
                "approval_status='APPROVED' and approved_by_human_at IS NOT NULL."
            ),
        )

    try:
        dispatch_res = await dispatch_approved_followup(db, approved_fu)
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)
        ) from exc

    sent_at = datetime.now(UTC)
    approved_fu.approval_status = ApprovalStatus.SENT
    approved_fu.sent_at = sent_at

    db.add(
        ActivityLog(
            entity_type="follow_up",
            entity_id=approved_fu.id,
            actor=ActorType.HUMAN_OPERATOR,
            action="FOLLOW_UP_SENT",
            metadata_json={
                "opportunity_id": str(approved_fu.opportunity_id),
                "step_number": approved_fu.step_number,
                "dispatch_mode": dispatch_res.mode,
            },
        )
    )
    await db.commit()

    return SendFollowUpResponse(
        id=approved_fu.id,
        approval_status=approved_fu.approval_status,
        sent_at=sent_at,
        dispatch_mode=dispatch_res.mode,
        recipient=dispatch_res.recipient,
    )


@router.get("/partnerships", response_model=list[PartnershipOut])
async def list_partnerships(
    db: Annotated[AsyncSession, Depends(get_db)],
) -> list[PartnershipOut]:
    """List boutique partnerships ordered by referrals and status."""
    rows = (
        await db.execute(
            select(Partnership, Company)
            .join(Company, Partnership.company_id == Company.id)
            .order_by(Partnership.referrals_count.desc(), Company.name.asc())
        )
    ).all()
    return [
        PartnershipOut(
            id=p.id,
            company_id=p.company_id,
            company_name=c.name,
            canonical_domain=c.canonical_domain,
            partner_type=p.partner_type,
            wholesale_rate_usd=p.wholesale_rate_usd,
            nda_signed=p.nda_signed,
            status=p.status,
            referrals_count=p.referrals_count,
        )
        for p, c in rows
    ]


@router.post("/partnerships", response_model=PartnershipOut, status_code=status.HTTP_201_CREATED)
async def create_partnership(
    body: CreatePartnershipRequest,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> PartnershipOut:
    """Create a boutique vCISO / pentest / AWS partner relationship."""
    company: Company | None = None
    if body.company_id is not None:
        company = await db.get(Company, body.company_id)
        if company is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Company not found"
            )
    else:
        norm_domain = normalize_domain(body.canonical_domain)
        if not norm_domain:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Either company_id or valid canonical_domain is required.",
            )
        company = await db.scalar(
            select(Company).where(Company.canonical_domain == norm_domain)
        )
        if company is None:
            company = Company(
                canonical_domain=norm_domain,
                name=(body.company_name or norm_domain).strip(),
            )
            db.add(company)
            await db.flush()

    partnership = Partnership(
        company_id=company.id,
        partner_type=body.partner_type,
        wholesale_rate_usd=body.wholesale_rate_usd,
        nda_signed=body.nda_signed,
        status=body.status,
        referrals_count=body.referrals_count,
    )
    db.add(partnership)
    await db.flush()

    db.add(
        ActivityLog(
            entity_type="partnership",
            entity_id=partnership.id,
            actor=ActorType.HUMAN_OPERATOR,
            action="PARTNERSHIP_CREATED",
            metadata_json={
                "company_id": str(company.id),
                "partner_type": partnership.partner_type,
                "wholesale_rate_usd": partnership.wholesale_rate_usd,
            },
        )
    )
    await db.commit()
    await db.refresh(partnership)

    return PartnershipOut(
        id=partnership.id,
        company_id=company.id,
        company_name=company.name,
        canonical_domain=company.canonical_domain,
        partner_type=partnership.partner_type,
        wholesale_rate_usd=partnership.wholesale_rate_usd,
        nda_signed=partnership.nda_signed,
        status=partnership.status,
        referrals_count=partnership.referrals_count,
    )


@router.patch("/partnerships/{partnership_id}", response_model=PartnershipOut)
async def update_partnership(
    partnership_id: uuid.UUID,
    body: UpdatePartnershipRequest,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> PartnershipOut:
    """Update NDA status, wholesale rate, status, or referral count on a partnership."""
    row = (
        await db.execute(
            select(Partnership, Company)
            .join(Company, Partnership.company_id == Company.id)
            .where(Partnership.id == partnership_id)
        )
    ).first()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Partnership not found"
        )

    partnership, company = row
    if body.partner_type is not None:
        partnership.partner_type = body.partner_type
    if body.wholesale_rate_usd is not None:
        partnership.wholesale_rate_usd = body.wholesale_rate_usd
    if body.nda_signed is not None:
        partnership.nda_signed = body.nda_signed
    if body.status is not None:
        partnership.status = body.status
    if body.referrals_count is not None:
        partnership.referrals_count = body.referrals_count

    db.add(
        ActivityLog(
            entity_type="partnership",
            entity_id=partnership.id,
            actor=ActorType.HUMAN_OPERATOR,
            action="PARTNERSHIP_UPDATED",
            metadata_json={
                "nda_signed": partnership.nda_signed,
                "wholesale_rate_usd": partnership.wholesale_rate_usd,
                "status": partnership.status,
                "referrals_count": partnership.referrals_count,
            },
        )
    )
    await db.commit()
    await db.refresh(partnership)

    return PartnershipOut(
        id=partnership.id,
        company_id=company.id,
        company_name=company.name,
        canonical_domain=company.canonical_domain,
        partner_type=partnership.partner_type,
        wholesale_rate_usd=partnership.wholesale_rate_usd,
        nda_signed=partnership.nda_signed,
        status=partnership.status,
        referrals_count=partnership.referrals_count,
    )


@router.post(
    "/opportunities/{opportunity_id}/discovery-call",
    response_model=DiscoveryCallOut,
    status_code=status.HTTP_201_CREATED,
)
async def create_discovery_call(
    opportunity_id: uuid.UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
    brief_agent: Annotated[BriefAgent, Depends(get_brief_agent)],
    body: DiscoveryCallRequest | None = None,
) -> DiscoveryCallOut:
    """Book a discovery call, generate 1-page technical brief, and cancel follow-ups."""
    opp = await db.get(Opportunity, opportunity_id)
    if opp is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Opportunity not found"
        )
    company = await db.get(Company, opp.company_id)
    if company is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Company not found"
        )

    package_tier: PackageTier = body.package_tier if body else "founding"
    try:
        brief_res = await brief_agent.generate_brief_and_sow(
            db, opp.id, package_tier=package_tier
        )
        brief_md = brief_res.pre_call_brief_md
    except (LLMConfigurationError, OutreachGatedError):
        brief_md = await _build_deterministic_pre_call_brief(db, opp, company)

    call = DiscoveryCall(
        opportunity_id=opp.id,
        person_id=body.person_id if body else None,
        scheduled_at=(body.scheduled_at if body and body.scheduled_at else datetime.now(UTC)),
        pre_call_brief_md=brief_md,
        call_notes=body.call_notes if body else None,
        outcome=body.outcome if body else "SCHEDULED",
    )
    db.add(call)
    await db.flush()

    opp.status = OpportunityStatus.CALL_BOOKED
    await cancel_pending_follow_ups(db, opp.id, reason="status:CALL_BOOKED")

    db.add(
        ActivityLog(
            entity_type="discovery_call",
            entity_id=call.id,
            actor=ActorType.HUMAN_OPERATOR,
            action="DISCOVERY_CALL_BOOKED",
            metadata_json={"opportunity_id": str(opp.id)},
        )
    )
    await db.commit()
    await db.refresh(call)

    return DiscoveryCallOut(
        id=call.id,
        opportunity_id=call.opportunity_id,
        person_id=call.person_id,
        company_name=company.name,
        canonical_domain=company.canonical_domain,
        scheduled_at=call.scheduled_at,
        pre_call_brief_md=call.pre_call_brief_md,
        call_notes=call.call_notes,
        outcome=call.outcome,
    )


@router.post(
    "/opportunities/{opportunity_id}/proposal",
    response_model=ProposalOut,
    status_code=status.HTTP_201_CREATED,
)
async def create_proposal(
    opportunity_id: uuid.UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
    brief_agent: Annotated[BriefAgent, Depends(get_brief_agent)],
    body: ProposalRequest | None = None,
) -> ProposalOut:
    """Generate a locked-pricing SOW proposal via BriefAgent and advance status."""
    opp = await db.get(Opportunity, opportunity_id)
    if opp is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Opportunity not found"
        )
    company = await db.get(Company, opp.company_id)
    if company is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Company not found"
        )

    package_tier: PackageTier = body.package_tier if body else "founding"
    mark_sent = body.mark_sent if body else True
    proposal_status = body.status if body else "SENT"
    proof_module = opp.recommended_demo_module or "modules/aws-oidc-federation"

    try:
        brief_res = await brief_agent.generate_brief_and_sow(
            db, opp.id, package_tier=package_tier
        )
        amount_usd = float(brief_res.amount_usd)
        sow_markdown = brief_res.sow_markdown
    except (LLMConfigurationError, OutreachGatedError):
        amount_int, sow_markdown = render_locked_sow_markdown(
            company_name=company.name,
            package_tier=package_tier,
            proof_module=proof_module,
        )
        amount_usd = float(amount_int)

    proposal = Proposal(
        opportunity_id=opp.id,
        package_tier=package_tier,
        amount_usd=amount_usd,
        sow_markdown=sow_markdown,
        sent_at=datetime.now(UTC) if mark_sent else None,
        status=proposal_status,
    )
    db.add(proposal)
    await db.flush()

    opp.status = OpportunityStatus.PROPOSAL_SENT

    db.add(
        ActivityLog(
            entity_type="proposal",
            entity_id=proposal.id,
            actor=ActorType.HUMAN_OPERATOR,
            action="PROPOSAL_CREATED",
            metadata_json={
                "opportunity_id": str(opp.id),
                "package_tier": package_tier,
                "amount_usd": amount_usd,
            },
        )
    )
    await db.commit()
    await db.refresh(proposal)

    return ProposalOut(
        id=proposal.id,
        opportunity_id=proposal.opportunity_id,
        company_name=company.name,
        canonical_domain=company.canonical_domain,
        package_tier=proposal.package_tier,
        amount_usd=proposal.amount_usd,
        sow_markdown=proposal.sow_markdown,
        sent_at=proposal.sent_at,
        status=proposal.status,
    )


@router.post(
    "/opportunities/{opportunity_id}/close-won",
    response_model=CloseWonResponse,
    status_code=status.HTTP_201_CREATED,
)
async def close_won_opportunity(
    opportunity_id: uuid.UUID,
    body: CloseWonRequest,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> CloseWonResponse:
    """Atomically create Client, Project, and Outcome records and mark Opportunity WON."""
    opp = await db.get(Opportunity, opportunity_id)
    if opp is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Opportunity not found"
        )
    company = await db.get(Company, opp.company_id)
    if company is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Company not found"
        )

    proposal_id = body.proposal_id
    if proposal_id is None:
        latest_proposal = await db.scalar(
            select(Proposal).where(Proposal.opportunity_id == opp.id).limit(1)
        )
        if latest_proposal is not None:
            proposal_id = latest_proposal.id
            latest_proposal.status = "ACCEPTED"

    if body.partnership_id is not None:
        partnership = await db.get(Partnership, body.partnership_id)
        if partnership is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Partnership not found"
            )
        partnership.referrals_count += 1

    client = Client(
        company_id=company.id,
        partnership_id=body.partnership_id,
        acquired_via_channel_id=opp.channel_id,
        total_paid_usd=body.revenue_usd,
        testimonial_status=body.testimonial_status,
    )
    db.add(client)
    await db.flush()

    project = Project(
        client_id=client.id,
        proposal_id=proposal_id,
        target_repo=body.target_repo,
        pr_url=body.pr_url,
        verification_passed=body.verification_passed,
        status="COMPLETED" if body.verification_passed else "IN_PROGRESS",
    )
    db.add(project)
    await db.flush()

    outcome = Outcome(
        opportunity_id=opp.id,
        result="WON",
        revenue_usd=body.revenue_usd,
        hours_spent=body.hours_spent,
    )
    db.add(outcome)
    await db.flush()

    opp.status = OpportunityStatus.WON
    await cancel_pending_follow_ups(db, opp.id, reason="status:WON")

    db.add(
        ActivityLog(
            entity_type="opportunity",
            entity_id=opp.id,
            actor=ActorType.HUMAN_OPERATOR,
            action="OPPORTUNITY_CLOSED_WON",
            metadata_json={
                "client_id": str(client.id),
                "project_id": str(project.id),
                "outcome_id": str(outcome.id),
                "revenue_usd": body.revenue_usd,
                "hours_spent": body.hours_spent,
            },
        )
    )
    await db.commit()
    await db.refresh(client)
    await db.refresh(project)
    await db.refresh(outcome)

    return CloseWonResponse(
        opportunity_id=opp.id,
        opportunity_status=opp.status,
        client=ClientOut(
            id=client.id,
            company_id=client.company_id,
            company_name=company.name,
            canonical_domain=company.canonical_domain,
            partnership_id=client.partnership_id,
            acquired_via_channel_id=client.acquired_via_channel_id,
            total_paid_usd=client.total_paid_usd,
            testimonial_status=client.testimonial_status,
        ),
        project=ProjectOut(
            id=project.id,
            client_id=project.client_id,
            proposal_id=project.proposal_id,
            company_name=company.name,
            target_repo=project.target_repo,
            pr_url=project.pr_url,
            verification_passed=project.verification_passed,
            status=project.status,
        ),
        outcome=OutcomeOut(
            id=outcome.id,
            opportunity_id=outcome.opportunity_id,
            company_name=company.name,
            result=outcome.result,
            loss_reason=outcome.loss_reason,
            revenue_usd=outcome.revenue_usd,
            hours_spent=outcome.hours_spent,
            recorded_at=outcome.recorded_at,
        ),
    )


@router.get("/pipeline", response_model=PipelineOverviewResponse)
async def get_pipeline_overview(
    db: Annotated[AsyncSession, Depends(get_db)],
) -> PipelineOverviewResponse:
    """Return active discovery calls, proposals, delivery projects, clients, and outcomes."""
    call_rows = (
        await db.execute(
            select(DiscoveryCall, Opportunity, Company)
            .join(Opportunity, DiscoveryCall.opportunity_id == Opportunity.id)
            .join(Company, Opportunity.company_id == Company.id)
            .order_by(DiscoveryCall.scheduled_at.desc())
        )
    ).all()
    prop_rows = (
        await db.execute(
            select(Proposal, Opportunity, Company)
            .join(Opportunity, Proposal.opportunity_id == Opportunity.id)
            .join(Company, Opportunity.company_id == Company.id)
        )
    ).all()
    proj_rows = (
        await db.execute(
            select(Project, Client, Company)
            .join(Client, Project.client_id == Client.id)
            .join(Company, Client.company_id == Company.id)
        )
    ).all()
    client_rows = (
        await db.execute(
            select(Client, Company).join(Company, Client.company_id == Company.id)
        )
    ).all()
    outcome_rows = (
        await db.execute(
            select(Outcome, Opportunity, Company)
            .join(Opportunity, Outcome.opportunity_id == Opportunity.id)
            .join(Company, Opportunity.company_id == Company.id)
            .order_by(Outcome.recorded_at.desc())
        )
    ).all()

    return PipelineOverviewResponse(
        discovery_calls=[
            DiscoveryCallOut(
                id=call.id,
                opportunity_id=call.opportunity_id,
                person_id=call.person_id,
                company_name=company.name,
                canonical_domain=company.canonical_domain,
                scheduled_at=call.scheduled_at,
                pre_call_brief_md=call.pre_call_brief_md,
                call_notes=call.call_notes,
                outcome=call.outcome,
            )
            for call, _opp, company in call_rows
        ],
        proposals=[
            ProposalOut(
                id=prop.id,
                opportunity_id=prop.opportunity_id,
                company_name=company.name,
                canonical_domain=company.canonical_domain,
                package_tier=prop.package_tier,
                amount_usd=prop.amount_usd,
                sow_markdown=prop.sow_markdown,
                sent_at=prop.sent_at,
                status=prop.status,
            )
            for prop, _opp, company in prop_rows
        ],
        projects=[
            ProjectOut(
                id=proj.id,
                client_id=proj.client_id,
                proposal_id=proj.proposal_id,
                company_name=company.name,
                target_repo=proj.target_repo,
                pr_url=proj.pr_url,
                verification_passed=proj.verification_passed,
                status=proj.status,
            )
            for proj, _client, company in proj_rows
        ],
        clients=[
            ClientOut(
                id=client.id,
                company_id=client.company_id,
                company_name=company.name,
                canonical_domain=company.canonical_domain,
                partnership_id=client.partnership_id,
                acquired_via_channel_id=client.acquired_via_channel_id,
                total_paid_usd=client.total_paid_usd,
                testimonial_status=client.testimonial_status,
            )
            for client, company in client_rows
        ],
        outcomes=[
            OutcomeOut(
                id=out.id,
                opportunity_id=out.opportunity_id,
                company_name=company.name,
                result=out.result,
                loss_reason=out.loss_reason,
                revenue_usd=out.revenue_usd,
                hours_spent=out.hours_spent,
                recorded_at=out.recorded_at,
            )
            for out, _opp, company in outcome_rows
        ],
    )
