"""Authenticated REST endpoints for Outreach Approval Workspace & human send gate."""

import uuid
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require_operator
from app.api.opportunities import CompanySummaryOut, EvidenceOut, OutreachMessageOut
from app.db.models import (
    ActivityLog,
    ActorType,
    ApprovalStatus,
    Company,
    Evidence,
    Opportunity,
    OpportunityStatus,
    OutreachMessage,
    TechnicalFinding,
)
from app.db.session import get_db
from app.pipeline.grounding_validator import validate_outreach_draft
from app.services.followup_engine import schedule_follow_ups_for_sent_outreach
from app.services.mailer import dispatch_approved_message

router = APIRouter(
    prefix="/outreach",
    tags=["outreach"],
    dependencies=[Depends(require_operator)],
)


class OutreachQueueItemOut(BaseModel):
    """Queue item joined with company and evidence provenance for the Operator UI."""

    message: OutreachMessageOut
    opportunity_id: uuid.UUID
    opportunity_total_score: float | None
    opportunity_priority_tier: str | None
    company: CompanySummaryOut
    evidence: list[EvidenceOut]


class UpdateOutreachDraftRequest(BaseModel):
    """Operator edit payload for outreach subject/body."""

    subject_line: str | None = None
    body_text: str | None = None


class SendOutreachResponse(BaseModel):
    """Dispatch confirmation returned after passing the human approval gate."""

    id: uuid.UUID
    approval_status: ApprovalStatus
    sent_at: datetime
    opportunity_status: OpportunityStatus
    dispatch_mode: str
    recipient: str | None = None


def _to_outreach_out(msg: OutreachMessage) -> OutreachMessageOut:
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


@router.get("/queue", response_model=list[OutreachQueueItemOut])
async def list_outreach_queue(
    db: Annotated[AsyncSession, Depends(get_db)],
) -> list[OutreachQueueItemOut]:
    """List PENDING_APPROVAL and APPROVED outreach drafts with company & evidence."""
    rows = (
        await db.execute(
            select(OutreachMessage, Opportunity, Company)
            .join(Opportunity, OutreachMessage.opportunity_id == Opportunity.id)
            .join(Company, Opportunity.company_id == Company.id)
            .where(
                OutreachMessage.approval_status.in_(
                    [ApprovalStatus.PENDING_APPROVAL, ApprovalStatus.APPROVED]
                )
            )
            .order_by(OutreachMessage.created_at.desc(), OutreachMessage.candidate_rank.asc())
        )
    ).all()

    company_ids = list({company.id for _, _, company in rows})
    evidence_by_company: dict[uuid.UUID, list[EvidenceOut]] = {}
    if company_ids:
        ev_rows = (
            await db.scalars(
                select(Evidence)
                .where(Evidence.company_id.in_(company_ids))
                .order_by(Evidence.captured_at.desc())
            )
        ).all()
        for ev in ev_rows:
            if ev.company_id is not None:
                evidence_by_company.setdefault(ev.company_id, []).append(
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
                )

    return [
        OutreachQueueItemOut(
            message=_to_outreach_out(msg),
            opportunity_id=opp.id,
            opportunity_total_score=opp.total_score,
            opportunity_priority_tier=(
                opp.priority_tier.value if opp.priority_tier else None
            ),
            company=CompanySummaryOut(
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
            ),
            evidence=evidence_by_company.get(company.id, []),
        )
        for msg, opp, company in rows
    ]


@router.patch("/{message_id}", response_model=OutreachMessageOut)
async def edit_outreach_draft(
    message_id: uuid.UUID,
    body: UpdateOutreachDraftRequest,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> OutreachMessageOut:
    """Edit outreach subject/body and enforce deterministic grounding validator."""
    msg = await db.get(OutreachMessage, message_id)
    if msg is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Outreach message not found",
        )
    if msg.approval_status == ApprovalStatus.SENT:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot edit an already sent outreach message",
        )

    opp = await db.get(Opportunity, msg.opportunity_id)
    company = await db.get(Company, opp.company_id) if opp else None
    if opp is None or company is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Associated company or opportunity not found",
        )

    evidence_rows = (
        await db.scalars(select(Evidence).where(Evidence.company_id == company.id))
    ).all()
    findings = (
        await db.scalars(
            select(TechnicalFinding).where(TechnicalFinding.company_id == company.id)
        )
    ).all()

    new_subject = body.subject_line if body.subject_line is not None else msg.subject_line
    new_body = body.body_text if body.body_text is not None else msg.body_text

    candidate_view = SimpleNamespace(
        subject_line=new_subject,
        body_text=new_body,
        grounded_evidence_ids=list(msg.grounded_evidence_ids or []),
    )
    check = validate_outreach_draft(candidate_view, company, evidence_rows, findings)
    if not check.passed:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={
                "message": "Edited outreach draft failed deterministic grounding gate",
                "reasons": check.failure_reasons,
            },
        )

    msg.subject_line = new_subject
    msg.body_text = new_body
    msg.grounding_verified = True
    if msg.approval_status == ApprovalStatus.APPROVED:
        msg.approval_status = ApprovalStatus.PENDING_APPROVAL
        msg.approved_by_human_at = None

    db.add(
        ActivityLog(
            entity_type="outreach_message",
            entity_id=msg.id,
            actor=ActorType.HUMAN_OPERATOR,
            action="OUTREACH_EDITED",
            metadata_json={"opportunity_id": str(opp.id)},
        )
    )
    await db.commit()
    await db.refresh(msg)
    return _to_outreach_out(msg)


@router.post("/{message_id}/approve", response_model=OutreachMessageOut)
async def approve_outreach_draft(
    message_id: uuid.UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> OutreachMessageOut:
    """Mark an outreach draft as human-approved with timestamp and audit log."""
    msg = await db.get(OutreachMessage, message_id)
    if msg is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Outreach message not found",
        )
    if msg.approval_status == ApprovalStatus.SENT:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Outreach message has already been sent",
        )

    msg.approval_status = ApprovalStatus.APPROVED
    msg.approved_by_human_at = datetime.now(UTC)

    db.add(
        ActivityLog(
            entity_type="outreach_message",
            entity_id=msg.id,
            actor=ActorType.HUMAN_OPERATOR,
            action="OUTREACH_APPROVED",
            metadata_json={"opportunity_id": str(msg.opportunity_id)},
        )
    )
    await db.commit()
    await db.refresh(msg)
    return _to_outreach_out(msg)


@router.post("/{message_id}/reject", response_model=OutreachMessageOut)
async def reject_outreach_draft(
    message_id: uuid.UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> OutreachMessageOut:
    """Reject an outreach draft and record operator audit log."""
    msg = await db.get(OutreachMessage, message_id)
    if msg is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Outreach message not found",
        )
    if msg.approval_status == ApprovalStatus.SENT:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot reject an already sent outreach message",
        )

    msg.approval_status = ApprovalStatus.REJECTED
    msg.approved_by_human_at = None

    db.add(
        ActivityLog(
            entity_type="outreach_message",
            entity_id=msg.id,
            actor=ActorType.HUMAN_OPERATOR,
            action="OUTREACH_REJECTED",
            metadata_json={"opportunity_id": str(msg.opportunity_id)},
        )
    )
    await db.commit()
    await db.refresh(msg)
    return _to_outreach_out(msg)


@router.post("/{message_id}/send", response_model=SendOutreachResponse)
async def send_approved_outreach(
    message_id: uuid.UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> SendOutreachResponse:
    """Enforce mandatory human approval DB lock before outbound dispatch."""
    exists = await db.get(OutreachMessage, message_id)
    if exists is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Outreach message not found",
        )

    approved_msg = await db.scalar(
        select(OutreachMessage).where(
            OutreachMessage.id == message_id,
            OutreachMessage.approval_status == ApprovalStatus.APPROVED,
            OutreachMessage.approved_by_human_at.is_not(None),
        )
    )
    if approved_msg is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "Mandatory human approval gate: message must have "
                "approval_status='APPROVED' and approved_by_human_at IS NOT NULL."
            ),
        )

    try:
        dispatch_res = await dispatch_approved_message(db, approved_msg)
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc

    sent_at = datetime.now(UTC)
    approved_msg.approval_status = ApprovalStatus.SENT
    approved_msg.sent_at = sent_at

    opp = await db.get(Opportunity, approved_msg.opportunity_id)
    if opp is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Associated opportunity not found",
        )
    opp.status = OpportunityStatus.OUTREACH_SENT
    company = await db.get(Company, opp.company_id)
    company_name = company.name if company else "your team"

    await schedule_follow_ups_for_sent_outreach(
        db,
        approved_msg,
        opp,
        company_name,
        sent_at=sent_at,
    )

    metadata: dict[str, Any] = {
        "opportunity_id": str(opp.id),
        "dispatch_mode": dispatch_res.mode,
        "recipient": dispatch_res.recipient,
        "provider_message_id": dispatch_res.provider_message_id,
    }
    db.add(
        ActivityLog(
            entity_type="outreach_message",
            entity_id=approved_msg.id,
            actor=ActorType.HUMAN_OPERATOR,
            action="OUTREACH_SENT",
            metadata_json=metadata,
        )
    )
    await db.commit()

    return SendOutreachResponse(
        id=approved_msg.id,
        approval_status=approved_msg.approval_status,
        sent_at=sent_at,
        opportunity_status=opp.status,
        dispatch_mode=dispatch_res.mode,
        recipient=dispatch_res.recipient,
    )


class GenerateSowRequest(BaseModel):
    opportunity_id: uuid.UUID
    package_tier: str | None = None
    proof_module: str | None = None


class SowOut(BaseModel):
    opportunity_id: uuid.UUID
    company_id: uuid.UUID
    company_name: str
    canonical_domain: str | None
    is_partner: bool
    package_tier: str
    amount_usd: int
    proof_module: str
    sow_markdown: str


@router.post("/sow", response_model=SowOut)
async def generate_outreach_sow(
    payload: GenerateSowRequest,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> SowOut:
    """Generate a deterministic, locked-pricing 1-page SOW for an opportunity."""
    from fastapi import HTTPException, status

    from app.ai.brief_agent import PRICING_CATALOG, render_locked_sow_markdown
    from app.db.models import Signal, SignalCategory

    opp = await db.get(Opportunity, payload.opportunity_id)
    if opp is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Opportunity not found.",
        )

    company = await db.get(Company, opp.company_id)
    if company is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Company not found.",
        )

    signals = list(
        (await db.scalars(select(Signal).where(Signal.company_id == company.id))).all()
    )
    evidence_rows = list(
        (
            await db.scalars(
                select(Evidence)
                .where(Evidence.company_id == company.id)
                .order_by(Evidence.captured_at.desc())
            )
        ).all()
    )

    is_partner = any(sig.signal_category == SignalCategory.PARTNERSHIP for sig in signals)
    resolved_tier = payload.package_tier or ("partner_wholesale" if is_partner else "founding")
    if resolved_tier not in PRICING_CATALOG:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                f"Invalid package_tier '{resolved_tier}'. "
                f"Allowed: {', '.join(PRICING_CATALOG)}."
            ),
        )

    proof_module = (
        payload.proof_module
        or opp.recommended_demo_module
        or "modules/aws-oidc-federation"
    )

    highlights: list[str] = []
    for ev in evidence_rows:
        sdata = ev.structured_data or {}
        if isinstance(sdata, dict):
            for key in (
                "ghsa_id",
                "cve_id",
                "migration_trigger",
                "partner_type",
                "repo_name",
                "workflow_path",
            ):
                val = sdata.get(key)
                if val:
                    item = f"{key}: {val}"
                    if item not in highlights:
                        highlights.append(item)
        if ev.raw_excerpt and len(highlights) < 5:
            snippet = " ".join(ev.raw_excerpt.split())[:140]
            if snippet and snippet not in highlights:
                highlights.append(snippet)

    amount_usd, sow_markdown = render_locked_sow_markdown(
        company_name=company.name,
        package_tier=resolved_tier,  # type: ignore[arg-type]
        proof_module=proof_module,
        canonical_domain=company.canonical_domain,
        evidence_highlights=highlights,
    )

    db.add(
        ActivityLog(
            entity_type="opportunity",
            entity_id=opp.id,
            actor=ActorType.HUMAN_OPERATOR,
            action="SOW_GENERATED",
            metadata_json={
                "package_tier": resolved_tier,
                "amount_usd": amount_usd,
                "is_partner": is_partner,
            },
        )
    )
    await db.commit()

    return SowOut(
        opportunity_id=opp.id,
        company_id=company.id,
        company_name=company.name,
        canonical_domain=company.canonical_domain,
        is_partner=is_partner,
        package_tier=resolved_tier,
        amount_usd=amount_usd,
        proof_module=proof_module,
        sow_markdown=sow_markdown,
    )
