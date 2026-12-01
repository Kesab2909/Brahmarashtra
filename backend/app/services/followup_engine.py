"""Human-gated Day-3, Day-7, and Day-11 follow-up scheduling and cancellation."""

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import (
    ActivityLog,
    ActorType,
    ApprovalStatus,
    FollowUp,
    Opportunity,
    OpportunityStatus,
    OutreachMessage,
)

FOLLOW_UP_DAY_OFFSETS: tuple[tuple[int, int], ...] = (
    (1, 3),
    (2, 7),
    (3, 11),
)

CANCELLATION_STATUSES: frozenset[OpportunityStatus] = frozenset(
    {
        OpportunityStatus.REPLIED,
        OpportunityStatus.CALL_BOOKED,
        OpportunityStatus.WON,
        OpportunityStatus.LOST,
    }
)


def _render_followup_body(
    step_number: int,
    day_offset: int,
    company_name: str,
    subject_line: str | None,
) -> str:
    """Render concise, non-spammy follow-up drafts queued for human review."""
    topic = subject_line or "AWS + GitHub Actions security hardening"
    if step_number == 1:
        return (
            f"Hi {company_name} team — quick Day-{day_offset} bump on \"{topic}\". "
            "Happy to send over a 2-minute walkthrough of the hardened OIDC + SHA-pinning "
            "PR structure if that helps your engineering review."
        )
    if step_number == 2:
        return (
            f"Following up (Day {day_offset}) regarding {company_name}'s CI/CD hardening. "
            "If you have an upcoming security questionnaire or audit milestone, I can share "
            "our 1-page scope and positive/negative IAM verification checklist."
        )
    return (
        f"Final check-in (Day {day_offset}) on \"{topic}\" for {company_name}. "
        "No worries if priorities shifted—feel free to reply anytime if AWS OIDC "
        "or workflow hardening moves back up the queue."
    )


async def schedule_follow_ups_for_sent_outreach(
    db: AsyncSession,
    outreach_message: OutreachMessage,
    opportunity: Opportunity,
    company_name: str,
    *,
    sent_at: datetime | None = None,
) -> list[FollowUp]:
    """Create Day-3, Day-7, and Day-11 PENDING_APPROVAL follow-ups on initial send."""
    existing = (
        await db.scalars(
            select(FollowUp).where(
                FollowUp.outreach_message_id == outreach_message.id
            )
        )
    ).all()
    if existing:
        return list(existing)

    anchor = sent_at or datetime.now(UTC)
    created: list[FollowUp] = []
    for step_number, day_offset in FOLLOW_UP_DAY_OFFSETS:
        fu = FollowUp(
            outreach_message_id=outreach_message.id,
            opportunity_id=opportunity.id,
            step_number=step_number,
            scheduled_for=anchor + timedelta(days=day_offset),
            body_text=_render_followup_body(
                step_number=step_number,
                day_offset=day_offset,
                company_name=company_name,
                subject_line=outreach_message.subject_line,
            ),
            approval_status=ApprovalStatus.PENDING_APPROVAL,
            approved_by_human_at=None,
            sent_at=None,
        )
        db.add(fu)
        created.append(fu)

    await db.flush()
    db.add(
        ActivityLog(
            entity_type="opportunity",
            entity_id=opportunity.id,
            actor=ActorType.SYSTEM,
            action="FOLLOW_UPS_SCHEDULED",
            metadata_json={
                "outreach_message_id": str(outreach_message.id),
                "steps": [s for s, _ in FOLLOW_UP_DAY_OFFSETS],
            },
        )
    )
    return created


async def cancel_pending_follow_ups(
    db: AsyncSession,
    opportunity_id: uuid.UUID,
    *,
    reason: str,
) -> int:
    """Cancel all unsent pending/approved follow-ups when prospect replies or closes."""
    rows = (
        await db.scalars(
            select(FollowUp).where(
                FollowUp.opportunity_id == opportunity_id,
                FollowUp.sent_at.is_(None),
                FollowUp.approval_status.in_(
                    [ApprovalStatus.PENDING_APPROVAL, ApprovalStatus.APPROVED]
                ),
            )
        )
    ).all()

    if not rows:
        return 0

    for fu in rows:
        fu.approval_status = ApprovalStatus.REJECTED
        fu.approved_by_human_at = None

    db.add(
        ActivityLog(
            entity_type="opportunity",
            entity_id=opportunity_id,
            actor=ActorType.SYSTEM,
            action="FOLLOW_UPS_CANCELLED",
            metadata_json={
                "reason": reason,
                "cancelled_count": len(rows),
            },
        )
    )
    await db.flush()
    return len(rows)
