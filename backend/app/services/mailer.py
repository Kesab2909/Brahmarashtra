"""Human-gated outbound dispatch service (Resend, SMTP, or manual dispatch log)."""

import asyncio
import logging
import smtplib
from dataclasses import dataclass
from email.message import EmailMessage

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.db.models import (
    ApprovalStatus,
    Company,
    Contact,
    ContactChannel,
    FollowUp,
    Opportunity,
    OutreachMessage,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class DispatchResult:
    """Result metadata returned after outbound dispatch or manual dispatch logging."""

    mode: str
    provider_message_id: str | None = None
    recipient: str | None = None


def _send_smtp_sync(
    *,
    host: str,
    port: int,
    user: str,
    password: str,
    sender: str,
    recipient: str,
    subject: str,
    body: str,
) -> None:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = recipient
    msg["Subject"] = subject
    msg.set_content(body)

    if port == 465:
        with smtplib.SMTP_SSL(host, port, timeout=15) as server:
            if user and password:
                server.login(user, password)
            server.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=15) as server:
            server.starttls()
            if user and password:
                server.login(user, password)
            server.send_message(msg)


async def _send_via_resend(
    *,
    api_key: str,
    sender: str,
    recipient: str,
    subject: str,
    body: str,
    transport: httpx.AsyncBaseTransport | None = None,
) -> str | None:
    async with httpx.AsyncClient(transport=transport, timeout=15.0) as client:
        resp = await client.post(
            "https://api.resend.com/emails",
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            json={
                "from": sender,
                "to": [recipient],
                "subject": subject,
                "text": body,
            },
        )
        resp.raise_for_status()
        data = resp.json()
        return str(data.get("id")) if isinstance(data, dict) and data.get("id") else None


async def dispatch_approved_message(
    db: AsyncSession,
    msg: OutreachMessage,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> DispatchResult:
    """Dispatch a human-approved OutreachMessage or fail hard on guard violation."""
    if msg.approval_status != ApprovalStatus.APPROVED or msg.approved_by_human_at is None:
        raise PermissionError(
            "Hard gate violation: outreach message must be APPROVED with "
            "approved_by_human_at populated before dispatch."
        )

    opportunity = await db.get(Opportunity, msg.opportunity_id)
    if opportunity is None:
        raise PermissionError("Cannot dispatch outreach without a valid Opportunity.")

    company = await db.get(Company, opportunity.company_id)
    if (
        company is None
        or company.is_disqualified
        or company.disqualification_reason == "DO_NOT_CONTACT"
    ):
        raise PermissionError(
            "Cannot dispatch outreach to a disqualified or DO_NOT_CONTACT company."
        )

    contact: Contact | None = None
    if msg.contact_id is not None:
        contact = await db.get(Contact, msg.contact_id)

    is_email_channel = (
        contact is not None and contact.channel == ContactChannel.EMAIL
    )
    recipient = contact.contact_value if contact is not None else None
    subject = msg.subject_line or "AWS + GitHub Actions Security Hardening"

    if is_email_channel and recipient and settings.RESEND_API_KEY:
        sender = settings.RESEND_FROM_EMAIL or settings.SMTP_FROM_EMAIL or "outreach@brahmastra.dev"
        msg_id = await _send_via_resend(
            api_key=settings.RESEND_API_KEY,
            sender=sender,
            recipient=recipient,
            subject=subject,
            body=msg.body_text,
            transport=transport,
        )
        return DispatchResult(mode="RESEND", provider_message_id=msg_id, recipient=recipient)

    if is_email_channel and recipient and settings.SMTP_HOST:
        sender = settings.SMTP_FROM_EMAIL or settings.SMTP_USER or "outreach@brahmastra.dev"
        try:
            await asyncio.to_thread(
                _send_smtp_sync,
                host=settings.SMTP_HOST,
                port=settings.SMTP_PORT,
                user=settings.SMTP_USER,
                password=settings.SMTP_PASSWORD,
                sender=sender,
                recipient=recipient,
                subject=subject,
                body=msg.body_text,
            )
            return DispatchResult(mode="SMTP", recipient=recipient)
        except (OSError, TimeoutError, smtplib.SMTPException) as exc:
            logger.warning(
                "SMTP dispatch unavailable (%s:%s): %s — falling back to MANUAL_DISPATCH_LOGGED",
                settings.SMTP_HOST,
                settings.SMTP_PORT,
                exc,
            )

    return DispatchResult(
        mode="MANUAL_DISPATCH_LOGGED",
        recipient=recipient,
    )


async def dispatch_approved_followup(
    db: AsyncSession,
    followup: FollowUp,
) -> DispatchResult:
    """Dispatch a human-approved FollowUp or fail hard on guard violation."""
    if (
        followup.approval_status != ApprovalStatus.APPROVED
        or followup.approved_by_human_at is None
    ):
        raise PermissionError(
            "Hard gate violation: follow-up must be APPROVED with "
            "approved_by_human_at populated before dispatch."
        )

    opportunity = await db.get(Opportunity, followup.opportunity_id)
    if opportunity is None:
        raise PermissionError("Cannot dispatch follow-up without a valid Opportunity.")

    company = await db.get(Company, opportunity.company_id)
    if (
        company is None
        or company.is_disqualified
        or company.disqualification_reason == "DO_NOT_CONTACT"
    ):
        raise PermissionError(
            "Cannot dispatch follow-up to a disqualified or DO_NOT_CONTACT company."
        )

    parent_msg = await db.get(OutreachMessage, followup.outreach_message_id)
    recipient: str | None = None
    if parent_msg is not None and parent_msg.contact_id is not None:
        contact = await db.get(Contact, parent_msg.contact_id)
        if contact is not None:
            recipient = contact.contact_value

    return DispatchResult(
        mode="MANUAL_DISPATCH_LOGGED",
        recipient=recipient,
    )
