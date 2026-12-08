"""Deterministic raw payload ingestion, deduplication, and provenance persistence."""

import hashlib
import logging
import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.connectors.base import RawSignalPayload
from app.db.models import (
    AcquisitionChannel,
    ActivityLog,
    ActorType,
    ChannelType,
    Company,
    Contact,
    ContactChannel,
    Evidence,
    EvidenceScope,
    FindingSeverity,
    FindingType,
    Opportunity,
    OpportunityState,
    OpportunityStatus,
    Partnership,
    Person,
    PersonaType,
    Signal,
    SignalCategory,
    Source,
    TechnicalFinding,
    VerificationStatus,
)
from app.pipeline.entity_resolver import resolve_company
from app.pipeline.scorer import score_opportunity
from app.services.intent_filter import IntentClassification, classify_payload

logger = logging.getLogger(__name__)

_DIRECT_BUYER_NOISE_BYPASS_CHANNELS: frozenset[str] = frozenset(
    {
        "freelancer",
        "upwork",
        "peopleperhour",
        "contra",
        "fiverr",
        "bark",
        "clutch",
        "codeur",
        "github",
        "github_intel",
        "stackoverflow",
        "serverfault",
        "funding_intel",
        "trust_center",
        "vanta",
        "drata",
        "sprinto",
        "crt_trust",
        "compliance_partners",
    }
)

_CHANNEL_TYPE_TO_CODE: dict[ChannelType, str] = {
    ChannelType.MARKETPLACE: "MARKETPLACE",
    ChannelType.GITHUB_TECH: "GITHUB_INTEL",
    ChannelType.PARTNERSHIP: "PARTNER_DIR",
    ChannelType.LIVE_INTERCEPTION: "LIVE_DISCUSSION",
    ChannelType.HIRING_INTEL: "HIRING_ATS",
    ChannelType.COMPLIANCE_CERT: "COMPLIANCE_CT",
    ChannelType.FUNDING_INTEL: "FUNDING_INTEL",
}

_TERMINAL_STATUSES: tuple[OpportunityStatus, ...] = (
    OpportunityStatus.WON,
    OpportunityStatus.LOST,
    OpportunityStatus.DISQUALIFIED,
    OpportunityStatus.ARCHIVED,
)

_PRE_ACTIVE_SEEKER_STATES: frozenset[OpportunityState] = frozenset(
    {
        OpportunityState.ICP_MATCH,
        OpportunityState.POTENTIAL_SIGNAL,
        OpportunityState.VERIFIED_TECH_GAP,
        OpportunityState.COMMERCIAL_TRIGGER,
    }
)


@dataclass(frozen=True, slots=True)
class IngestionResult:
    """Summary returned by `ingest_payload` after deduplication and persistence."""

    duplicate: bool
    content_hash: str
    evidence_id: uuid.UUID | None
    company_id: uuid.UUID | None
    opportunity_id: uuid.UUID | None
    signal_id: uuid.UUID | None
    is_new_company: bool
    is_new_opportunity: bool
    rejected: bool = False
    reject_reason: str | None = None
    opportunity_type: str | None = None


def compute_content_hash(source_url: str, raw_excerpt: str) -> str:
    """Compute SHA-256 hex digest for canonical evidence deduplication."""
    material = f"{source_url}|{raw_excerpt.strip()}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


async def _resolve_source_and_channel(
    db: AsyncSession,
    source_name: str,
) -> tuple[uuid.UUID | None, uuid.UUID | None]:
    """Look up source_id and corresponding acquisition_channel_id by source_name."""
    source = await db.scalar(select(Source).where(Source.name == source_name))
    if source is None:
        return None, None

    channel_code = _CHANNEL_TYPE_TO_CODE.get(source.channel_type)
    if channel_code is None:
        return source.id, None

    channel_id = await db.scalar(
        select(AcquisitionChannel.id).where(AcquisitionChannel.code == channel_code)
    )
    return source.id, channel_id


def _apply_org_profile_enrichment(
    company: Company,
    org_profile: Any,
) -> None:
    """Populate or refresh Company fit fields from connector org_profile metadata."""
    if not isinstance(org_profile, dict):
        return

    incoming_stack: dict[str, Any] = {}
    if isinstance(org_profile.get("tech_stack"), dict):
        incoming_stack.update(org_profile["tech_stack"])
    if isinstance(org_profile.get("is_b2b_saas"), bool) and "is_b2b_saas" not in incoming_stack:
        incoming_stack["is_b2b_saas"] = org_profile["is_b2b_saas"]
    is_partner_refresh = bool(incoming_stack.get("partner_boutique"))

    raw_cc = org_profile.get("country_code")
    if isinstance(raw_cc, str) and (company.country_code is None or is_partner_refresh):
        code = raw_cc.strip().upper()
        if len(code) == 2 and code.isalpha():
            company.country_code = code

    raw_emp = org_profile.get("employee_count_est")
    if (
        isinstance(raw_emp, int)
        and raw_emp > 0
        and (company.employee_count_est is None or is_partner_refresh)
    ):
        company.employee_count_est = raw_emp

    if incoming_stack:
        merged_stack = dict(company.tech_stack or {})
        changed = False
        for key, value in incoming_stack.items():
            if value is not None and (
                key not in merged_stack or merged_stack[key] is None or is_partner_refresh
            ):
                if merged_stack.get(key) != value:
                    merged_stack[key] = value
                    changed = True
        if changed:
            company.tech_stack = merged_stack


def _resolve_persona_type(raw_persona: Any, role_title: str | None) -> PersonaType:
    """Parse or infer PersonaType enum value cleanly."""
    if isinstance(raw_persona, str) and raw_persona.strip():
        try:
            return PersonaType(raw_persona.strip().upper())
        except ValueError:
            pass
    role_lower = (role_title or "").lower()
    if "cto" in role_lower:
        return PersonaType.CTO
    if "founder" in role_lower or "ceo" in role_lower:
        return PersonaType.FOUNDER
    if "vp" in role_lower:
        return PersonaType.VP_ENG
    if any(kw in role_lower for kw in ("infra", "devops", "platform", "security", "sre")):
        return PersonaType.INFRA_LEAD
    return PersonaType.OTHER


async def _upsert_person_and_contacts(
    db: AsyncSession,
    *,
    company_id: uuid.UUID,
    source_id: uuid.UUID | None,
    raw_contacts: Any,
) -> None:
    """Upsert Person and Contact rows from structured_data['contacts'] idempotently."""
    if not isinstance(raw_contacts, list):
        return

    for item in raw_contacts:
        if not isinstance(item, dict):
            continue

        gh_user = (
            str(item.get("github_username")).strip()
            if item.get("github_username")
            else None
        )
        full_name = str(item.get("full_name") or gh_user or "").strip()
        if not full_name:
            continue

        role_title = str(item.get("role_title") or "").strip() or None
        linkedin_url = str(item.get("linkedin_url") or "").strip() or None
        persona = _resolve_persona_type(item.get("persona_type"), role_title)

        person: Person | None = None
        if gh_user:
            person = await db.scalar(
                select(Person).where(
                    Person.company_id == company_id,
                    Person.github_username == gh_user,
                )
            )
        if person is None:
            person = await db.scalar(
                select(Person).where(
                    Person.company_id == company_id,
                    func.lower(Person.full_name) == full_name.lower(),
                )
            )

        if person is None:
            person = Person(
                company_id=company_id,
                full_name=full_name,
                role_title=role_title,
                persona_type=persona,
                linkedin_url=linkedin_url,
                github_username=gh_user,
            )
            db.add(person)
            await db.flush()
        else:
            if person.role_title is None and role_title is not None:
                person.role_title = role_title
            if person.persona_type is None:
                person.persona_type = persona
            if person.linkedin_url is None and linkedin_url is not None:
                person.linkedin_url = linkedin_url
            if person.github_username is None and gh_user is not None:
                person.github_username = gh_user

        candidate_endpoints: list[tuple[ContactChannel, str, float, VerificationStatus]] = []
        email = str(item.get("email") or "").strip()
        if email and "@" in email:
            raw_vstatus = item.get("verification_status")
            vstatus = VerificationStatus.UNVERIFIED
            if isinstance(raw_vstatus, str):
                try:
                    vstatus = VerificationStatus(raw_vstatus.strip().upper())
                except ValueError:
                    vstatus = VerificationStatus.UNVERIFIED
            conf = 0.9 if vstatus == VerificationStatus.VERIFIED else 0.65
            candidate_endpoints.append((ContactChannel.EMAIL, email.lower(), conf, vstatus))

        if linkedin_url and "linkedin.com/" in linkedin_url.lower():
            candidate_endpoints.append(
                (ContactChannel.LINKEDIN_DM, linkedin_url, 0.8, VerificationStatus.UNVERIFIED)
            )

        if gh_user:
            candidate_endpoints.append(
                (
                    ContactChannel.GITHUB,
                    f"https://github.com/{gh_user}",
                    0.85,
                    VerificationStatus.VERIFIED,
                )
            )

        twitter = str(item.get("twitter_username") or "").strip().lstrip("@")
        if twitter:
            candidate_endpoints.append(
                (
                    ContactChannel.OTHER,
                    f"https://x.com/{twitter}",
                    0.6,
                    VerificationStatus.UNVERIFIED,
                )
            )

        for channel, value, confidence, vstatus in candidate_endpoints:
            existing_contact = await db.scalar(
                select(Contact).where(
                    Contact.channel == channel,
                    Contact.contact_value == value,
                )
            )
            if existing_contact is None:
                db.add(
                    Contact(
                        person_id=person.id,
                        channel=channel,
                        contact_value=value,
                        confidence_score=confidence,
                        verification_status=vstatus,
                        source_id=source_id,
                    )
                )
        await db.flush()


async def _upsert_partnership_from_payload(
    db: AsyncSession,
    *,
    company_id: uuid.UUID,
    payload: RawSignalPayload,
) -> None:
    """Populate `partnerships` immediately when boutique partner_dir payloads ingest."""
    if (
        payload.source_name != "partner_dir"
        and payload.evidence_scope != EvidenceScope.PARTNER_DIRECTORY
    ):
        return

    existing = await db.scalar(
        select(Partnership).where(Partnership.company_id == company_id).limit(1)
    )
    data = payload.structured_data or {}
    partner_type = str(
        data.get("partner_type") or data.get("partner_program") or "Boutique vCISO Consultancy"
    ).strip()[:128]
    raw_rate = data.get("wholesale_rate_usd")
    try:
        wholesale_rate = float(raw_rate) if raw_rate is not None else 350.0
    except (TypeError, ValueError):
        wholesale_rate = 350.0

    if existing is not None:
        existing.partner_type = partner_type or existing.partner_type
        existing.wholesale_rate_usd = max(0.0, wholesale_rate)
        await db.flush()
        return

    db.add(
        Partnership(
            company_id=company_id,
            partner_type=partner_type or "Boutique vCISO Consultancy",
            wholesale_rate_usd=max(0.0, wholesale_rate),
            nda_signed=False,
            status="PROSPECT",
            referrals_count=0,
        )
    )
    await db.flush()


async def ingest_payload(
    db: AsyncSession,
    payload: RawSignalPayload,
) -> IngestionResult:
    """Ingest a RawSignalPayload after strict noise-gate, SHA-256 dedup, and provenance."""
    content_hash = compute_content_hash(str(payload.source_url), payload.raw_excerpt)

    sdata = payload.structured_data if isinstance(payload.structured_data, dict) else {}
    src_lower = (payload.source_name or "").strip().lower()
    chan_lower = str(sdata.get("channel") or sdata.get("platform") or "").strip().lower()
    is_direct_buyer_bypass = (
        src_lower in _DIRECT_BUYER_NOISE_BYPASS_CHANNELS
        or chan_lower in _DIRECT_BUYER_NOISE_BYPASS_CHANNELS
        or payload.signal_type == "vciso_contractor_role"
        or payload.evidence_scope == EvidenceScope.PARTNER_DIRECTORY
    )

    classification = classify_payload(payload)
    if (
        classification.is_rejected
        and is_direct_buyer_bypass
        and classification.reject_reason != "raw_workflow_blob_noise"
    ):
        fallback_track = str(sdata.get("opportunity_type") or "").strip()
        if not fallback_track:
            if payload.evidence_scope == EvidenceScope.PARTNER_DIRECTORY:
                fallback_track = "PARTNER_DIRECTORY"
            elif payload.evidence_scope == EvidenceScope.JOB_POST:
                fallback_track = "job"
            else:
                fallback_track = "freelance"
        classification = IntentClassification(
            track=fallback_track,
            is_rejected=False,
            signal_reason=str(
                sdata.get("signal_reason") or payload.signal_type or "Direct Buyer Signal"
            ),
            matched_stack=classification.matched_stack,
            proof_angle=classification.proof_angle,
        )

    if classification.is_rejected:
        logger.info(
            "noise_gate_rejected source_name=%s external_id=%s signal_type=%s reason=%s",
            payload.source_name,
            payload.external_id,
            payload.signal_type,
            classification.reject_reason,
            extra={
                "source_name": payload.source_name,
                "external_id": payload.external_id,
                "signal_type": payload.signal_type,
                "reason": classification.reject_reason,
                "reject_reason": classification.reject_reason,
            },
        )
        return IngestionResult(
            duplicate=False,
            content_hash=content_hash,
            evidence_id=None,
            company_id=None,
            opportunity_id=None,
            signal_id=None,
            is_new_company=False,
            is_new_opportunity=False,
            rejected=True,
            reject_reason=classification.reject_reason,
            opportunity_type=None,
        )

    existing_evidence = await db.scalar(
        select(Evidence).where(Evidence.content_hash == content_hash)
    )
    if existing_evidence is None and payload.source_name in {
        "marketplace_imap",
        "github_issues",
        "launch_radar",
        "github_advisories",
        "hiring_ats",
        "lobsters",
        "funding_intel",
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
    }:
        existing_evidence = await db.scalar(
            select(Evidence).where(Evidence.source_url == str(payload.source_url)).limit(1)
        )
    if existing_evidence is not None:
        existing_opportunity_id: uuid.UUID | None = None
        if existing_evidence.signal_id is not None:
            existing_opportunity_id = await db.scalar(
                select(Signal.opportunity_id).where(Signal.id == existing_evidence.signal_id)
            )
        return IngestionResult(
            duplicate=True,
            content_hash=content_hash,
            evidence_id=existing_evidence.id,
            company_id=existing_evidence.company_id,
            opportunity_id=existing_opportunity_id,
            signal_id=existing_evidence.signal_id,
            is_new_company=False,
            is_new_opportunity=False,
        )

    try:
        source_id, channel_id = await _resolve_source_and_channel(db, payload.source_name)
        company, is_new_company = await resolve_company(db, payload)
        _apply_org_profile_enrichment(company, payload.structured_data.get("org_profile"))
        await _upsert_partnership_from_payload(db, company_id=company.id, payload=payload)
        await _upsert_person_and_contacts(
            db,
            company_id=company.id,
            source_id=source_id,
            raw_contacts=payload.structured_data.get("contacts"),
        )

        opportunity = await db.scalar(
            select(Opportunity)
            .where(
                Opportunity.company_id == company.id,
                Opportunity.status.not_in(_TERMINAL_STATUSES),
            )
            .order_by(Opportunity.created_at.asc())
            .limit(1)
        )
        is_new_opportunity = False
        target_state = (
            OpportunityState.ACTIVE_SEEKER
            if payload.signal_category == SignalCategory.ACTIVE_SEEKER
            else OpportunityState.POTENTIAL_SIGNAL
        )
        if opportunity is None:
            opportunity = Opportunity(
                company_id=company.id,
                channel_id=channel_id,
                state=target_state,
                status=OpportunityStatus.NEW,
                opportunity_type=classification.track,
                signal_reason=classification.signal_reason,
                dedup_key=f"company:{company.id}",
            )
            db.add(opportunity)
            await db.flush()
            is_new_opportunity = True
        else:
            if (
                payload.signal_category == SignalCategory.ACTIVE_SEEKER
                and opportunity.state in _PRE_ACTIVE_SEEKER_STATES
            ):
                opportunity.state = OpportunityState.ACTIVE_SEEKER
            if classification.track == "freelance" or opportunity.opportunity_type == "job":
                opportunity.opportunity_type = classification.track
            if classification.signal_reason and (
                not opportunity.signal_reason or classification.track == "freelance"
            ):
                opportunity.signal_reason = classification.signal_reason

        signal = Signal(
            opportunity_id=opportunity.id,
            company_id=company.id,
            source_id=source_id,
            signal_type=payload.signal_type,
            signal_category=payload.signal_category,
            detected_at=payload.captured_at,
        )
        db.add(signal)
        await db.flush()

        evidence = Evidence(
            signal_id=signal.id,
            company_id=company.id,
            source_id=source_id,
            source_url=str(payload.source_url),
            evidence_scope=payload.evidence_scope,
            raw_excerpt=payload.raw_excerpt,
            structured_data=payload.structured_data,
            content_hash=content_hash,
            captured_at=payload.captured_at,
        )
        db.add(evidence)
        await db.flush()

        findings_raw = payload.structured_data.get("findings")
        has_findings = isinstance(findings_raw, list) and len(findings_raw) > 0
        if has_findings:
            default_repo = payload.structured_data.get("repo_name") or payload.structured_data.get(
                "repo"
            )
            default_file = payload.structured_data.get("file_path")
            for item in findings_raw:
                if hasattr(item, "finding_type"):
                    ftype = FindingType(item.finding_type)
                    sev = FindingSeverity(item.severity)
                    repo_name = getattr(item, "repo_name", None) or default_repo
                    file_path = getattr(item, "file_path", None) or default_file
                    remediation = getattr(item, "remediation_summary", None)
                elif isinstance(item, dict):
                    ftype = FindingType(item["finding_type"])
                    sev = FindingSeverity(item["severity"])
                    repo_name = item.get("repo_name") or default_repo
                    file_path = item.get("file_path") or default_file
                    remediation = item.get("remediation_summary")
                else:
                    continue

                db.add(
                    TechnicalFinding(
                        evidence_id=evidence.id,
                        company_id=company.id,
                        repo_name=repo_name,
                        file_path=file_path,
                        finding_type=ftype,
                        severity=sev,
                        remediation_summary=remediation,
                    )
                )
            await db.flush()

        activity = ActivityLog(
            entity_type="opportunity",
            entity_id=opportunity.id,
            actor=ActorType.SYSTEM,
            action="signal_ingested",
            metadata_json={
                "source_name": payload.source_name,
                "external_id": payload.external_id,
                "company_id": str(company.id),
                "signal_id": str(signal.id),
                "evidence_id": str(evidence.id),
                "content_hash": content_hash,
                "is_new_company": is_new_company,
                "is_new_opportunity": is_new_opportunity,
            },
        )
        db.add(activity)
        await db.commit()

        if (
            has_findings
            or bool(payload.structured_data.get("ghsa_correlation"))
            or payload.source_name
            in {"partner_dir", "github_intel", "github_issues", "launch_radar", "marketplace_imap"}
            or (not is_new_opportunity and opportunity.total_score is not None)
        ):
            await score_opportunity(db, opportunity.id)
    except Exception:
        await db.rollback()
        raise

    return IngestionResult(
        duplicate=False,
        content_hash=content_hash,
        evidence_id=evidence.id,
        company_id=company.id,
        opportunity_id=opportunity.id,
        signal_id=signal.id,
        is_new_company=is_new_company,
        is_new_opportunity=is_new_opportunity,
        rejected=False,
        reject_reason=None,
        opportunity_type=opportunity.opportunity_type,
    )
