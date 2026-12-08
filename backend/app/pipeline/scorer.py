"""Deterministic 6-dimension prospect qualification and priority scoring engine."""

import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import (
    ActivityLog,
    ActorType,
    Company,
    Contact,
    ContactChannel,
    Evidence,
    EvidenceScope,
    FindingType,
    Opportunity,
    OpportunityState,
    OpportunityStatus,
    Person,
    PersonaType,
    PriorityTier,
    ScoringHistory,
    Signal,
    SignalCategory,
    TechnicalFinding,
    VerificationStatus,
)

TARGET_COUNTRIES: frozenset[str] = frozenset(
    {
        "US",
        "UK",
        "GB",
        "CA",
        "AU",
        "EU",
        "AT",
        "BE",
        "BG",
        "HR",
        "CY",
        "CZ",
        "DK",
        "EE",
        "FI",
        "FR",
        "DE",
        "GR",
        "EL",
        "HU",
        "IE",
        "IT",
        "LV",
        "LT",
        "LU",
        "MT",
        "NL",
        "PL",
        "PT",
        "RO",
        "SK",
        "SI",
        "ES",
        "SE",
    }
)

_DECISION_MAKER_PERSONAS: frozenset[PersonaType] = frozenset(
    {PersonaType.CTO, PersonaType.FOUNDER, PersonaType.VP_ENG}
)

_TECH_WEIGHTS: dict[FindingType, float] = {
    FindingType.STATIC_AWS_CREDENTIALS: 45.0,
    FindingType.PULL_REQUEST_TARGET_EXPOSURE: 35.0,
    FindingType.PERMISSIONS_WRITE_ALL: 25.0,
    FindingType.UNPINNED_ACTION: 20.0,
}


@dataclass(frozen=True, slots=True)
class ScoreBreakdown:
    """Complete deterministic scoring output for an opportunity."""

    fit_score: float
    tech_score: float
    intent_score: float
    urgency_score: float
    contact_score: float
    stacking_bonus: float
    total_score: float
    priority_tier: PriorityTier
    is_disqualified: bool
    disqualification_reason: str | None
    recommended_demo_module: str
    score_explanation: str


def check_disqualification(
    employee_count_est: int | None,
    internal_appsec_count: int = 0,
    already_disqualified: bool = False,
    existing_reason: str | None = None,
) -> tuple[bool, str | None]:
    """Evaluate hard disqualifiers from Blueprint Part 5.1."""
    exceeds_headcount = employee_count_est is not None and employee_count_est > 250
    has_internal_appsec = internal_appsec_count >= 3

    if exceeds_headcount and has_internal_appsec:
        return True, "EXCEEDS_HEADCOUNT_AND_HAS_INTERNAL_APPSEC"
    if exceeds_headcount:
        return True, "EXCEEDS_HEADCOUNT"
    if has_internal_appsec:
        return True, "HAS_INTERNAL_APPSEC"
    if already_disqualified:
        return True, existing_reason or "DISQUALIFIED"
    return False, None


def compute_fit_score(
    employee_count_est: int | None,
    country_code: str | None,
    tech_stack: dict | None,
    already_disqualified: bool = False,
    existing_reason: str | None = None,
) -> tuple[float, bool, str | None]:
    """Compute S_fit (0-100) and hard-disqualification state."""
    stack = tech_stack or {}
    internal_appsec = int(stack.get("internal_appsec_count") or 0)
    disqualified, reason = check_disqualification(
        employee_count_est=employee_count_est,
        internal_appsec_count=internal_appsec,
        already_disqualified=already_disqualified,
        existing_reason=existing_reason,
    )
    if disqualified:
        return 0.0, True, reason

    score = 0.0
    is_boutique_partner = bool(stack.get("partner_boutique"))
    if employee_count_est is not None and (
        8 <= employee_count_est <= 100
        or (is_boutique_partner and 1 <= employee_count_est <= 25)
    ):
        score += 35.0

    if country_code and country_code.strip().upper() in TARGET_COUNTRIES:
        score += 25.0

    business_model = str(stack.get("business_model", "")).strip().lower()
    if stack.get("is_b2b_saas") is True or business_model in {
        "b2b_saas",
        "cloud_software",
        "saas",
    }:
        score += 20.0

    raw_tools = {str(item).strip().lower() for item in stack.get("tools", [])}
    has_aws = bool(stack.get("aws")) or "aws" in raw_tools
    has_github = (
        bool(stack.get("github"))
        or "github" in raw_tools
        or "github_actions" in raw_tools
    )
    has_terraform = bool(stack.get("terraform")) or "terraform" in raw_tools
    if has_aws and has_github and has_terraform:
        score += 20.0

    return min(100.0, score), False, None


def compute_tech_score(
    finding_types: Iterable[FindingType],
    public_repo_only: bool = False,
) -> float:
    """Compute S_tech (0-100) with 0.75 multiplier when observed only in public repos."""
    unique_types = set(finding_types)
    if not unique_types:
        return 0.0

    raw_score = 0.0
    for ftype in unique_types:
        raw_score += _TECH_WEIGHTS.get(ftype, 0.0)

    if (
        FindingType.MISSING_IAC_SCANNER in unique_types
        or FindingType.TERRAFORM_MISCONFIGURATION in unique_types
    ):
        raw_score += 20.0

    capped = min(100.0, raw_score)
    if public_repo_only:
        return round(capped * 0.75, 2)
    return round(capped, 2)


def compute_intent_score(
    has_active_marketplace_or_issue: bool = False,
    has_partner_queued_client: bool = False,
    has_open_devops_security_req: bool = False,
    has_active_soc2_trust_center: bool = False,
) -> float:
    """Compute S_intent (0-100) from commercial and demand signals."""
    score = 0.0
    if has_active_marketplace_or_issue:
        score += 60.0
    if has_partner_queued_client:
        score += 55.0
    if has_open_devops_security_req:
        score += 35.0
    if has_active_soc2_trust_center:
        score += 30.0
    return min(100.0, score)


def compute_urgency_score(
    marketplace_post_under_24h: bool = False,
    job_req_open_over_21d: bool = False,
    trust_cert_under_30d: bool = False,
    cve_affecting_workflow: bool = False,
) -> float:
    """Compute S_urgency (0-100) from time-sensitive trigger conditions."""
    score = 0.0
    if marketplace_post_under_24h:
        score += 50.0
    if job_req_open_over_21d:
        score += 35.0
    if trust_cert_under_30d:
        score += 35.0
    if cve_affecting_workflow:
        score += 45.0
    return min(100.0, score)


def compute_contact_score(
    has_direct_marketplace_channel: bool = False,
    has_verified_decision_maker_email: bool = False,
    has_active_social_dm: bool = False,
    has_unverified_pattern_email: bool = False,
) -> float:
    """Compute S_contact (0-100) from reachable contact endpoints."""
    score = 0.0
    if has_direct_marketplace_channel:
        score += 50.0
    if has_verified_decision_maker_email:
        score += 40.0
    if has_active_social_dm:
        score += 25.0
    if has_unverified_pattern_email:
        score += 10.0
    return min(100.0, score)


def compute_stacking_bonus(signal_categories: Iterable[SignalCategory]) -> float:
    """Award +10 stacking bonus when >= 2 distinct SignalCategory values corroborate."""
    return 10.0 if len(set(signal_categories)) >= 2 else 0.0


def classify_priority_tier(
    total_score: float,
    is_disqualified: bool = False,
) -> PriorityTier:
    """Map composite score and disqualification flag to PriorityTier."""
    if is_disqualified or total_score < 30.0:
        return PriorityTier.REJECTED
    if total_score >= 72.0:
        return PriorityTier.A
    if total_score >= 52.0:
        return PriorityTier.B
    return PriorityTier.C


def recommend_demo_module(
    finding_types: Iterable[FindingType],
    signal_categories: Iterable[SignalCategory] = (),
) -> str:
    """Select flagship proof asset from Blueprint Part 8 based on primary evidence."""
    findings = set(finding_types)
    categories = set(signal_categories)

    if (
        FindingType.STATIC_AWS_CREDENTIALS in findings
        or FindingType.OIDC_MISCONFIGURATION in findings
    ):
        return "modules/aws-oidc-federation"
    if findings & {
        FindingType.PULL_REQUEST_TARGET_EXPOSURE,
        FindingType.PERMISSIONS_WRITE_ALL,
        FindingType.UNPINNED_ACTION,
    }:
        return ".github/workflows/hardened-deploy.yml"
    if findings & {
        FindingType.MISSING_IAC_SCANNER,
        FindingType.TERRAFORM_MISCONFIGURATION,
    }:
        return "modules/terraform-security-gates"
    if categories & {SignalCategory.PARTNERSHIP, SignalCategory.COMPLIANCE}:
        return "docs/remediation-evidence-pack"
    return "docs/remediation-evidence-pack"


def score_from_subscores(
    fit_score: float,
    tech_score: float,
    intent_score: float,
    urgency_score: float,
    contact_score: float,
    stacking_bonus: float = 0.0,
    is_disqualified: bool = False,
    disqualification_reason: str | None = None,
    finding_types: Iterable[FindingType] = (),
    signal_categories: Iterable[SignalCategory] = (),
) -> ScoreBreakdown:
    """Compute composite score, tier, demo module, and explanation from sub-scores."""
    demo_module = recommend_demo_module(finding_types, signal_categories)

    if is_disqualified:
        explanation = (
            f"REJECTED ({disqualification_reason or 'DISQUALIFIED'}): "
            "S_fit=0.0 -> S_total=0.0."
        )
        return ScoreBreakdown(
            fit_score=0.0,
            tech_score=tech_score,
            intent_score=intent_score,
            urgency_score=urgency_score,
            contact_score=contact_score,
            stacking_bonus=0.0,
            total_score=0.0,
            priority_tier=PriorityTier.REJECTED,
            is_disqualified=True,
            disqualification_reason=disqualification_reason or "DISQUALIFIED",
            recommended_demo_module=demo_module,
            score_explanation=explanation,
        )

    weighted = (
        (0.20 * fit_score)
        + (0.25 * tech_score)
        + (0.25 * intent_score)
        + (0.15 * urgency_score)
        + (0.15 * contact_score)
        + stacking_bonus
    )
    total_score = min(100.0, round(weighted, 2))
    tier = classify_priority_tier(total_score, is_disqualified=False)

    explanation = (
        f"Tier {tier.value} (total={total_score:.2f}): "
        f"S_fit={fit_score:.1f}, S_tech={tech_score:.1f}, "
        f"S_intent={intent_score:.1f}, S_urgency={urgency_score:.1f}, "
        f"S_contact={contact_score:.1f}, B_stack=+{stacking_bonus:.1f}; "
        f"demo={demo_module}."
    )
    return ScoreBreakdown(
        fit_score=fit_score,
        tech_score=tech_score,
        intent_score=intent_score,
        urgency_score=urgency_score,
        contact_score=contact_score,
        stacking_bonus=stacking_bonus,
        total_score=total_score,
        priority_tier=tier,
        is_disqualified=False,
        disqualification_reason=None,
        recommended_demo_module=demo_module,
        score_explanation=explanation,
    )


def _derive_intent_and_urgency(
    signals: list[Signal],
    evidences: list[Evidence],
    reference_time: datetime,
) -> tuple[float, float]:
    """Derive S_intent and S_urgency from Signal and Evidence records."""
    has_active_marketplace_or_issue = False
    has_partner_queued_client = False
    has_open_devops_security_req = False
    has_active_soc2_trust_center = False

    marketplace_post_under_24h = False
    job_req_open_over_21d = False
    trust_cert_under_30d = False
    cve_affecting_workflow = False

    evidence_by_signal: dict[uuid.UUID, list[Evidence]] = {}
    for ev in evidences:
        if ev.signal_id is not None:
            evidence_by_signal.setdefault(ev.signal_id, []).append(ev)

    for sig in signals:
        sig_type = sig.signal_type.lower()
        sig_evs = evidence_by_signal.get(sig.id, [])
        age_seconds = (reference_time - sig.detected_at).total_seconds()

        if sig.signal_category == SignalCategory.ACTIVE_DEMAND or sig_type in {
            "marketplace_job_post",
            "live_issue_request",
            "launch_migration_signal",
            "live_slack_request",
            "active_seeker",
        }:
            has_active_marketplace_or_issue = True
            for ev in sig_evs:
                post_hours = ev.structured_data.get("post_age_hours")
                if (isinstance(post_hours, (int, float)) and post_hours < 24) or (
                    "marketplace" in sig_type and 0 <= age_seconds < 86400
                ):
                    marketplace_post_under_24h = True
            if not sig_evs and "marketplace" in sig_type and 0 <= age_seconds < 86400:
                marketplace_post_under_24h = True

        if sig.signal_category == SignalCategory.PARTNERSHIP:
            if sig_type in {"partner_queued_client", "vciso_partner_lead"} or any(
                ev.structured_data.get("queued_client") for ev in sig_evs
            ):
                has_partner_queued_client = True

        if sig.signal_category == SignalCategory.HIRING or sig_type in {
            "open_devops_role",
            "open_security_role",
            "open_devops_security_role",
        }:
            has_open_devops_security_req = True
            for ev in sig_evs:
                open_days = ev.structured_data.get("days_open")
                if open_days is None:
                    open_days = ev.structured_data.get("open_days")
                if isinstance(open_days, (int, float)) and open_days > 21:
                    job_req_open_over_21d = True

        if sig.signal_category == SignalCategory.COMPLIANCE or sig_type in {
            "trust_center_cert_issued",
            "new_trust_subdomain_cert",
            "active_soc2_trust_center",
            "soc2_trust_center",
        }:
            has_active_soc2_trust_center = True
            for ev in sig_evs:
                cert_days = ev.structured_data.get("cert_age_days")
                if isinstance(cert_days, (int, float)) and cert_days < 30:
                    trust_cert_under_30d = True
            if (
                ("trust_center_cert" in sig_type or "trust_subdomain_cert" in sig_type)
                and 0 <= age_seconds < 30 * 86400
            ):
                trust_cert_under_30d = True

        if "cve" in sig_type or "advisory" in sig_type or any(
            ev.structured_data.get("affects_workflow_cve") for ev in sig_evs
        ):
            cve_affecting_workflow = True

    s_intent = compute_intent_score(
        has_active_marketplace_or_issue=has_active_marketplace_or_issue,
        has_partner_queued_client=has_partner_queued_client,
        has_open_devops_security_req=has_open_devops_security_req,
        has_active_soc2_trust_center=has_active_soc2_trust_center,
    )
    s_urgency = compute_urgency_score(
        marketplace_post_under_24h=marketplace_post_under_24h,
        job_req_open_over_21d=job_req_open_over_21d,
        trust_cert_under_30d=trust_cert_under_30d,
        cve_affecting_workflow=cve_affecting_workflow,
    )
    return s_intent, s_urgency


def _derive_contact_score(
    contacts: list[Contact],
    people_by_id: dict[uuid.UUID, Person],
) -> tuple[float, bool]:
    """Derive S_contact and whether a verified decision-maker contact exists."""
    has_direct_marketplace = False
    has_verified_dm_email = False
    has_active_social_dm = False
    has_unverified_pattern_email = False

    for contact in contacts:
        person = people_by_id.get(contact.person_id)
        is_dm = person is not None and person.persona_type in _DECISION_MAKER_PERSONAS

        if contact.channel == ContactChannel.MARKETPLACE:
            has_direct_marketplace = True
        elif contact.channel == ContactChannel.EMAIL:
            if contact.verification_status == VerificationStatus.VERIFIED and is_dm:
                has_verified_dm_email = True
            elif contact.verification_status in {
                VerificationStatus.UNVERIFIED,
                VerificationStatus.PATTERN_MATCH,
                VerificationStatus.MX_VERIFIED,
            }:
                has_unverified_pattern_email = True
        elif contact.channel in {ContactChannel.LINKEDIN_DM, ContactChannel.SLACK_DM}:
            has_active_social_dm = True

    score = compute_contact_score(
        has_direct_marketplace_channel=has_direct_marketplace,
        has_verified_decision_maker_email=has_verified_dm_email,
        has_active_social_dm=has_active_social_dm,
        has_unverified_pattern_email=has_unverified_pattern_email,
    )
    reachable = has_direct_marketplace or has_verified_dm_email or has_active_social_dm
    return score, reachable


def _resolve_opportunity_state(
    breakdown: ScoreBreakdown,
    signals: list[Signal],
    findings: list[TechnicalFinding],
    has_reachable_dm: bool,
) -> OpportunityState:
    """Map score breakdown and evidence signals to Blueprint Part 2.1 state."""
    categories = {sig.signal_category for sig in signals}
    if breakdown.total_score >= 65.0 and has_reachable_dm and not breakdown.is_disqualified:
        return OpportunityState.QUALIFIED_OPPORTUNITY
    if has_reachable_dm:
        return OpportunityState.REACHABLE_DECISION_MAKER
    if SignalCategory.ACTIVE_DEMAND in categories or SignalCategory.PARTNERSHIP in categories:
        return OpportunityState.ACTIVE_SEEKER
    if categories & {
        SignalCategory.COMMERCIAL_TRIGGER,
        SignalCategory.COMPLIANCE,
        SignalCategory.HIRING,
    }:
        return OpportunityState.COMMERCIAL_TRIGGER
    if findings:
        return OpportunityState.VERIFIED_TECH_GAP
    if signals:
        return OpportunityState.POTENTIAL_SIGNAL
    return OpportunityState.ICP_MATCH


async def score_opportunity(
    db: AsyncSession,
    opportunity_id: uuid.UUID,
    reference_time: datetime | None = None,
) -> ScoreBreakdown:
    """Load company/signals/evidence/findings/contacts, score, and persist Opportunity."""
    opportunity = await db.get(Opportunity, opportunity_id)
    if opportunity is None:
        raise ValueError(f"Opportunity {opportunity_id} not found")

    company = await db.get(Company, opportunity.company_id)
    if company is None:
        raise ValueError(f"Company {opportunity.company_id} not found")

    signals = list(
        (
            await db.scalars(
                select(Signal).where(Signal.company_id == company.id)
            )
        ).all()
    )
    evidences = list(
        (
            await db.scalars(
                select(Evidence).where(Evidence.company_id == company.id)
            )
        ).all()
    )
    findings = list(
        (
            await db.scalars(
                select(TechnicalFinding).where(TechnicalFinding.company_id == company.id)
            )
        ).all()
    )
    people = list(
        (
            await db.scalars(select(Person).where(Person.company_id == company.id))
        ).all()
    )
    people_by_id = {person.id: person for person in people}
    contacts: list[Contact] = []
    if people_by_id:
        contacts = list(
            (
                await db.scalars(
                    select(Contact).where(Contact.person_id.in_(list(people_by_id)))
                )
            ).all()
        )

    s_fit, is_disqualified, disq_reason = compute_fit_score(
        employee_count_est=company.employee_count_est,
        country_code=company.country_code,
        tech_stack=company.tech_stack,
        already_disqualified=company.is_disqualified,
        existing_reason=company.disqualification_reason,
    )

    finding_types = [finding.finding_type for finding in findings]
    evidence_by_id = {ev.id: ev for ev in evidences}
    finding_scopes = {
        evidence_by_id[finding.evidence_id].evidence_scope
        for finding in findings
        if finding.evidence_id in evidence_by_id
    }
    public_repo_only = (
        bool(findings) and finding_scopes == {EvidenceScope.PUBLIC_REPO_INDICATOR}
    )
    s_tech = compute_tech_score(finding_types, public_repo_only=public_repo_only)

    now = reference_time or datetime.now(UTC)
    s_intent, s_urgency = _derive_intent_and_urgency(signals, evidences, now)
    s_contact, has_reachable_dm = _derive_contact_score(contacts, people_by_id)
    if any(bool(ev.structured_data.get("has_marketplace_reply_channel")) for ev in evidences):
        s_contact = max(s_contact, 50.0)
    elif (
        any(
            bool(
                ev.structured_data.get("has_github_issue_channel")
                or ev.structured_data.get("has_hn_founder_channel")
            )
            for ev in evidences
        )
        or any(c.channel in {ContactChannel.GITHUB, ContactChannel.OTHER} for c in contacts)
    ):
        s_contact = max(s_contact, 40.0)
    signal_categories = [sig.signal_category for sig in signals]
    b_stack = compute_stacking_bonus(signal_categories)

    breakdown = score_from_subscores(
        fit_score=s_fit,
        tech_score=s_tech,
        intent_score=s_intent,
        urgency_score=s_urgency,
        contact_score=s_contact,
        stacking_bonus=b_stack,
        is_disqualified=is_disqualified,
        disqualification_reason=disq_reason,
        finding_types=finding_types,
        signal_categories=signal_categories,
    )

    sniper_evidences = [
        ev
        for ev in evidences
        if (
            ev.structured_data.get("sniper_tier") == "<5m_SNIPER"
            or ev.structured_data.get("speed_priority") == "<5m_SNIPER"
        )
        and str(
            ev.structured_data.get("platform") or ev.structured_data.get("channel") or ""
        ).lower()
        not in {"reddit", "hacker_news", "f5bot_reddit", "f5bot_hn", "hn_algolia"}
    ]
    if (
        not breakdown.is_disqualified
        and SignalCategory.ACTIVE_DEMAND in signal_categories
        and sniper_evidences
    ):
        has_keywords = any(bool(ev.structured_data.get("keywords")) for ev in sniper_evidences)
        has_budget = any(bool(ev.structured_data.get("budget_hint")) for ev in sniper_evidences)
        sniper_floor = 96.0
        if breakdown.urgency_score >= 50.0 or has_keywords:
            sniper_floor += 2.0
        if has_budget:
            sniper_floor += 1.0
        sniper_total = min(100.0, max(breakdown.total_score, sniper_floor))
        sniper_tier = classify_priority_tier(sniper_total, is_disqualified=False)
        sniper_platforms = sorted(
            {
                str(ev.structured_data.get("platform") or "marketplace")
                for ev in sniper_evidences
            }
        )
        breakdown = ScoreBreakdown(
            fit_score=breakdown.fit_score,
            tech_score=breakdown.tech_score,
            intent_score=max(breakdown.intent_score, 85.0),
            urgency_score=max(breakdown.urgency_score, 50.0),
            contact_score=max(breakdown.contact_score, 50.0),
            stacking_bonus=breakdown.stacking_bonus,
            total_score=sniper_total,
            priority_tier=sniper_tier,
            is_disqualified=False,
            disqualification_reason=None,
            recommended_demo_module=breakdown.recommended_demo_module,
            score_explanation=(
                f"Tier {sniper_tier.value} (total={sniper_total:.2f}, <5m_SNIPER): "
                f"high-intent live buyer signal ({', '.join(sniper_platforms)}), "
                f"S_intent={max(breakdown.intent_score, 85.0):.1f}, "
                f"S_urgency={max(breakdown.urgency_score, 50.0):.1f}; "
                f"demo={breakdown.recommended_demo_module}."
            ),
        )

    issue_evidences = [
        ev
        for ev in evidences
        if ev.structured_data.get("has_github_issue_channel")
        and (
            ev.structured_data.get("commercial_domain")
            or not company.canonical_domain.startswith(("unverified:", "github-org:"))
        )
    ]
    if (
        not breakdown.is_disqualified
        and SignalCategory.ACTIVE_DEMAND in signal_categories
        and issue_evidences
        and not sniper_evidences
    ):
        pain_kws = {
            str(kw).upper()
            for ev in issue_evidences
            for kw in (
                (ev.structured_data.get("pain_keywords") or [])
                + (ev.structured_data.get("matched_pain_signals") or [])
            )
        }
        has_core_pain = bool(
            pain_kws
            & {
                "AWS",
                "OIDC",
                "IAM",
                "GITHUB ACTIONS",
                "GITHUB ACTIONS SECURITY",
                "SOC 2",
                "PERMISSIONS",
                "AWS_ACCESS_KEY_ID",
                "PITR",
                "POINT-IN-TIME RECOVERY",
                "RDS BACKUP",
                "POSTGRES FAILOVER",
                "DISASTER RECOVERY",
                "TERRAFORM DRIFT",
                "EKS SECURITY",
            }
        )
        is_recent = any(
            isinstance(ev.structured_data.get("post_age_hours"), (int, float))
            and ev.structured_data["post_age_hours"] < 48
            for ev in issue_evidences
        )
        issue_floor = 62.0
        if has_core_pain:
            issue_floor += 8.0
        if is_recent or s_contact >= 40.0:
            issue_floor += 4.0
        issue_total = min(100.0, max(breakdown.total_score, issue_floor))
        issue_tier = classify_priority_tier(issue_total, is_disqualified=False)
        demo_mod = breakdown.recommended_demo_module
        proof_angles = {
            str(ev.structured_data.get("proof_of_work_angle") or "")
            for ev in issue_evidences
        }
        if "AgentSandbox Runtime" in proof_angles:
            demo_mod = "modules/agent-sandbox-runtime"
        elif "VaultSweep DR" in proof_angles:
            demo_mod = "modules/vaultsweep-dr"
        elif (
            pain_kws & {"AWS", "OIDC", "IAM", "CREDENTIALS", "AWS_ACCESS_KEY_ID"}
            or "AWS-CICD-Security-Baseline" in proof_angles
        ):
            demo_mod = "modules/aws-oidc-federation"
        elif pain_kws & {"GITHUB ACTIONS", "PERMISSIONS", "ZIZMOR"}:
            demo_mod = ".github/workflows/hardened-deploy.yml"
        breakdown = ScoreBreakdown(
            fit_score=max(breakdown.fit_score, 55.0),
            tech_score=breakdown.tech_score,
            intent_score=max(breakdown.intent_score, 60.0),
            urgency_score=max(breakdown.urgency_score, 40.0 if is_recent else 25.0),
            contact_score=max(breakdown.contact_score, 40.0),
            stacking_bonus=breakdown.stacking_bonus,
            total_score=issue_total,
            priority_tier=issue_tier,
            is_disqualified=False,
            disqualification_reason=None,
            recommended_demo_module=demo_mod,
            score_explanation=(
                f"Tier {issue_tier.value} (total={issue_total:.2f}, live_issue_request): "
                f"commercial GitHub issue bottleneck ({company.canonical_domain}), "
                f"keywords={sorted(pain_kws)[:4]}, demo={demo_mod}."
            ),
        )

    launch_evidences = [
        ev
        for ev in evidences
        if ev.structured_data.get("has_hn_founder_channel")
        and (
            ev.structured_data.get("startup_domain")
            or not company.canonical_domain.startswith(("unverified:", "github-org:"))
        )
    ]
    if (
        not breakdown.is_disqualified
        and SignalCategory.ACTIVE_DEMAND in signal_categories
        and launch_evidences
        and not sniper_evidences
        and not issue_evidences
    ):
        triggers = [
            str(ev.structured_data.get("migration_trigger") or "")
            for ev in launch_evidences
        ]
        trigger_blob = " ".join(triggers).lower()
        is_recent_72h = any(
            isinstance(ev.structured_data.get("post_age_hours"), (int, float))
            and ev.structured_data["post_age_hours"] < 72
            for ev in launch_evidences
        )
        is_recent_24h = any(
            isinstance(ev.structured_data.get("post_age_hours"), (int, float))
            and ev.structured_data["post_age_hours"] < 24
            for ev in launch_evidences
        )
        launch_floor = 68.0
        if any(
            kw in trigger_blob
            for kw in ("heroku", "vercel", "aws", "ecs", "fargate", "soc 2", "marketplace")
        ):
            launch_floor += 6.0
        if is_recent_72h:
            launch_floor += 4.0
        if is_recent_24h:
            launch_floor += 4.0
        launch_total = min(82.0, max(breakdown.total_score, launch_floor))
        launch_tier = classify_priority_tier(launch_total, is_disqualified=False)
        demo_mod = (
            "docs/remediation-evidence-pack"
            if any(kw in trigger_blob for kw in ("soc 2", "marketplace"))
            else "modules/aws-oidc-federation"
        )
        breakdown = ScoreBreakdown(
            fit_score=max(breakdown.fit_score, 65.0),
            tech_score=breakdown.tech_score,
            intent_score=max(breakdown.intent_score, 65.0),
            urgency_score=max(breakdown.urgency_score, 45.0 if is_recent_72h else 30.0),
            contact_score=max(breakdown.contact_score, 40.0),
            stacking_bonus=breakdown.stacking_bonus,
            total_score=launch_total,
            priority_tier=launch_tier,
            is_disqualified=False,
            disqualification_reason=None,
            recommended_demo_module=demo_mod,
            score_explanation=(
                f"Tier {launch_tier.value} (total={launch_total:.2f}, launch_radar): "
                f"post-PaaS/AWS launch startup ({company.canonical_domain}), "
                f"trigger={triggers[0]!r}, demo={demo_mod}."
            ),
        )

    ghsa_evidences = [
        ev
        for ev in evidences
        if (
            ev.structured_data.get("ghsa_correlation")
            or ev.structured_data.get("correlated_advisories")
        )
        and not company.canonical_domain.startswith("unverified:")
    ]
    if (
        not breakdown.is_disqualified
        and ghsa_evidences
        and not sniper_evidences
        and not issue_evidences
        and not launch_evidences
    ):
        corr_entries = [
            entry
            for ev in ghsa_evidences
            for entry in (
                ev.structured_data.get("ghsa_correlation")
                or ev.structured_data.get("correlated_advisories")
                or []
            )
            if isinstance(entry, dict)
        ]
        severities = {str(e.get("severity") or "").upper() for e in corr_entries}
        vectors = {str(e.get("exploit_vector") or "").lower() for e in corr_entries}
        ghsa_ids = sorted({str(e.get("ghsa_id") or "") for e in corr_entries if e.get("ghsa_id")})
        ghsa_floor = 80.0
        if severities & {"CRITICAL", "HIGH"}:
            ghsa_floor += 4.0
        if (
            vectors
            & {"pull_request_target_pr_head_checkout", "aws_credentials_unpinned_supply_chain"}
            or set(finding_types)
            & {FindingType.STATIC_AWS_CREDENTIALS, FindingType.PULL_REQUEST_TARGET_EXPOSURE}
        ):
            ghsa_floor += 4.0
        if breakdown.contact_score >= 25.0 or breakdown.fit_score >= 60.0:
            ghsa_floor += 4.0
        ghsa_total = min(92.0, max(breakdown.total_score, ghsa_floor))
        ghsa_tier = classify_priority_tier(ghsa_total, is_disqualified=False)
        breakdown = ScoreBreakdown(
            fit_score=max(breakdown.fit_score, 60.0),
            tech_score=max(breakdown.tech_score, 70.0),
            intent_score=breakdown.intent_score,
            urgency_score=max(breakdown.urgency_score, 75.0),
            contact_score=breakdown.contact_score,
            stacking_bonus=breakdown.stacking_bonus,
            total_score=ghsa_total,
            priority_tier=ghsa_tier,
            is_disqualified=False,
            disqualification_reason=None,
            recommended_demo_module=breakdown.recommended_demo_module,
            score_explanation=(
                f"Tier {ghsa_tier.value} (total={ghsa_total:.2f}, GHSA_CORRELATED): "
                f"matched {', '.join(ghsa_ids[:3])} on {company.canonical_domain}; "
                f"demo={breakdown.recommended_demo_module}."
            ),
        )

    if (
        not breakdown.is_disqualified
        and SignalCategory.PARTNERSHIP in signal_categories
        and company.employee_count_est is not None
        and 1 <= company.employee_count_est <= 25
    ):
        partner_scores = [
            float(ev.structured_data["partner_fit_score"])
            for ev in evidences
            if isinstance(ev.structured_data.get("partner_fit_score"), (int, float))
        ]
        partner_floor = min(100.0, max([80.0, *partner_scores]))
        boutique_fit = max(breakdown.fit_score, partner_floor)
        boutique_total = max(breakdown.total_score, partner_floor)
        boutique_tier = classify_priority_tier(boutique_total, is_disqualified=False)
        breakdown = ScoreBreakdown(
            fit_score=boutique_fit,
            tech_score=breakdown.tech_score,
            intent_score=breakdown.intent_score,
            urgency_score=breakdown.urgency_score,
            contact_score=breakdown.contact_score,
            stacking_bonus=breakdown.stacking_bonus,
            total_score=boutique_total,
            priority_tier=boutique_tier,
            is_disqualified=False,
            disqualification_reason=None,
            recommended_demo_module=breakdown.recommended_demo_module,
            score_explanation=(
                f"Tier {boutique_tier.value} (total={boutique_total:.2f}, PARTNER_FIT>=80): "
                f"boutique partner ({company.employee_count_est} staff), "
                f"S_fit={boutique_fit:.1f}, S_intent={breakdown.intent_score:.1f}, "
                f"wholesale_offer=$0 upfront -> $350 on Vanta/Drata green; "
                f"demo={breakdown.recommended_demo_module}."
            ),
        )

    _forum_channels = {"reddit", "hacker_news", "f5bot_reddit", "f5bot_hn", "hn_algolia"}
    _direct_buyer_channels = {
        "upwork",
        "peopleperhour",
        "freelancer",
        "contra",
        "codeur",
        "github",
        "github_intel",
        "trust_center",
        "funding_intel",
        "stackoverflow",
        "serverfault",
    }
    ev_channels = {
        str(ev.structured_data.get("channel") or ev.structured_data.get("platform") or "").lower()
        for ev in evidences
        if isinstance(ev.structured_data, dict)
    }
    has_explicit_budget = any(
        isinstance(ev.structured_data, dict)
        and (
            bool(ev.structured_data.get("budget_hint"))
            or bool(ev.structured_data.get("budget"))
            or bool((ev.structured_data.get("raw_metadata") or {}).get("has_budget"))
        )
        for ev in evidences
    )
    has_verified_domain = bool(
        company.canonical_domain
        and not company.canonical_domain.startswith(("unverified:", "github-org:"))
    )
    is_vciso_role = any(sig.signal_type == "vciso_contractor_role" for sig in signals)
    is_direct_buyer = bool(ev_channels & _direct_buyer_channels) or is_vciso_role
    is_generic_forum = (
        bool(ev_channels & _forum_channels)
        and not is_direct_buyer
        and not has_explicit_budget
        and not has_verified_domain
    )

    if not is_disqualified and not breakdown.is_disqualified:
        if is_direct_buyer:
            direct_floor = 78.0
            if any(
                isinstance(ev.structured_data, dict)
                and (
                    ev.structured_data.get("payment_verified")
                    or (ev.structured_data.get("raw_metadata") or {}).get("payment_verified")
                )
                for ev in evidences
            ):
                direct_floor += 6.0
            if has_explicit_budget:
                direct_floor += 4.0
            if any(
                isinstance(ev.structured_data, dict)
                and (
                    ev.structured_data.get("urgency") == "high"
                    or (ev.structured_data.get("raw_metadata") or {}).get("urgency") == "high"
                )
                for ev in evidences
            ):
                direct_floor += 4.0
            if bool(ev_channels & {"trust_center", "funding_intel"}) or is_vciso_role:
                direct_floor += 4.0
            direct_total = min(100.0, max(breakdown.total_score, direct_floor))
            direct_tier = classify_priority_tier(direct_total, is_disqualified=False)
            breakdown = ScoreBreakdown(
                fit_score=breakdown.fit_score,
                tech_score=breakdown.tech_score,
                intent_score=max(breakdown.intent_score, 75.0),
                urgency_score=breakdown.urgency_score,
                contact_score=breakdown.contact_score,
                stacking_bonus=breakdown.stacking_bonus,
                total_score=direct_total,
                priority_tier=direct_tier,
                is_disqualified=False,
                disqualification_reason=None,
                recommended_demo_module=breakdown.recommended_demo_module,
                score_explanation=(
                    f"Tier {direct_tier.value} (total={direct_total:.2f}, DIRECT_BUYER): "
                    f"direct buyer channel ({', '.join(sorted(ev_channels)) or 'vciso'}); "
                    f"demo={breakdown.recommended_demo_module}."
                ),
            )
        elif is_generic_forum and breakdown.total_score > 58.0:
            capped_total = 58.0
            capped_tier = classify_priority_tier(capped_total, is_disqualified=False)
            breakdown = ScoreBreakdown(
                fit_score=breakdown.fit_score,
                tech_score=breakdown.tech_score,
                intent_score=breakdown.intent_score,
                urgency_score=breakdown.urgency_score,
                contact_score=breakdown.contact_score,
                stacking_bonus=breakdown.stacking_bonus,
                total_score=capped_total,
                priority_tier=capped_tier,
                is_disqualified=False,
                disqualification_reason=None,
                recommended_demo_module=breakdown.recommended_demo_module,
                score_explanation=(
                    f"Tier {capped_tier.value} (total={capped_total:.2f}, FORUM_CAP<=58): "
                    f"generic forum post ({', '.join(sorted(ev_channels))}) capped to Tier B; "
                    f"demo={breakdown.recommended_demo_module}."
                ),
            )

    if is_disqualified:
        company.is_disqualified = True
        company.disqualification_reason = disq_reason
        opportunity.status = OpportunityStatus.DISQUALIFIED
    else:
        opportunity.status = OpportunityStatus.SCORED
        opportunity.state = _resolve_opportunity_state(
            breakdown=breakdown,
            signals=signals,
            findings=findings,
            has_reachable_dm=has_reachable_dm,
        )

    previous_score = opportunity.total_score

    opportunity.fit_score = breakdown.fit_score
    opportunity.tech_score = breakdown.tech_score
    opportunity.intent_score = breakdown.intent_score
    opportunity.urgency_score = breakdown.urgency_score
    opportunity.contact_score = breakdown.contact_score
    opportunity.total_score = breakdown.total_score
    opportunity.priority_tier = breakdown.priority_tier
    opportunity.recommended_demo_module = breakdown.recommended_demo_module
    opportunity.score_explanation = breakdown.score_explanation

    if previous_score != breakdown.total_score:
        db.add(
            ScoringHistory(
                opportunity_id=opportunity.id,
                previous_score=previous_score,
                new_score=breakdown.total_score,
                reason=breakdown.score_explanation,
            )
        )

    db.add(
        ActivityLog(
            entity_type="opportunity",
            entity_id=opportunity.id,
            actor=ActorType.SCORER,
            action="opportunity_scored",
            metadata_json={
                "company_id": str(company.id),
                "total_score": breakdown.total_score,
                "priority_tier": breakdown.priority_tier.value,
                "is_disqualified": breakdown.is_disqualified,
                "recommended_demo_module": breakdown.recommended_demo_module,
            },
        )
    )
    await db.commit()
    return breakdown
