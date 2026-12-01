"""Unit and integration tests for deterministic 6-dimension prospect scoring."""

import hashlib
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.config import settings
from app.db.models import (
    ActivityActor,
    ActivityLog,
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
    Person,
    PersonaType,
    PriorityTier,
    Signal,
    SignalCategory,
    TechnicalFinding,
    VerificationStatus,
)
from app.db.seed import seed_registry
from app.pipeline.scorer import (
    classify_priority_tier,
    compute_contact_score,
    compute_fit_score,
    compute_intent_score,
    compute_stacking_bonus,
    compute_tech_score,
    compute_urgency_score,
    recommend_demo_module,
    score_from_subscores,
    score_opportunity,
)


@pytest_asyncio.fixture
async def db_session() -> AsyncGenerator[AsyncSession, None]:
    """Provide an isolated transactional AsyncSession rolled back after each test."""
    test_engine = create_async_engine(settings.DATABASE_URL, poolclass=NullPool)
    async with test_engine.connect() as conn:
        outer_tx = await conn.begin()
        async with AsyncSession(
            bind=conn,
            expire_on_commit=False,
            join_transaction_mode="create_savepoint",
        ) as session:
            await seed_registry(session)
            yield session
        await outer_tx.rollback()
    await test_engine.dispose()


def test_veloce_ledger_reference_case_computes_86_25_priority_a() -> None:
    """Verify Blueprint Part 5.3 VeloceLedger Inc. reference calculation == 86.25 (Priority A)."""
    # Verify component formulas matching VeloceLedger profile
    s_tech = compute_tech_score(
        [
            FindingType.STATIC_AWS_CREDENTIALS,
            FindingType.PULL_REQUEST_TARGET_EXPOSURE,
            FindingType.PERMISSIONS_WRITE_ALL,
        ],
        public_repo_only=True,
    )
    assert s_tech == 75.0

    s_intent = compute_intent_score(
        has_open_devops_security_req=True,
        has_active_soc2_trust_center=True,
    )
    assert s_intent == 65.0

    s_urgency = compute_urgency_score(
        job_req_open_over_21d=True,
        trust_cert_under_30d=True,
    )
    assert s_urgency == 70.0

    b_stack = compute_stacking_bonus(
        [SignalCategory.TECH_GAP, SignalCategory.HIRING, SignalCategory.COMPLIANCE]
    )
    assert b_stack == 10.0

    breakdown = score_from_subscores(
        fit_score=90.0,
        tech_score=s_tech,
        intent_score=s_intent,
        urgency_score=s_urgency,
        contact_score=85.0,
        stacking_bonus=b_stack,
        finding_types=[FindingType.STATIC_AWS_CREDENTIALS],
        signal_categories=[SignalCategory.TECH_GAP, SignalCategory.COMPLIANCE],
    )
    assert breakdown.total_score == 86.25
    assert breakdown.priority_tier == PriorityTier.A
    assert breakdown.is_disqualified is False
    assert breakdown.recommended_demo_module == "modules/aws-oidc-federation"


def test_cloudforge_megacorp_reference_case_disqualified_0_rejected() -> None:
    """Verify Blueprint Part 5.3 CloudForge MegaCorp disqualifies to 0.0 (REJECTED)."""
    s_fit, is_disq, reason = compute_fit_score(
        employee_count_est=420,
        country_code="US",
        tech_stack={
            "is_b2b_saas": True,
            "aws": True,
            "github": True,
            "terraform": True,
            "internal_appsec_count": 6,
        },
    )
    assert s_fit == 0.0
    assert is_disq is True
    assert reason == "EXCEEDS_HEADCOUNT_AND_HAS_INTERNAL_APPSEC"

    breakdown = score_from_subscores(
        fit_score=s_fit,
        tech_score=75.0,
        intent_score=65.0,
        urgency_score=70.0,
        contact_score=85.0,
        stacking_bonus=10.0,
        is_disqualified=is_disq,
        disqualification_reason=reason,
    )
    assert breakdown.total_score == 0.0
    assert breakdown.priority_tier == PriorityTier.REJECTED


def test_priority_tier_thresholds_and_demo_module_mapping() -> None:
    """Verify tier boundaries and flagship demo module selection rules."""
    assert classify_priority_tier(72.0) == PriorityTier.A
    assert classify_priority_tier(71.99) == PriorityTier.B
    assert classify_priority_tier(52.0) == PriorityTier.B
    assert classify_priority_tier(51.99) == PriorityTier.C
    assert classify_priority_tier(30.0) == PriorityTier.C
    assert classify_priority_tier(29.99) == PriorityTier.REJECTED
    assert classify_priority_tier(95.0, is_disqualified=True) == PriorityTier.REJECTED

    assert (
        recommend_demo_module([FindingType.STATIC_AWS_CREDENTIALS])
        == "modules/aws-oidc-federation"
    )
    assert (
        recommend_demo_module([FindingType.UNPINNED_ACTION])
        == ".github/workflows/hardened-deploy.yml"
    )
    assert (
        recommend_demo_module([FindingType.MISSING_IAC_SCANNER])
        == "modules/terraform-security-gates"
    )
    assert (
        recommend_demo_module([], [SignalCategory.PARTNERSHIP])
        == "docs/remediation-evidence-pack"
    )
    assert compute_contact_score(has_direct_marketplace_channel=True) == 50.0


@pytest.mark.asyncio
async def test_score_opportunity_persists_priority_a_and_disqualified_to_postgres(
    db_session: AsyncSession,
) -> None:
    """Verify async score_opportunity() computes, updates DB rows, and logs activity."""
    now = datetime(2026, 11, 27, 15, 0, 0, tzinfo=UTC)

    # 1) Qualifying Priority A Company
    veloce = Company(
        canonical_domain="veloceledger.io",
        name="VeloceLedger Inc.",
        github_org="veloceledger",
        employee_count_est=42,
        country_code="US",
        tech_stack={
            "is_b2b_saas": True,
            "aws": True,
            "github": True,
            "terraform": True,
        },
    )
    db_session.add(veloce)
    await db_session.flush()

    opp = Opportunity(
        company_id=veloce.id,
        state=OpportunityState.POTENTIAL_SIGNAL,
        status=OpportunityStatus.NEW,
        dedup_key=f"company:{veloce.id}",
    )
    db_session.add(opp)
    await db_session.flush()

    sig_tech = Signal(
        opportunity_id=opp.id,
        company_id=veloce.id,
        signal_type="github_workflow_gap",
        signal_category=SignalCategory.TECH_GAP,
        detected_at=now,
    )
    sig_intent = Signal(
        opportunity_id=opp.id,
        company_id=veloce.id,
        signal_type="marketplace_job_post",
        signal_category=SignalCategory.ACTIVE_DEMAND,
        detected_at=now - timedelta(hours=4),
    )
    sig_compliance = Signal(
        opportunity_id=opp.id,
        company_id=veloce.id,
        signal_type="trust_center_cert_issued",
        signal_category=SignalCategory.COMPLIANCE,
        detected_at=now - timedelta(days=5),
    )
    db_session.add_all([sig_tech, sig_intent, sig_compliance])
    await db_session.flush()

    ev_tech = Evidence(
        signal_id=sig_tech.id,
        company_id=veloce.id,
        source_url="https://github.com/veloceledger/infra/blob/main/.github/workflows/deploy.yml",
        evidence_scope=EvidenceScope.PUBLIC_REPO_INDICATOR,
        raw_excerpt="aws-access-key-id: ${{ secrets.AWS_ACCESS_KEY_ID }}",
        content_hash=hashlib.sha256(b"veloce-tech").hexdigest(),
        captured_at=now,
    )
    ev_intent = Evidence(
        signal_id=sig_intent.id,
        company_id=veloce.id,
        source_url="https://www.upwork.com/jobs/veloce-oidc",
        evidence_scope=EvidenceScope.MARKETPLACE_LISTING,
        raw_excerpt="Need AWS OIDC + GitHub Actions hardening urgently",
        structured_data={"post_age_hours": 4},
        content_hash=hashlib.sha256(b"veloce-intent").hexdigest(),
        captured_at=now,
    )
    db_session.add_all([ev_tech, ev_intent])
    await db_session.flush()

    db_session.add_all(
        [
            TechnicalFinding(
                evidence_id=ev_tech.id,
                company_id=veloce.id,
                repo_name="veloceledger/infra",
                file_path=".github/workflows/deploy.yml",
                finding_type=FindingType.STATIC_AWS_CREDENTIALS,
                severity=FindingSeverity.CRITICAL,
            ),
            TechnicalFinding(
                evidence_id=ev_tech.id,
                company_id=veloce.id,
                repo_name="veloceledger/infra",
                file_path=".github/workflows/deploy.yml",
                finding_type=FindingType.PULL_REQUEST_TARGET_EXPOSURE,
                severity=FindingSeverity.CRITICAL,
            ),
            TechnicalFinding(
                evidence_id=ev_tech.id,
                company_id=veloce.id,
                repo_name="veloceledger/infra",
                file_path=".github/workflows/deploy.yml",
                finding_type=FindingType.PERMISSIONS_WRITE_ALL,
                severity=FindingSeverity.HIGH,
            ),
        ]
    )

    cto = Person(
        company_id=veloce.id,
        full_name="Alex Mercer",
        role_title="CTO",
        persona_type=PersonaType.CTO,
    )
    db_session.add(cto)
    await db_session.flush()
    db_session.add(
        Contact(
            person_id=cto.id,
            channel=ContactChannel.EMAIL,
            contact_value="alex@veloceledger.io",
            confidence_score=0.98,
            verification_status=VerificationStatus.VERIFIED,
        )
    )
    await db_session.flush()

    breakdown = await score_opportunity(db_session, opp.id, reference_time=now)
    await db_session.refresh(opp)

    assert breakdown.fit_score == 100.0
    assert breakdown.tech_score == 75.0
    assert breakdown.intent_score == 90.0
    assert breakdown.urgency_score == 85.0
    assert breakdown.contact_score == 40.0
    assert breakdown.stacking_bonus == 10.0
    assert breakdown.total_score == 90.0
    assert breakdown.priority_tier == PriorityTier.A
    assert opp.priority_tier == PriorityTier.A
    assert opp.status == OpportunityStatus.SCORED
    assert opp.state == OpportunityState.QUALIFIED_OPPORTUNITY
    assert opp.recommended_demo_module == "modules/aws-oidc-federation"

    # 2) Disqualified Company (CloudForge MegaCorp)
    cloudforge = Company(
        canonical_domain="cloudforgemegacorp.com",
        name="CloudForge MegaCorp",
        employee_count_est=420,
        country_code="US",
        tech_stack={"internal_appsec_count": 6, "is_b2b_saas": True},
    )
    db_session.add(cloudforge)
    await db_session.flush()

    cf_opp = Opportunity(
        company_id=cloudforge.id,
        state=OpportunityState.POTENTIAL_SIGNAL,
        status=OpportunityStatus.NEW,
        dedup_key=f"company:{cloudforge.id}",
    )
    db_session.add(cf_opp)
    await db_session.flush()

    cf_breakdown = await score_opportunity(db_session, cf_opp.id, reference_time=now)
    await db_session.refresh(cf_opp)
    await db_session.refresh(cloudforge)

    assert cf_breakdown.total_score == 0.0
    assert cf_breakdown.priority_tier == PriorityTier.REJECTED
    assert cf_opp.priority_tier == PriorityTier.REJECTED
    assert cf_opp.status == OpportunityStatus.DISQUALIFIED
    assert cloudforge.is_disqualified is True
    assert cloudforge.disqualification_reason == "EXCEEDS_HEADCOUNT_AND_HAS_INTERNAL_APPSEC"

    scorer_logs = (
        await db_session.scalars(
            select(ActivityLog).where(ActivityLog.actor == ActivityActor.SCORER)
        )
    ).all()
    assert len(scorer_logs) == 2
