"""Tests for deterministic grounding gate, OutreachAgent, BriefAgent, and ScoringHistory."""

import hashlib
import json
import uuid
from collections.abc import AsyncGenerator
from datetime import UTC, datetime

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.ai.brief_agent import BriefAgent
from app.ai.client import LLMRouter, LLMUsage
from app.ai.outreach_agent import OutreachAgent, OutreachGatedError
from app.config import settings
from app.db.models import (
    ApprovalStatus,
    Company,
    Evidence,
    EvidenceScope,
    FindingSeverity,
    FindingType,
    Opportunity,
    OpportunityState,
    OpportunityStatus,
    OutreachMessage,
    PriorityTier,
    ScoringHistory,
    Signal,
    SignalCategory,
    TechnicalFinding,
)
from app.db.seed import seed_registry
from app.pipeline.grounding_validator import validate_outreach_draft
from app.pipeline.scorer import score_opportunity


class _StaticMockProvider:
    """Offline mock LLMProvider returning a predetermined JSON payload."""

    def __init__(self, payload: dict) -> None:
        self._payload = payload
        self.calls: int = 0
        self.last_tier: str | None = None

    async def complete_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        response_schema: dict,
        tier: str = "fast",
        model: str | None = None,
    ) -> tuple[str, LLMUsage]:
        _ = (system_prompt, user_prompt, response_schema, model)
        self.calls += 1
        self.last_tier = tier
        return (
            json.dumps(self._payload),
            LLMUsage(
                provider="mock",
                model="mock-reasoning",
                input_tokens=120,
                output_tokens=80,
                total_tokens=200,
            ),
        )


class _DraftObj:
    def __init__(
        self,
        subject_line: str,
        body_text: str,
        grounded_evidence_ids: list[str],
    ) -> None:
        self.subject_line = subject_line
        self.body_text = body_text
        self.grounded_evidence_ids = grounded_evidence_ids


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


async def _seed_qualified_prospect(
    db: AsyncSession,
    *,
    score: float = 82.0,
    tier: PriorityTier = PriorityTier.A,
) -> tuple[Company, Opportunity, Evidence, TechnicalFinding]:
    now = datetime(2026, 11, 27, 18, 0, 0, tzinfo=UTC)
    company = Company(
        canonical_domain="veloceledger.io",
        name="VeloceLedger Inc.",
        github_org="veloceledger",
        employee_count_est=35,
        country_code="US",
        tech_stack={"is_b2b_saas": True, "aws": True, "github": True, "terraform": True},
    )
    db.add(company)
    await db.flush()

    opp = Opportunity(
        company_id=company.id,
        state=OpportunityState.QUALIFIED_OPPORTUNITY,
        status=OpportunityStatus.SCORED,
        priority_tier=tier,
        total_score=score,
        recommended_demo_module="modules/aws-oidc-federation",
        dedup_key=f"company:{company.id}",
    )
    db.add(opp)
    await db.flush()

    sig = Signal(
        opportunity_id=opp.id,
        company_id=company.id,
        signal_type="github_workflow_security_gap",
        signal_category=SignalCategory.TECH_GAP,
        detected_at=now,
    )
    db.add(sig)
    await db.flush()

    ev = Evidence(
        signal_id=sig.id,
        company_id=company.id,
        source_url="https://github.com/veloceledger/infra/blob/main/.github/workflows/deploy.yml",
        evidence_scope=EvidenceScope.PUBLIC_REPO_INDICATOR,
        raw_excerpt="aws-access-key-id: ${{ secrets.AWS_ACCESS_KEY_ID }} on trust.veloceledger.io",
        content_hash=hashlib.sha256(f"veloce-{uuid.uuid4()}".encode()).hexdigest(),
        captured_at=now,
    )
    db.add(ev)
    await db.flush()

    finding = TechnicalFinding(
        evidence_id=ev.id,
        company_id=company.id,
        repo_name="veloceledger/infra",
        file_path=".github/workflows/deploy.yml",
        finding_type=FindingType.STATIC_AWS_CREDENTIALS,
        severity=FindingSeverity.CRITICAL,
        remediation_summary="Migrate to GitHub Actions OIDC role-to-assume.",
    )
    db.add(finding)
    await db.commit()
    return company, opp, ev, finding


@pytest.mark.asyncio
async def test_grounding_validator_rejects_hallucinations_word_count_and_hype(
    db_session: AsyncSession,
) -> None:
    """Verify grounding_validator rejects fake IDs, Series B claim, >95 words, and SOC 2 hype."""
    company, _opp, ev, finding = await _seed_qualified_prospect(db_session)
    ev_rows = [ev]
    findings = [finding]

    # 1) Unverified Series B claim
    series_b = _DraftObj(
        subject_line="Quick question on deploy.yml",
        body_text=(
            "Congrats on your Series B! I noticed static AWS keys in "
            ".github/workflows/deploy.yml on veloceledger/infra."
        ),
        grounded_evidence_ids=[str(ev.id)],
    )
    res_series = validate_outreach_draft(series_b, company, ev_rows, findings)
    assert res_series.passed is False
    assert any("unverified_funding_claim" in r for r in res_series.failure_reasons)

    # 2) Fake evidence UUID
    fake_uuid = str(uuid.uuid4())
    fake_id_draft = _DraftObj(
        subject_line="Quick note on deploy.yml",
        body_text="I spotted static AWS credentials in .github/workflows/deploy.yml.",
        grounded_evidence_ids=[fake_uuid],
    )
    res_fake = validate_outreach_draft(fake_id_draft, company, ev_rows, findings)
    assert res_fake.passed is False
    assert f"unverified_evidence_id:{fake_uuid}" in res_fake.failure_reasons

    # 3) > 95 words
    long_body = " ".join(["word"] * 96)
    long_draft = _DraftObj(
        subject_line="Hardening deploy.yml",
        body_text=long_body,
        grounded_evidence_ids=[str(ev.id)],
    )
    res_long = validate_outreach_draft(long_draft, company, ev_rows, findings)
    assert res_long.passed is False
    assert any(r.startswith("word_count_exceeded:") for r in res_long.failure_reasons)

    # 4) Banned hype ("guaranteed SOC 2 pass")
    hype_draft = _DraftObj(
        subject_line="SOC 2 quick fix",
        body_text=(
            "We offer a guaranteed SOC 2 pass in 5 days for your "
            ".github/workflows/deploy.yml workflow."
        ),
        grounded_evidence_ids=[str(ev.id)],
    )
    res_hype = validate_outreach_draft(hype_draft, company, ev_rows, findings)
    assert res_hype.passed is False
    assert any("banned_phrase:" in r for r in res_hype.failure_reasons)


@pytest.mark.asyncio
async def test_outreach_agent_gates_low_score_and_persists_verified_pending_approval(
    db_session: AsyncSession,
) -> None:
    """Verify score < 52 gating, ungrounded discard, and PENDING_APPROVAL persistence."""
    # 1) Score < 52 is strictly gated before any LLM invocation
    _comp_low, low_opp, _ev_low, _f_low = await _seed_qualified_prospect(
        db_session, score=45.0, tier=PriorityTier.C
    )
    # Give second company distinct domain via direct object creation
    low_comp = Company(
        canonical_domain="lowscore.io",
        name="LowScore Corp",
    )
    db_session.add(low_comp)
    await db_session.flush()
    gated_opp = Opportunity(
        company_id=low_comp.id,
        state=OpportunityState.POTENTIAL_SIGNAL,
        status=OpportunityStatus.SCORED,
        priority_tier=PriorityTier.C,
        total_score=45.0,
        dedup_key=f"company:{low_comp.id}",
    )
    db_session.add(gated_opp)
    await db_session.commit()

    mock_provider = _StaticMockProvider({"candidates": []})
    gated_agent = OutreachAgent(router=LLMRouter(provider=mock_provider))
    with pytest.raises(OutreachGatedError):
        await gated_agent.generate_for_opportunity(db_session, gated_opp.id)
    assert mock_provider.calls == 0

    # 2) Qualified Priority A opportunity: 3 valid + 1 hallucinated candidate
    _ = low_opp
    # Use a fresh Priority A opportunity seeded earlier
    company_a = Company(
        canonical_domain="alphatech.io",
        name="AlphaTech Inc.",
        github_org="alphatech",
        employee_count_est=28,
        country_code="US",
    )
    db_session.add(company_a)
    await db_session.flush()
    opp_a = Opportunity(
        company_id=company_a.id,
        state=OpportunityState.QUALIFIED_OPPORTUNITY,
        status=OpportunityStatus.SCORED,
        priority_tier=PriorityTier.A,
        total_score=84.0,
        recommended_demo_module="modules/aws-oidc-federation",
        dedup_key=f"company:{company_a.id}",
    )
    db_session.add(opp_a)
    await db_session.flush()
    sig_a = Signal(
        opportunity_id=opp_a.id,
        company_id=company_a.id,
        signal_type="github_workflow_security_gap",
        signal_category=SignalCategory.TECH_GAP,
    )
    db_session.add(sig_a)
    await db_session.flush()
    ev_a = Evidence(
        signal_id=sig_a.id,
        company_id=company_a.id,
        source_url="https://github.com/alphatech/platform/blob/main/.github/workflows/deploy.yml",
        evidence_scope=EvidenceScope.PUBLIC_REPO_INDICATOR,
        raw_excerpt="uses: aws-actions/configure-aws-credentials@v4 with aws-access-key-id",
        content_hash=hashlib.sha256(b"alphatech-deploy").hexdigest(),
    )
    db_session.add(ev_a)
    await db_session.flush()
    db_session.add(
        TechnicalFinding(
            evidence_id=ev_a.id,
            company_id=company_a.id,
            repo_name="alphatech/platform",
            file_path=".github/workflows/deploy.yml",
            finding_type=FindingType.STATIC_AWS_CREDENTIALS,
            severity=FindingSeverity.CRITICAL,
        )
    )
    await db_session.commit()

    ev_id = str(ev_a.id)
    llm_payload = {
        "candidates": [
            {
                "workflow_type": "angle_1_direct_technical",
                "subject_line": "Static AWS key pattern in .github/workflows/deploy.yml",
                "body_text": (
                    "Hi team — noticed alphatech/platform references aws-access-key-id in "
                    ".github/workflows/deploy.yml. Switching to GitHub OIDC removes long-lived "
                    "credentials. Happy to share a sample IAM trust policy PR if helpful?"
                ),
                "candidate_rank": 1,
                "selection_rationale": "Direct public workflow observation.",
                "grounded_evidence_ids": [ev_id],
            },
            {
                "workflow_type": "angle_2_zero_friction_pr",
                "subject_line": "OIDC PR template for alphatech/platform",
                "body_text": (
                    "Spotted static AWS credentials in .github/workflows/deploy.yml on "
                    "alphatech/platform. We can deliver a drop-in OIDC PR with positive/negative "
                    "verification tests in 5 business days. Worth a quick look?"
                ),
                "candidate_rank": 2,
                "selection_rationale": "Zero-friction PR framing.",
                "grounded_evidence_ids": [ev_id],
            },
            {
                "workflow_type": "angle_3_compliance_readiness",
                "subject_line": "Eliminating static AWS keys ahead of audits",
                "body_text": (
                    "Saw .github/workflows/deploy.yml in alphatech/platform still relies on static "
                    "AWS secrets. Migrating to OIDC + SHA-pinning gives clean remediation evidence "
                    "for vendor security reviews. Open to a 10-min walkthrough?"
                ),
                "candidate_rank": 3,
                "selection_rationale": "Compliance readiness angle.",
                "grounded_evidence_ids": [ev_id],
            },
            {
                "workflow_type": "hallucinated_bonus",
                "subject_line": "Congrats on your Series B!",
                "body_text": "Congrats on your Series B! Guaranteed SOC 2 pass.",
                "candidate_rank": 3,
                "selection_rationale": "Invalid hallucination test.",
                "grounded_evidence_ids": [str(uuid.uuid4())],
            },
        ]
    }
    provider = _StaticMockProvider(llm_payload)
    agent = OutreachAgent(router=LLMRouter(provider=provider))
    saved = await agent.generate_for_opportunity(db_session, opp_a.id)

    assert provider.calls == 1
    assert provider.last_tier == "reasoning"
    assert len(saved) == 3

    rows = (
        await db_session.scalars(
            select(OutreachMessage).where(OutreachMessage.opportunity_id == opp_a.id)
        )
    ).all()
    assert len(rows) == 3
    assert all(row.grounding_verified is True for row in rows)
    assert all(row.approval_status == ApprovalStatus.PENDING_APPROVAL for row in rows)
    assert all(row.approved_by_human_at is None for row in rows)
    assert all(row.sent_at is None for row in rows)
    assert all(row.grounded_evidence_ids == [ev_id] for row in rows)
    assert "hallucinated_bonus" not in {row.workflow_type for row in rows}


@pytest.mark.asyncio
async def test_brief_agent_uses_locked_pricing_and_scorer_writes_scoring_history(
    db_session: AsyncSession,
) -> None:
    """Verify BriefAgent SOW pricing ($500/$350/$699) and ScoringHistory audit trail."""
    company = Company(
        canonical_domain="briefcorp.io",
        name="BriefCorp Inc.",
        employee_count_est=25,
        country_code="US",
        tech_stack={"is_b2b_saas": True, "aws": True, "github": True, "terraform": True},
    )
    db_session.add(company)
    await db_session.flush()

    opp = Opportunity(
        company_id=company.id,
        state=OpportunityState.POTENTIAL_SIGNAL,
        status=OpportunityStatus.NEW,
        dedup_key=f"company:{company.id}",
    )
    db_session.add(opp)
    await db_session.flush()

    # Initial scoring -> writes first ScoringHistory row (previous_score=None)
    b1 = await score_opportunity(db_session, opp.id)
    assert b1.total_score == 20.0

    # Add signals & findings so re-scoring changes total_score -> writes second ScoringHistory row
    sig = Signal(
        opportunity_id=opp.id,
        company_id=company.id,
        signal_type="marketplace_job_post",
        signal_category=SignalCategory.ACTIVE_DEMAND,
    )
    db_session.add(sig)
    await db_session.flush()
    ev = Evidence(
        signal_id=sig.id,
        company_id=company.id,
        source_url="https://www.upwork.com/jobs/~briefcorp",
        evidence_scope=EvidenceScope.MARKETPLACE_LISTING,
        raw_excerpt="Need AWS OIDC hardening in 5 days",
        structured_data={"post_age_hours": 2},
        content_hash=hashlib.sha256(b"briefcorp-ev").hexdigest(),
    )
    db_session.add(ev)
    await db_session.flush()
    db_session.add(
        TechnicalFinding(
            evidence_id=ev.id,
            company_id=company.id,
            repo_name="briefcorp/infra",
            file_path=".github/workflows/deploy.yml",
            finding_type=FindingType.STATIC_AWS_CREDENTIALS,
            severity=FindingSeverity.CRITICAL,
        )
    )
    await db_session.commit()

    b2 = await score_opportunity(db_session, opp.id)
    assert b2.total_score >= 52.0

    history_rows = (
        await db_session.scalars(
            select(ScoringHistory)
            .where(ScoringHistory.opportunity_id == opp.id)
            .order_by(ScoringHistory.scored_at.asc())
        )
    ).all()
    assert len(history_rows) == 2
    assert history_rows[0].previous_score is None
    assert history_rows[0].new_score == b1.total_score
    assert history_rows[1].previous_score == b1.total_score
    assert history_rows[1].new_score == b2.total_score

    brief_provider = _StaticMockProvider(
        {
            "executive_summary": "BriefCorp needs OIDC migration in briefcorp/infra.",
            "observed_gaps": ["Static AWS key pattern in .github/workflows/deploy.yml"],
            "discovery_questions": ["Which AWS account hosts production deploys?"],
            "recommended_proof_asset": "modules/aws-oidc-federation",
        }
    )
    brief_agent = BriefAgent(router=LLMRouter(provider=brief_provider))

    founding = await brief_agent.generate_brief_and_sow(
        db_session, opp.id, package_tier="founding"
    )
    partner = await brief_agent.generate_brief_and_sow(
        db_session, opp.id, package_tier="partner_wholesale"
    )
    standard = await brief_agent.generate_brief_and_sow(
        db_session, opp.id, package_tier="standard"
    )

    assert founding.amount_usd == 500 and "$500 USD" in founding.sow_markdown
    assert partner.amount_usd == 350 and "$350 USD" in partner.sow_markdown
    assert standard.amount_usd == 699 and "$699 USD" in standard.sow_markdown
    assert "SOC 2 CPA audit fees" in founding.sow_markdown
    assert "Guaranteed SOC 2 or compliance audit certification" in founding.sow_markdown
