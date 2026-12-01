"""Phase 11 tests: follow-up cadence/gate, partnerships, lifecycle CRM, and analytics."""

import hashlib
import json
import uuid
from collections.abc import AsyncGenerator
from datetime import UTC, datetime

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.ai.brief_agent import BriefAgent
from app.ai.client import LLMRouter, LLMUsage
from app.api.deps import get_brief_agent
from app.config import settings
from app.db.models import (
    AcquisitionChannel,
    ApprovalStatus,
    Client,
    Company,
    Contact,
    ContactChannel,
    Evidence,
    EvidenceScope,
    FindingSeverity,
    FindingType,
    FollowUp,
    Opportunity,
    OpportunityState,
    OpportunityStatus,
    Outcome,
    OutreachMessage,
    Person,
    PersonaType,
    PriorityTier,
    Project,
    Signal,
    SignalCategory,
    TechnicalFinding,
    VerificationStatus,
)
from app.db.seed import seed_registry
from app.db.session import get_db
from app.main import app


class _MockBriefLLMProvider:
    """Offline mock LLM provider returning a structured pre-call brief."""

    async def complete_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        response_schema: dict,
        tier: str = "reasoning",
        model: str | None = None,
    ) -> tuple[str, LLMUsage]:
        _ = (system_prompt, user_prompt, response_schema, tier, model)
        payload = {
            "executive_summary": (
                "Target uses static AWS keys in GitHub Actions deploy workflow; "
                "OIDC federation eliminates long-lived secret exposure."
            ),
            "observed_gaps": [
                "Static AWS_ACCESS_KEY_ID referenced in .github/workflows/deploy.yml",
            ],
            "discovery_questions": [
                "Which AWS account handles production ECS deploys?",
                "Who reviews IAM role trust policy PRs on the target repository?",
            ],
            "recommended_proof_asset": "modules/aws-oidc-federation",
        }
        return (
            json.dumps(payload),
            LLMUsage(
                provider="mock",
                model="mock-reasoning",
                input_tokens=60,
                output_tokens=55,
                total_tokens=115,
            ),
        )


def _auth_headers() -> dict[str, str]:
    return {"X-Operator-Token": settings.OPERATOR_SECRET_KEY}


@pytest_asyncio.fixture
async def lifecycle_ctx() -> AsyncGenerator[tuple[AsyncClient, AsyncSession], None]:
    """Provide an HTTPX AsyncClient backed by a rolled-back transaction."""
    test_engine = create_async_engine(settings.DATABASE_URL, poolclass=NullPool)
    async with test_engine.connect() as conn:
        outer_tx = await conn.begin()
        async with AsyncSession(
            bind=conn,
            expire_on_commit=False,
            join_transaction_mode="create_savepoint",
        ) as session:
            await seed_registry(session)

            async def _override_get_db() -> AsyncGenerator[AsyncSession, None]:
                yield session

            def _override_get_brief_agent() -> BriefAgent:
                return BriefAgent(router=LLMRouter(provider=_MockBriefLLMProvider()))

            app.dependency_overrides[get_db] = _override_get_db
            app.dependency_overrides[get_brief_agent] = _override_get_brief_agent
            try:
                transport = ASGITransport(app=app)
                async with AsyncClient(
                    transport=transport, base_url="http://test"
                ) as client:
                    yield client, session
            finally:
                app.dependency_overrides.clear()
        await outer_tx.rollback()
    await test_engine.dispose()


async def _seed_opportunity_with_outreach(
    db: AsyncSession,
    *,
    domain: str,
    company_name: str,
    channel_code: str = "GITHUB_INTEL",
    score: float = 88.0,
) -> tuple[Company, Opportunity, OutreachMessage]:
    now = datetime(2026, 11, 27, 21, 0, 0, tzinfo=UTC)
    channel = await db.scalar(
        select(AcquisitionChannel).where(AcquisitionChannel.code == channel_code)
    )
    assert channel is not None

    slug = domain.split(".", 1)[0]
    company = Company(
        canonical_domain=domain,
        name=company_name,
        github_org=slug,
        employee_count_est=28,
        country_code="US",
        tech_stack={"is_b2b_saas": True, "aws": True, "github": True},
    )
    db.add(company)
    await db.flush()

    person = Person(
        company_id=company.id,
        full_name="Alex Rivera",
        role_title="VP Engineering",
        persona_type=PersonaType.CTO,
    )
    db.add(person)
    await db.flush()

    contact = Contact(
        person_id=person.id,
        channel=ContactChannel.EMAIL,
        contact_value=f"alex@{domain}",
        confidence_score=0.95,
        verification_status=VerificationStatus.VERIFIED,
    )
    db.add(contact)
    await db.flush()

    opp = Opportunity(
        company_id=company.id,
        channel_id=channel.id,
        state=OpportunityState.QUALIFIED_OPPORTUNITY,
        status=OpportunityStatus.SCORED,
        priority_tier=PriorityTier.A,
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
        source_url=f"https://github.com/{slug}/api/blob/main/.github/workflows/deploy.yml",
        evidence_scope=EvidenceScope.PUBLIC_REPO_INDICATOR,
        raw_excerpt="aws-access-key-id: ${{ secrets.AWS_ACCESS_KEY_ID }}",
        content_hash=hashlib.sha256(f"{domain}-{uuid.uuid4()}".encode()).hexdigest(),
        captured_at=now,
    )
    db.add(ev)
    await db.flush()

    db.add(
        TechnicalFinding(
            evidence_id=ev.id,
            company_id=company.id,
            repo_name=f"{slug}/api",
            file_path=".github/workflows/deploy.yml",
            finding_type=FindingType.STATIC_AWS_CREDENTIALS,
            severity=FindingSeverity.CRITICAL,
        )
    )
    await db.flush()

    msg = OutreachMessage(
        opportunity_id=opp.id,
        person_id=person.id,
        contact_id=contact.id,
        workflow_type="angle_1_direct_technical",
        subject_line="Static AWS credentials in .github/workflows/deploy.yml",
        body_text=(
            f"Hi Alex — noticed {slug}/api references static AWS credentials in "
            ".github/workflows/deploy.yml. Moving to OIDC removes long-lived keys."
        ),
        candidate_rank=1,
        selection_rationale="Verified static AWS credential observation.",
        grounded_evidence_ids=[str(ev.id)],
        grounding_verified=True,
        approval_status=ApprovalStatus.PENDING_APPROVAL,
        approved_by_human_at=None,
        sent_at=None,
    )
    db.add(msg)
    await db.commit()
    return company, opp, msg


@pytest.mark.asyncio
async def test_followup_cadence_approval_gate_and_reply_cancellation(
    lifecycle_ctx: tuple[AsyncClient, AsyncSession],
) -> None:
    """Verify Day-3/7/11 scheduling, 403 gate on unapproved follow-up, and cancellation."""
    client, db = lifecycle_ctx
    _company, opp, msg = await _seed_opportunity_with_outreach(
        db,
        domain="cadencecorp.io",
        company_name="Cadence Corp",
    )

    # Approve and send initial outreach -> schedules 3 PENDING_APPROVAL follow-ups.
    r_approve = await client.post(
        f"/api/v1/outreach/{msg.id}/approve",
        headers=_auth_headers(),
        json={"notes": "Approved for cadence test"},
    )
    assert r_approve.status_code == 200

    r_send = await client.post(
        f"/api/v1/outreach/{msg.id}/send",
        headers=_auth_headers(),
    )
    assert r_send.status_code == 200
    send_body = r_send.json()
    sent_at = datetime.fromisoformat(send_body["sent_at"])

    r_followups = await client.get(
        "/api/v1/follow-ups",
        headers=_auth_headers(),
        params={"opportunity_id": str(opp.id)},
    )
    assert r_followups.status_code == 200
    followups = r_followups.json()
    assert [f["step_number"] for f in followups] == [1, 2, 3]
    for expected_days, item in zip((3, 7, 11), followups, strict=True):
        assert item["approval_status"] == "PENDING_APPROVAL"
        assert item["approved_by_human_at"] is None
        assert item["sent_at"] is None
        scheduled_for = datetime.fromisoformat(item["scheduled_for"])
        delta_days = (scheduled_for - sent_at).total_seconds() / 86400.0
        assert abs(delta_days - expected_days) < 0.05

    step1_id = followups[0]["id"]
    step2_id = followups[1]["id"]
    step3_id = followups[2]["id"]

    # Mandatory human approval gate: unapproved follow-up send MUST return 403.
    r_blocked = await client.post(
        f"/api/v1/follow-ups/{step1_id}/send",
        headers=_auth_headers(),
    )
    assert r_blocked.status_code == 403

    # Approve step 1, then send it -> returns 200 and records sent_at.
    r_fu_approve = await client.post(
        f"/api/v1/follow-ups/{step1_id}/approve",
        headers=_auth_headers(),
        json={"body_text": "Quick bump on the OIDC PR benchmark for Cadence Corp."},
    )
    assert r_fu_approve.status_code == 200
    assert r_fu_approve.json()["approval_status"] == "APPROVED"
    assert r_fu_approve.json()["approved_by_human_at"] is not None

    r_fu_send = await client.post(
        f"/api/v1/follow-ups/{step1_id}/send",
        headers=_auth_headers(),
    )
    assert r_fu_send.status_code == 200
    assert r_fu_send.json()["approval_status"] == "SENT"
    assert r_fu_send.json()["sent_at"] is not None

    # Transitioning opportunity to REPLIED cancels remaining unsent follow-ups (steps 2 & 3).
    opp_id = opp.id
    r_reply = await client.patch(
        f"/api/v1/opportunities/{opp_id}/status",
        headers=_auth_headers(),
        json={"status": "REPLIED"},
    )
    assert r_reply.status_code == 200

    db.expire_all()
    rows = (
        await db.scalars(
            select(FollowUp)
            .where(FollowUp.opportunity_id == opp_id)
            .order_by(FollowUp.step_number.asc())
        )
    ).all()
    status_by_id = {str(r.id): r.approval_status for r in rows}
    assert status_by_id[step1_id] == ApprovalStatus.SENT
    assert status_by_id[step2_id] == ApprovalStatus.REJECTED
    assert status_by_id[step3_id] == ApprovalStatus.REJECTED


@pytest.mark.asyncio
async def test_partnerships_deal_lifecycle_and_analytics_overview(
    lifecycle_ctx: tuple[AsyncClient, AsyncSession],
) -> None:
    """Verify full deal lifecycle (call -> proposal -> close-won), partnerships, and ROI metrics."""
    client, db = lifecycle_ctx

    # 1. Create and update a boutique partnership.
    r_partner = await client.post(
        "/api/v1/partnerships",
        headers=_auth_headers(),
        json={
            "company_name": "Northstar vCISO Advisory",
            "canonical_domain": "northstar-vciso.io",
            "partner_type": "VCISO_FIRM",
            "wholesale_rate_usd": 350.0,
            "nda_signed": False,
            "status": "NDA_PENDING",
        },
    )
    assert r_partner.status_code == 201
    partner = r_partner.json()
    assert partner["wholesale_rate_usd"] == 350.0
    assert partner["nda_signed"] is False

    r_partner_patch = await client.patch(
        f"/api/v1/partnerships/{partner['id']}",
        headers=_auth_headers(),
        json={"nda_signed": True, "status": "ACTIVE", "referrals_count": 2},
    )
    assert r_partner_patch.status_code == 200
    assert r_partner_patch.json()["nda_signed"] is True
    assert r_partner_patch.json()["status"] == "ACTIVE"
    assert r_partner_patch.json()["referrals_count"] == 2

    # 2. Seed two opportunities: one closed WON via discovery -> proposal -> close-won,
    # and one still at OUTREACH_SENT so funnel and conversion rate metrics are non-trivial.
    company_won, opp_won, _msg_won = await _seed_opportunity_with_outreach(
        db,
        domain="wondeal.io",
        company_name="WonDeal Systems",
        channel_code="GITHUB_INTEL",
        score=91.0,
    )
    _company_sent, opp_sent, _msg_sent = await _seed_opportunity_with_outreach(
        db,
        domain="sentdeal.io",
        company_name="SentDeal Corp",
        channel_code="COMPLIANCE_CT",
        score=76.0,
    )
    company_won_id = company_won.id
    opp_won_id = opp_won.id
    opp_sent_id = opp_sent.id
    await client.patch(
        f"/api/v1/opportunities/{opp_sent_id}/status",
        headers=_auth_headers(),
        json={"status": "OUTREACH_SENT"},
    )

    # Stage 1: Discovery call (generates 1-page pre-call brief & sets CALL_BOOKED).
    r_call = await client.post(
        f"/api/v1/opportunities/{opp_won_id}/discovery-call",
        headers=_auth_headers(),
        json={"call_notes": "Confirmed ECS production deploy uses static key."},
    )
    assert r_call.status_code == 201
    call_data = r_call.json()
    assert "WonDeal Systems" in call_data["pre_call_brief_md"]
    assert "aws-oidc-federation" in call_data["pre_call_brief_md"]

    # Stage 2: Proposal (locked Founding $500 SOW & sets PROPOSAL_SENT).
    r_prop = await client.post(
        f"/api/v1/opportunities/{opp_won_id}/proposal",
        headers=_auth_headers(),
        json={"package_tier": "founding", "mark_sent": True},
    )
    assert r_prop.status_code == 201
    prop_data = r_prop.json()
    assert prop_data["amount_usd"] == 500.0
    assert prop_data["status"] == "SENT"
    assert "$500 USD flat" in prop_data["sow_markdown"]
    assert "Explicit Exclusions" in prop_data["sow_markdown"]

    # Stage 3: Close-Won -> creates Client, Project, Outcome and marks WON.
    r_close = await client.post(
        f"/api/v1/opportunities/{opp_won_id}/close-won",
        headers=_auth_headers(),
        json={
            "revenue_usd": 500.0,
            "hours_spent": 4.0,
            "target_repo": "wondeal/api",
            "pr_url": "https://github.com/wondeal/api/pull/42",
            "verification_passed": True,
            "proposal_id": prop_data["id"],
            "testimonial_status": "REQUESTED",
        },
    )
    assert r_close.status_code == 201
    close_data = r_close.json()
    assert close_data["client"]["company_id"] == str(company_won_id)
    assert close_data["client"]["total_paid_usd"] == 500.0
    assert close_data["project"]["target_repo"] == "wondeal/api"
    assert close_data["project"]["verification_passed"] is True
    assert close_data["outcome"]["result"] == "WON"
    assert close_data["outcome"]["revenue_usd"] == 500.0
    assert close_data["outcome"]["hours_spent"] == 4.0

    # Verify DB records exist.
    db.expire_all()
    client_row = await db.scalar(select(Client).where(Client.company_id == company_won_id))
    assert client_row is not None
    project_row = await db.scalar(select(Project).where(Project.client_id == client_row.id))
    outcome_row = await db.scalar(select(Outcome).where(Outcome.opportunity_id == opp_won_id))
    assert project_row is not None and project_row.pr_url == "https://github.com/wondeal/api/pull/42"
    assert outcome_row is not None and outcome_row.result == "WON"

    # Verify pipeline endpoint lists the created records.
    r_pipeline = await client.get("/api/v1/pipeline", headers=_auth_headers())
    assert r_pipeline.status_code == 200
    pipeline = r_pipeline.json()
    assert len(pipeline["discovery_calls"]) >= 1
    assert len(pipeline["proposals"]) >= 1
    assert len(pipeline["projects"]) >= 1
    assert len(pipeline["clients"]) >= 1
    assert len(pipeline["outcomes"]) >= 1

    # Verify analytics overview computes accurate funnel, channel breakdown, and hourly rate.
    r_analytics = await client.get("/api/v1/analytics/overview", headers=_auth_headers())
    assert r_analytics.status_code == 200
    analytics = r_analytics.json()
    assert analytics["total_opportunities"] == 2
    assert analytics["funnel_counts"]["WON"] == 1
    assert analytics["funnel_counts"]["OUTREACH_SENT"] == 1
    assert analytics["won_deals_count"] == 1
    assert analytics["total_revenue_usd"] == 500.0
    assert analytics["total_hours_spent"] == 4.0
    assert analytics["effective_hourly_rate"] == 125.0

    channels_by_code = {ch["channel_code"]: ch for ch in analytics["channels"]}
    assert channels_by_code["GITHUB_INTEL"]["opportunities_count"] == 1
    assert channels_by_code["GITHUB_INTEL"]["won_count"] == 1
    assert channels_by_code["GITHUB_INTEL"]["conversion_rate"] == 1.0
    assert channels_by_code["GITHUB_INTEL"]["revenue_usd"] == 500.0
    assert channels_by_code["COMPLIANCE_CT"]["opportunities_count"] == 1
    assert channels_by_code["COMPLIANCE_CT"]["won_count"] == 0
