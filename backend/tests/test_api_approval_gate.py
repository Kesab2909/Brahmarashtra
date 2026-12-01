"""End-to-end API tests for operator auth, grounding gate, suppression, and send lock."""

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

from app.ai.client import LLMRouter, LLMUsage
from app.ai.outreach_agent import OutreachAgent
from app.api.deps import get_outreach_agent
from app.config import settings
from app.db.models import (
    ActivityActor,
    ActivityLog,
    ApprovalStatus,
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
    OutreachMessage,
    Person,
    PersonaType,
    PriorityTier,
    Signal,
    SignalCategory,
    TechnicalFinding,
    VerificationStatus,
)
from app.db.seed import seed_registry
from app.db.session import get_db
from app.main import app
from app.services.mailer import dispatch_approved_message


class _MockOutreachLLMProvider:
    """Offline mock LLM provider returning valid grounded 3-angle outreach."""

    def __init__(self, evidence_id: str) -> None:
        self._evidence_id = evidence_id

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
            "candidates": [
                {
                    "workflow_type": "angle_1_direct_technical",
                    "subject_line": "Static AWS key in .github/workflows/deploy.yml",
                    "body_text": (
                        "Hi Maya — noticed gatecorp/infra references aws-access-key-id in "
                        ".github/workflows/deploy.yml. Moving to GitHub OIDC removes long-lived "
                        "keys. Happy to share a sample PR?"
                    ),
                    "candidate_rank": 1,
                    "selection_rationale": "Direct workflow observation.",
                    "grounded_evidence_ids": [self._evidence_id],
                },
                {
                    "workflow_type": "angle_2_zero_friction_pr",
                    "subject_line": "OIDC PR for gatecorp/infra",
                    "body_text": (
                        "Spotted static AWS credentials in .github/workflows/deploy.yml on "
                        "gatecorp/infra. We can ship a clean OIDC PR with verification tests "
                        "in 5 business days."
                    ),
                    "candidate_rank": 2,
                    "selection_rationale": "Zero-friction PR offer.",
                    "grounded_evidence_ids": [self._evidence_id],
                },
            ]
        }
        return (
            json.dumps(payload),
            LLMUsage(
                provider="mock",
                model="mock-reasoning",
                input_tokens=80,
                output_tokens=70,
                total_tokens=150,
            ),
        )


@pytest_asyncio.fixture
async def api_ctx() -> AsyncGenerator[tuple[AsyncClient, AsyncSession], None]:
    """Provide an HTTPX AsyncClient wired to a rolled-back transactional AsyncSession."""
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

            app.dependency_overrides[get_db] = _override_get_db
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


async def _seed_prospect(
    db: AsyncSession,
    *,
    score: float = 84.0,
    tier: PriorityTier = PriorityTier.A,
    domain: str = "gatecorp.io",
    github_org: str | None = None,
    company_name: str | None = None,
) -> tuple[Company, Opportunity, Evidence, OutreachMessage]:
    now = datetime(2026, 11, 27, 20, 0, 0, tzinfo=UTC)
    slug = github_org or domain.split(".", 1)[0]
    company = Company(
        canonical_domain=domain,
        name=company_name or f"{slug.title()} Inc.",
        github_org=slug,
        employee_count_est=32,
        country_code="US",
        tech_stack={"is_b2b_saas": True, "aws": True, "github": True, "terraform": True},
    )
    db.add(company)
    await db.flush()

    person = Person(
        company_id=company.id,
        full_name="Maya Lin",
        role_title="CTO",
        persona_type=PersonaType.CTO,
    )
    db.add(person)
    await db.flush()

    contact = Contact(
        person_id=person.id,
        channel=ContactChannel.EMAIL,
        contact_value=f"maya@{domain}",
        confidence_score=0.95,
        verification_status=VerificationStatus.VERIFIED,
    )
    db.add(contact)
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
        source_url="https://github.com/gatecorp/infra/blob/main/.github/workflows/deploy.yml",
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
            repo_name="gatecorp/infra",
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
        subject_line="Static AWS key in .github/workflows/deploy.yml",
        body_text=(
            "Hi Maya — noticed gatecorp/infra uses static AWS keys in "
            ".github/workflows/deploy.yml. Moving to OIDC removes long-lived secrets. "
            "Open to a sample PR?"
        ),
        candidate_rank=1,
        selection_rationale="Direct public finding.",
        grounded_evidence_ids=[str(ev.id)],
        grounding_verified=True,
        approval_status=ApprovalStatus.PENDING_APPROVAL,
        approved_by_human_at=None,
        sent_at=None,
    )
    db.add(msg)
    await db.commit()
    return company, opp, ev, msg


def _auth_headers() -> dict[str, str]:
    return {"X-Operator-Token": settings.OPERATOR_SECRET_KEY}


@pytest.mark.asyncio
async def test_unauthenticated_requests_return_401_and_cookie_login_works(
    api_ctx: tuple[AsyncClient, AsyncSession],
) -> None:
    """Verify unauthenticated callers get 401 and cookie login authenticates."""
    client, _db = api_ctx

    r_opps = await client.get("/api/v1/opportunities")
    r_queue = await client.get("/api/v1/outreach/queue")
    assert r_opps.status_code == 401
    assert r_queue.status_code == 401

    bad_login = await client.post("/api/v1/auth/login", json={"token": "wrong-secret"})
    assert bad_login.status_code == 401

    good_login = await client.post(
        "/api/v1/auth/login", json={"token": settings.OPERATOR_SECRET_KEY}
    )
    assert good_login.status_code == 200
    assert "brahmastra_session" in good_login.cookies

    authed = await client.get("/api/v1/opportunities")
    assert authed.status_code == 200

    logout = await client.post("/api/v1/auth/logout")
    assert logout.status_code == 200
    client.cookies.clear()
    assert (await client.get("/api/v1/outreach/queue")).status_code == 401


@pytest.mark.asyncio
async def test_pending_approval_send_blocked_with_403_and_mailer_guard(
    api_ctx: tuple[AsyncClient, AsyncSession],
) -> None:
    """Verify /send on PENDING_APPROVAL fails with 403 and leaves sent_at None."""
    client, db = api_ctx
    _company, _opp, _ev, msg = await _seed_prospect(db)

    with pytest.raises(PermissionError):
        await dispatch_approved_message(db, msg)

    resp = await client.post(
        f"/api/v1/outreach/{msg.id}/send", headers=_auth_headers()
    )
    assert resp.status_code == 403

    await db.refresh(msg)
    assert msg.sent_at is None
    assert msg.approval_status == ApprovalStatus.PENDING_APPROVAL


@pytest.mark.asyncio
async def test_human_edit_enforces_grounding_gate_422_and_resets_approval(
    api_ctx: tuple[AsyncClient, AsyncSession],
) -> None:
    """Verify PATCH /outreach/{id} rejects banned hype with 422 and resets APPROVED."""
    client, db = api_ctx
    _company, _opp, _ev, msg = await _seed_prospect(db)

    # Approve first, then try invalid edit -> 422
    approve_resp = await client.post(
        f"/api/v1/outreach/{msg.id}/approve", headers=_auth_headers()
    )
    assert approve_resp.status_code == 200

    bad_edit = await client.patch(
        f"/api/v1/outreach/{msg.id}",
        headers=_auth_headers(),
        json={
            "body_text": (
                "Hi Maya — we provide a guaranteed SOC 2 pass for gatecorp/infra "
                "in .github/workflows/deploy.yml."
            )
        },
    )
    assert bad_edit.status_code == 422

    # Valid edit resets approval_status back to PENDING_APPROVAL
    good_edit = await client.patch(
        f"/api/v1/outreach/{msg.id}",
        headers=_auth_headers(),
        json={
            "body_text": (
                "Hi Maya — saw .github/workflows/deploy.yml in gatecorp/infra uses "
                "static AWS keys. Happy to share an OIDC PR?"
            )
        },
    )
    assert good_edit.status_code == 200
    assert good_edit.json()["approval_status"] == "PENDING_APPROVAL"
    assert good_edit.json()["approved_by_human_at"] is None


@pytest.mark.asyncio
async def test_approve_then_send_transitions_opportunity_and_logs_audit(
    api_ctx: tuple[AsyncClient, AsyncSession],
) -> None:
    """Verify /approve -> /send returns 200, sets sent_at, OUTREACH_SENT, and ActivityLog."""
    client, db = api_ctx
    _company, opp, _ev, msg = await _seed_prospect(db)

    # Queue listing shows PENDING_APPROVAL message with nested evidence
    queue_resp = await client.get("/api/v1/outreach/queue", headers=_auth_headers())
    assert queue_resp.status_code == 200
    assert len(queue_resp.json()) == 1
    assert len(queue_resp.json()[0]["evidence"]) == 1

    approve_resp = await client.post(
        f"/api/v1/outreach/{msg.id}/approve", headers=_auth_headers()
    )
    assert approve_resp.status_code == 200
    assert approve_resp.json()["approval_status"] == "APPROVED"
    assert approve_resp.json()["approved_by_human_at"] is not None

    send_resp = await client.post(
        f"/api/v1/outreach/{msg.id}/send", headers=_auth_headers()
    )
    assert send_resp.status_code == 200
    body = send_resp.json()
    assert body["approval_status"] == "SENT"
    assert body["sent_at"] is not None
    assert body["opportunity_status"] == "OUTREACH_SENT"
    assert body["dispatch_mode"] == "MANUAL_DISPATCH_LOGGED"

    await db.refresh(msg)
    await db.refresh(opp)
    assert msg.sent_at is not None
    assert opp.status == OpportunityStatus.OUTREACH_SENT

    logs = (
        await db.scalars(
            select(ActivityLog).where(
                ActivityLog.entity_id == msg.id,
                ActivityLog.actor == ActivityActor.HUMAN_OPERATOR,
            )
        )
    ).all()
    actions = {log.action for log in logs}
    assert {"OUTREACH_APPROVED", "OUTREACH_SENT"}.issubset(actions)


@pytest.mark.asyncio
async def test_suppress_company_blocks_subsequent_send_with_403(
    api_ctx: tuple[AsyncClient, AsyncSession],
) -> None:
    """Verify POST /companies/{id}/suppress blocks future /send attempts with 403."""
    client, db = api_ctx
    company, _opp, _ev, msg = await _seed_prospect(db)

    # Approve message BEFORE suppression
    approve_resp = await client.post(
        f"/api/v1/outreach/{msg.id}/approve", headers=_auth_headers()
    )
    assert approve_resp.status_code == 200

    suppress_resp = await client.post(
        f"/api/v1/companies/{company.id}/suppress", headers=_auth_headers()
    )
    assert suppress_resp.status_code == 200
    assert suppress_resp.json()["is_disqualified"] is True
    assert suppress_resp.json()["disqualification_reason"] == "DO_NOT_CONTACT"

    send_resp = await client.post(
        f"/api/v1/outreach/{msg.id}/send", headers=_auth_headers()
    )
    assert send_resp.status_code == 403
    await db.refresh(msg)
    assert msg.sent_at is None


@pytest.mark.asyncio
async def test_opportunities_detail_filter_status_and_generate_outreach_gating(
    api_ctx: tuple[AsyncClient, AsyncSession],
) -> None:
    """Verify /opportunities filtering, detail payload, status transition, and 422 gating."""
    client, db = api_ctx
    _company, opp_a, ev_a, _msg = await _seed_prospect(db, score=84.0, tier=PriorityTier.A)
    _company_c, opp_c, _ev_c, _msg_c = await _seed_prospect(
        db, score=40.0, tier=PriorityTier.C, domain="lowtier.io"
    )

    app.dependency_overrides[get_outreach_agent] = lambda: OutreachAgent(
        router=LLMRouter(provider=_MockOutreachLLMProvider(str(ev_a.id)))
    )

    # Filtered list
    list_resp = await client.get(
        "/api/v1/opportunities?priority_tier=A&search=gatecorp",
        headers=_auth_headers(),
    )
    assert list_resp.status_code == 200
    assert list_resp.json()["total"] == 1
    assert list_resp.json()["items"][0]["evidence_count"] == 1

    # Detail payload
    detail_resp = await client.get(
        f"/api/v1/opportunities/{opp_a.id}", headers=_auth_headers()
    )
    assert detail_resp.status_code == 200
    detail = detail_resp.json()
    assert len(detail["people"]) == 1
    assert len(detail["contacts"]) == 1
    assert len(detail["evidence"]) == 1
    assert len(detail["technical_findings"]) == 1

    # Generate outreach gated on low score -> 422
    low_gen = await client.post(
        f"/api/v1/opportunities/{opp_c.id}/generate-outreach",
        headers=_auth_headers(),
    )
    assert low_gen.status_code == 422

    # Generate outreach on Priority A -> 200 with PENDING_APPROVAL drafts
    high_gen = await client.post(
        f"/api/v1/opportunities/{opp_a.id}/generate-outreach",
        headers=_auth_headers(),
    )
    assert high_gen.status_code == 200
    assert len(high_gen.json()) == 2
    assert all(m["approval_status"] == "PENDING_APPROVAL" for m in high_gen.json())

    # Status transition
    patch_status = await client.patch(
        f"/api/v1/opportunities/{opp_a.id}/status",
        headers=_auth_headers(),
        json={"status": "CALL_BOOKED"},
    )
    assert patch_status.status_code == 200
    assert patch_status.json()["status"] == "CALL_BOOKED"
