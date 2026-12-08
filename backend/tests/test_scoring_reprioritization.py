"""Unit tests for scoring reprioritization (forums capped <= 58, direct buyers >= 72)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient

from app.config import settings
from app.db.models import (
    Company,
    Evidence,
    EvidenceScope,
    Opportunity,
    OpportunityState,
    OpportunityStatus,
    PriorityTier,
    Signal,
    SignalCategory,
)
from app.main import app
from app.pipeline.scorer import score_opportunity


class _FakeScalarResult:
    def __init__(self, items: list[Any]) -> None:
        self._items = items

    def all(self) -> list[Any]:
        return self._items


class _FakeScorerDb:
    def __init__(
        self,
        *,
        company: Company,
        opportunity: Opportunity,
        signals: list[Signal],
        evidences: list[Evidence],
    ) -> None:
        self.company = company
        self.opportunity = opportunity
        self.signals = signals
        self.evidences = evidences
        self.added: list[Any] = []

    async def get(self, model: Any, _ident: Any) -> Any:
        if model is Opportunity:
            return self.opportunity
        if model is Company:
            return self.company
        return None

    async def scalars(self, stmt: Any) -> _FakeScalarResult:
        sql = str(stmt)
        if "FROM signals" in sql:
            return _FakeScalarResult(self.signals)
        if "FROM technical_findings" in sql:
            return _FakeScalarResult([])
        if "FROM evidence" in sql:
            return _FakeScalarResult(self.evidences)
        if "FROM contacts" in sql:
            return _FakeScalarResult([])
        return _FakeScalarResult([])

    def add(self, obj: Any) -> None:
        self.added.append(obj)

    async def flush(self) -> None:
        return None

    async def commit(self) -> None:
        return None


@pytest.mark.asyncio
async def test_generic_reddit_and_hn_forum_posts_capped_at_58_tier_b() -> None:
    """Verify generic Reddit/HN posts (even with <5m_SNIPER) never reach Tier A."""
    now = datetime.now(UTC)
    for platform in ("reddit", "hacker_news", "f5bot_reddit", "f5bot_hn"):
        comp_id = uuid.uuid4()
        opp_id = uuid.uuid4()
        comp = Company(
            id=comp_id,
            canonical_domain=f"unverified:{platform}-1",
            name=f"{platform} Thread",
            employee_count_est=25,
            country_code="US",
            tech_stack={"is_b2b_saas": True, "aws": True, "github": True},
            is_disqualified=False,
        )
        opp = Opportunity(
            id=opp_id,
            company_id=comp_id,
            state=OpportunityState.POTENTIAL_SIGNAL,
            status=OpportunityStatus.NEW,
            dedup_key=f"test:{opp_id}",
        )
        sig = Signal(
            id=uuid.uuid4(),
            opportunity_id=opp_id,
            company_id=comp_id,
            signal_type="marketplace_alert_lead",
            signal_category=SignalCategory.ACTIVE_DEMAND,
            detected_at=now,
        )
        ev = Evidence(
            id=uuid.uuid4(),
            company_id=comp_id,
            evidence_scope=EvidenceScope.PUBLIC_FORUM_POST,
            raw_excerpt="Discussion about AWS OIDC",
            structured_data={
                "platform": platform,
                "channel": platform,
                "sniper_tier": "<5m_SNIPER",
                "keywords": ["AWS", "OIDC"],
            },
            captured_at=now,
        )
        db = _FakeScorerDb(company=comp, opportunity=opp, signals=[sig], evidences=[ev])
        breakdown = await score_opportunity(db, opp_id, reference_time=now)  # type: ignore[arg-type]
        assert breakdown.total_score <= 58.0
        assert breakdown.priority_tier != PriorityTier.A


@pytest.mark.asyncio
async def test_direct_buyer_channels_surface_in_priority_a() -> None:
    """Verify Upwork/StackOverflow/TrustCenter/vCISO direct buyers score >= 72 Tier A."""
    now = datetime.now(UTC)
    for channel, sig_type, extra in (
        (
            "upwork",
            "freelance_marketplace_lead",
            {"payment_verified": True, "raw_metadata": {"has_budget": True}},
        ),
        (
            "stackoverflow",
            "qa_error_pain",
            {"urgency": "high", "raw_metadata": {"urgency": "high"}},
        ),
        ("trust_center", "trust_center_soc2_in_progress", {}),
        ("greenhouse", "vciso_contractor_role", {}),
    ):
        comp_id = uuid.uuid4()
        opp_id = uuid.uuid4()
        comp = Company(
            id=comp_id,
            canonical_domain=f"unverified:{channel}-1",
            name=f"{channel} Buyer",
            tech_stack={"is_b2b_saas": True, "aws": True},
            is_disqualified=False,
        )
        opp = Opportunity(
            id=opp_id,
            company_id=comp_id,
            state=OpportunityState.POTENTIAL_SIGNAL,
            status=OpportunityStatus.NEW,
            dedup_key=f"test:{opp_id}",
        )
        sig = Signal(
            id=uuid.uuid4(),
            opportunity_id=opp_id,
            company_id=comp_id,
            signal_type=sig_type,
            signal_category=SignalCategory.ACTIVE_DEMAND,
            detected_at=now,
        )
        ev = Evidence(
            id=uuid.uuid4(),
            company_id=comp_id,
            evidence_scope=EvidenceScope.MARKETPLACE_LISTING,
            raw_excerpt="Need AWS OIDC & SOC 2 help",
            structured_data={"platform": channel, "channel": channel, **extra},
            captured_at=now,
        )
        db = _FakeScorerDb(company=comp, opportunity=opp, signals=[sig], evidences=[ev])
        breakdown = await score_opportunity(db, opp_id, reference_time=now)  # type: ignore[arg-type]
        assert breakdown.total_score >= 72.0
        assert breakdown.priority_tier == PriorityTier.A


@pytest.mark.asyncio
async def test_run_discovery_endpoint_requires_auth_and_queues_jobs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify POST /api/v1/opportunities/run-discovery triggers enqueue_startup_sync_jobs."""
    called = {"count": 0}

    async def _fake_enqueue() -> None:
        called["count"] += 1

    import app.workers.scheduler as scheduler_mod

    monkeypatch.setattr(scheduler_mod, "enqueue_startup_sync_jobs", _fake_enqueue)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        unauth = await client.post("/api/v1/opportunities/run-discovery")
        assert unauth.status_code == 401

        res = await client.post(
            "/api/v1/opportunities/run-discovery",
            headers={"X-Operator-Token": settings.OPERATOR_SECRET_KEY},
        )
        assert res.status_code == 200
        assert res.json()["status"] == "queued"
        assert called["count"] == 1
