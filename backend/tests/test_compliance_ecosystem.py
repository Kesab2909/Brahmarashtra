"""Unit tests for Batch 2 compliance, funding, vCISO, partner directory, and security.txt."""

from __future__ import annotations

import uuid
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from httpx import ASGITransport, AsyncClient

from app.config import settings
from app.connectors.compliance_ecosystem import (
    ComplianceEcosystemConnector,
    resolve_security_txt_contact,
)
from app.db.models import (
    Company,
    Opportunity,
    OpportunityState,
    OpportunityStatus,
    PriorityTier,
    Signal,
    SignalCategory,
)
from app.db.session import get_db
from app.main import app


@pytest.mark.asyncio
async def test_compliance_ecosystem_pipelines_6_to_10() -> None:
    """Verify Trust Center SOC 2, Funding, vCISO roles, Partner Directory, and security.txt."""
    now = datetime.now(UTC)

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "crt.sh/" in url:
            return httpx.Response(
                200,
                json=[{"common_name": "trust.novapay.io"}],
            )
        if url.startswith("https://trust.novapay.io"):
            return httpx.Response(
                200,
                text=(
                    "<html><body><h1>NovaPay Trust Center</h1>"
                    "<p>SOC 2 In Progress</p></body></html>"
                ),
            )
        if url == "https://novapay.io/.well-known/security.txt":
            return httpx.Response(
                200,
                text="Contact: mailto:security@novapay.io\nExpires: 2027-01-01T00:00:00Z\n",
            )
        if "techcrunch.com/category/startups/feed/" in url:
            return httpx.Response(
                200,
                text="""<?xml version="1.0" encoding="UTF-8"?>
                <rss version="2.0"><channel>
                  <item>
                    <title>CloudMesh raises $8M Seed round for AWS AI infrastructure</title>
                    <link>https://techcrunch.com/2026/12/08/cloudmesh-seed</link>
                    <description>CloudMesh builds Kubernetes and Terraform guardrails.</description>
                  </item>
                </channel></rss>""",
            )
        if "hn.algolia.com/api/v1/search_by_date" in url:
            if "Launch+HN" in url or "Launch%20HN" in url:
                return httpx.Response(
                    200,
                    json={
                        "hits": [
                            {
                                "objectID": "99100",
                                "title": "Launch HN: KubeShield (YC) - Series A Cloud Security",
                                "story_text": "Automated AWS IAM & GitHub Actions hardening.",
                                "url": "https://kubeshield.io",
                                "created_at": now.isoformat(),
                            }
                        ]
                    },
                )
            return httpx.Response(200, json={"hits": []})
        if url == "https://kubeshield.io/.well-known/security.txt":
            return httpx.Response(200, text="Contact: https://kubeshield.io/security\n")
        if "boards-api.greenhouse.io/v1/boards/vanta/jobs" in url:
            return httpx.Response(
                200,
                json={
                    "jobs": [
                        {
                            "id": 301,
                            "title": "Fractional vCISO & SOC 2 Compliance Engineer (Contract)",
                            "absolute_url": "https://boards.greenhouse.io/vanta/jobs/301",
                            "content": "Help customers pass SOC 2 and AWS IAM audits.",
                        }
                    ]
                },
            )
        if "vanta.com/partners" in url:
            return httpx.Response(
                200,
                text="""
                <div class="partner-card">
                  <a href="https://shieldaudit.io">ShieldAudit Boutique</a>
                </div>
                """,
            )
        if url == "https://shieldaudit.io/.well-known/security.txt":
            return httpx.Response(200, text="Contact: mailto:audit@shieldaudit.io\n")
        return httpx.Response(404)

    connector = ComplianceEcosystemConnector(transport=httpx.MockTransport(handler))
    payloads = await connector.fetch_new(now - timedelta(days=1))

    by_source: dict[str, list[Any]] = {}
    for p in payloads:
        by_source.setdefault(p.source_name, []).append(p)

    # Pipeline 6 + 10: Trust Center SOC 2 In Progress + security.txt
    tc = by_source["trust_center"][0]
    assert tc.domain_hint == "novapay.io"
    assert tc.structured_data["opportunity_type"] == "freelance"
    assert tc.structured_data["raw_metadata"]["security_contact"] == "security@novapay.io"

    # Pipeline 7: Funding RSS + Launch HN
    tc_fund = by_source["funding_intel"][0]
    assert tc_fund.structured_data["raw_metadata"]["signal"] == "recent_funding"
    assert "Seed" in tc_fund.structured_data["raw_metadata"]["funding_stage"]
    hn_fund = by_source["hn_algolia"][0]
    assert hn_fund.structured_data["raw_metadata"]["funding_stage"] == "Series A"
    assert (
        hn_fund.structured_data["raw_metadata"]["security_contact"]
        == "https://kubeshield.io/security"
    )

    # Pipeline 8: vCISO / SOC 2 contractor role
    vciso = by_source["greenhouse"][0]
    assert vciso.signal_type == "vciso_contractor_role"
    assert "vCISO" in vciso.structured_data["job_title"]

    # Pipeline 9: Partner Directory Harvester -> PARTNER_DIRECTORY
    partner = by_source["compliance_partners"][0]
    assert partner.structured_data["opportunity_type"] == "PARTNER_DIRECTORY"
    assert partner.structured_data["channel"] == "compliance_partners"
    assert partner.structured_data["raw_metadata"]["security_contact"] == "audit@shieldaudit.io"


@pytest.mark.asyncio
async def test_resolve_security_txt_contact_helper() -> None:
    """Verify resolve_security_txt_contact parses Contact: lines and ignores invalid domains."""
    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://acme.io/.well-known/security.txt":
            return httpx.Response(
                200,
                text="Contact: mailto:sec@acme.io\nContact: https://acme.io/vuln\n",
            )
        return httpx.Response(404)

    contacts = await resolve_security_txt_contact(
        "acme.io", transport=httpx.MockTransport(handler)
    )
    assert contacts == ["sec@acme.io", "https://acme.io/vuln"]
    assert await resolve_security_txt_contact("unverified:x") == []


class _FakeResult:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def all(self) -> list[Any]:
        return self._rows


class _FakePartnerFeedSession:
    def __init__(self, opp_rows: list[Any], sig_rows: list[Any], ev_rows: list[Any]) -> None:
        self._opp_rows = opp_rows
        self._sig_rows = sig_rows
        self._ev_rows = ev_rows

    async def execute(self, stmt: Any) -> _FakeResult:
        sql = str(stmt)
        if "FROM acquisition_channels" in sql:
            return _FakeResult([("MARKETPLACE",), ("PARTNER_DIR",)])
        if "FROM sources" in sql:
            return _FakeResult([])
        if "FROM signals" in sql:
            return _FakeResult(self._sig_rows)
        if "FROM evidence" in sql and "GROUP BY" not in sql:
            return _FakeResult(self._ev_rows)
        if "GROUP BY evidence.company_id" in sql or "GROUP BY outreach_messages" in sql:
            return _FakeResult([])
        return _FakeResult(self._opp_rows)


@pytest.mark.asyncio
async def test_feed_excludes_compliance_partners_directory_rows() -> None:
    """Verify /api/v1/opportunities and /channels exclude compliance_partners rows."""
    now = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
    comp_id = uuid.uuid4()
    opp_id = uuid.uuid4()
    sig_id = uuid.uuid4()
    partner_comp = Company(
        id=comp_id,
        canonical_domain="shieldaudit.io",
        name="ShieldAudit Boutique",
        tech_stack={},
        is_disqualified=False,
    )
    partner_opp = Opportunity(
        id=opp_id,
        company_id=comp_id,
        state=OpportunityState.QUALIFIED_OPPORTUNITY,
        priority_tier=PriorityTier.A,
        total_score=90.0,
        status=OpportunityStatus.SCORED,
        opportunity_type="PARTNER_DIRECTORY",
        created_at=now,
        updated_at=now,
    )
    partner_sig = Signal(
        id=sig_id,
        opportunity_id=opp_id,
        company_id=comp_id,
        signal_type="compliance_partner_directory",
        signal_category=SignalCategory.ACTIVE_DEMAND,
        detected_at=now,
    )
    partner_ev = (
        sig_id,
        comp_id,
        "https://shieldaudit.io",
        {"platform": "compliance_partners"},
        "compliance_partners",
    )
    fake_db = _FakePartnerFeedSession(
        [(partner_opp, partner_comp, None)],
        [(partner_sig, "compliance_partners")],
        [partner_ev],
    )

    async def _override_get_db() -> AsyncGenerator[_FakePartnerFeedSession, None]:
        yield fake_db

    app.dependency_overrides[get_db] = _override_get_db
    headers = {"X-Operator-Token": settings.OPERATOR_SECRET_KEY}
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            res = await client.get("/api/v1/opportunities", headers=headers)
            assert res.status_code == 200
            assert res.json()["total"] == 0

            ch_res = await client.get("/api/v1/opportunities/channels", headers=headers)
            assert ch_res.status_code == 200
            assert ch_res.json()["total"] == 0
    finally:
        app.dependency_overrides.clear()
