"""Unit tests for Batch 1 automated intent pipelines and payment-verified scoring."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest

from app.connectors.intent_communities import IntentCommunitiesConnector
from app.connectors.stealth_marketplaces import (
    StealthMarketplacesConnector,
    extract_payment_and_budget_metadata,
)


@pytest.mark.asyncio
async def test_intent_communities_pipelines_1_to_4() -> None:
    """Verify StackExchange, Dev.to Q&A RSS, HN/Reddit security-review, and Product Hunt."""
    now = datetime.now(UTC)

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "api.stackexchange.com/2.3/search/excerpts" in url:
            if "site=stackoverflow" in url and "AssumeRoleWithWebIdentity" in url:
                return httpx.Response(
                    200,
                    json={
                        "items": [
                            {
                                "question_id": 789001,
                                "title": "GitHub Actions AssumeRoleWithWebIdentity OIDC error",
                                "excerpt": "Failing id-token write AWS IAM role assumption.",
                                "is_answered": False,
                                "creation_date": int(now.timestamp()),
                                "tags": ["aws", "github-actions", "oidc"],
                            }
                        ]
                    },
                )
            if "site=serverfault" in url and "Vanta" in url:
                return httpx.Response(
                    200,
                    json={
                        "items": [
                            {
                                "question_id": 112233,
                                "title": "Vanta AWS IAM least-privilege check failing",
                                "excerpt": "Need remediation for SOC 2 Vanta AWS connector.",
                                "is_answered": True,
                                "creation_date": int(now.timestamp()),
                                "tags": ["aws", "vanta", "soc2"],
                            }
                        ]
                    },
                )
            return httpx.Response(200, json={"items": []})

        if "dev.to/feed/tag/githubactions" in url:
            return httpx.Response(
                200,
                text="""<?xml version="1.0" encoding="UTF-8"?>
                <rss version="2.0"><channel>
                  <item>
                    <title>GitHub Actions OIDC AssumeRoleWithWebIdentity 403 issue</title>
                    <link>https://dev.to/cloudeng/oidc-403-issue</link>
                    <description>Troubleshooting OIDC id-token AWS IAM error in CI/CD.</description>
                  </item>
                  <item>
                    <title>My favorite VS Code theme</title>
                    <link>https://dev.to/dev/vscode-theme</link>
                    <description>Just sharing colors.</description>
                  </item>
                </channel></rss>""",
            )
        if "dev.to/feed/tag/" in url:
            return httpx.Response(200, text="<rss><channel></channel></rss>")

        if "hn.algolia.com/api/v1/search_by_date" in url:
            if "security+questionnaire" in url or "security%20questionnaire" in url:
                return httpx.Response(
                    200,
                    json={
                        "hits": [
                            {
                                "objectID": "42001",
                                "title": (
                                    "Ask HN: First enterprise customer security questionnaire "
                                    "& SOC 2"
                                ),
                                "story_text": (
                                    "Should we use Vanta or Drata for AWS SOC 2 compliance?"
                                ),
                                "author": "startup_founder",
                                "created_at": now.isoformat(),
                            }
                        ]
                    },
                )
            return httpx.Response(200, json={"hits": []})

        if "reddit.com/search.json" in url:
            if "pass+SOC+2" in url or "pass%20SOC%202" in url:
                return httpx.Response(
                    200,
                    json={
                        "data": {
                            "children": [
                                {
                                    "data": {
                                        "id": "rd_soc2",
                                        "title": "Need help to pass SOC 2 and Drata audit on AWS",
                                        "selftext": (
                                            "Enterprise customer wants security review in 30 days."
                                        ),
                                        "permalink": "/r/startups/comments/rd_soc2/pass_soc2/",
                                        "author": "saas_cto",
                                        "subreddit": "startups",
                                        "created_utc": int(now.timestamp()),
                                    }
                                }
                            ]
                        }
                    },
                )
            return httpx.Response(200, json={"data": {"children": []}})

        if "producthunt.com/feed" in url:
            return httpx.Response(
                200,
                text="""<?xml version="1.0" encoding="UTF-8"?>
                <feed xmlns="http://www.w3.org/2005/Atom">
                  <entry>
                    <title>CloudGuard AI - B2B DevSecOps &amp; Kubernetes Security</title>
                    <link href="https://cloudguard.example.io" />
                    <summary>SaaS platform for AWS IAM, Terraform, and GitHub Actions.</summary>
                  </entry>
                  <entry>
                    <title>CatPics - Social app for pet lovers</title>
                    <link href="https://catpics.example.com" />
                    <summary>Share cute cat photos.</summary>
                  </entry>
                </feed>""",
            )

        return httpx.Response(404)

    connector = IntentCommunitiesConnector(transport=httpx.MockTransport(handler))
    payloads = await connector.fetch_new(now - timedelta(days=1))

    by_source: dict[str, list[Any]] = {}
    for p in payloads:
        by_source.setdefault(p.source_name, []).append(p)

    # Pipeline 1: StackOverflow (unanswered -> high urgency) & ServerFault
    so_item = by_source["stackoverflow"][0]
    assert so_item.structured_data["channel"] == "stackoverflow"
    assert so_item.structured_data["opportunity_type"] == "freelance"
    assert so_item.structured_data["raw_metadata"]["is_answered"] is False
    assert so_item.structured_data["raw_metadata"]["urgency"] == "high"
    assert so_item.structured_data["raw_metadata"]["urgency_score_boost"] == 20

    sf_item = by_source["serverfault"][0]
    assert sf_item.structured_data["channel"] == "serverfault"
    assert sf_item.structured_data["raw_metadata"]["is_answered"] is True
    assert sf_item.structured_data["raw_metadata"]["urgency"] == "normal"

    # Pipeline 2: Dev.to Q&A RSS
    assert len(by_source["devto"]) == 1
    assert "OIDC" in by_source["devto"][0].structured_data["job_title"]

    # Pipeline 3: HN Algolia + Reddit security review intent
    assert len(by_source["hn_algolia"]) == 1
    assert len(by_source["reddit"]) == 1

    # Pipeline 4: Product Hunt B2B SaaS Launch Radar (pet app filtered out)
    assert len(by_source["producthunt"]) == 1
    assert by_source["producthunt"][0].company_name == "CloudGuard AI"


@pytest.mark.asyncio
async def test_payment_verified_and_budget_metadata_boost() -> None:
    """Verify Pipeline 5 payment_verified & budget extraction + match_score boost."""
    meta_both, score_both = extract_payment_and_budget_metadata(
        "Need AWS OIDC & Terraform DevSecOps. Payment Verified. Budget: $2,500",
        amount={"amount": 2500, "currencyCode": "USD"},
        client_info={"verificationStatus": "VERIFIED", "totalSpent": {"amount": 12000}},
    )
    assert meta_both["payment_verified"] is True
    assert meta_both["has_budget"] is True
    assert meta_both["budget"] == "2500 USD"
    assert meta_both["match_score_boost"] == 25.0
    assert score_both == 95.0

    meta_none, score_none = extract_payment_and_budget_metadata("Need Terraform help")
    assert meta_none["payment_verified"] is False
    assert meta_none["has_budget"] is False
    assert score_none == 70.0

    # End-to-end via StealthMarketplacesConnector for PeoplePerHour & Freelancer
    now = datetime.now(UTC)

    class _FakeResp:
        def __init__(self, status_code: int, text: str = "", json_data: Any = None) -> None:
            self.status_code = status_code
            self.text = text
            self._json_data = json_data

        def json(self) -> Any:
            return self._json_data

    class _FakeSess:
        def __init__(self, **_kw: Any) -> None:
            pass

        async def __aenter__(self) -> _FakeSess:
            return self

        async def __aexit__(self, *_args: Any) -> None:
            return None

        async def get(self, url: str, **_kw: Any) -> _FakeResp:
            if "peopleperhour.com" in url:
                return _FakeResp(
                    200,
                    """
                    <div class="project-item">
                      <h3><a href="/freelance-jobs/111">AWS OIDC & GitHub Actions Hardening</a></h3>
                      <p>Payment Verified client. Budget: £1,500 fixed-price.</p>
                    </div>
                    """,
                )
            if "freelancer.com/api/projects/0.1/projects/active/" in url:
                return _FakeResp(
                    200,
                    json_data={
                        "result": {
                            "projects": [
                                {
                                    "id": 222,
                                    "title": "Terraform & Kubernetes DevSecOps",
                                    "preview_description": "Verified Payment. $85/hr",
                                    "seo_url": "devops/222",
                                    "currency": {"code": "USD"},
                                    "budget": {"minimum": 85, "maximum": 85},
                                    "owner_id": 10,
                                }
                            ],
                            "users": {"10": {"status": {"payment_verified": True}}},
                        }
                    },
                )
            return _FakeResp(404, "")

    connector = StealthMarketplacesConnector(
        proxy_url="http://explicit:8080",
        session_factory=lambda **kw: _FakeSess(**kw),
        keywords=("AWS OIDC",),
        keywords_per_run=1,
        ats_slugs_per_provider=1,
        jitter_range=(0.0, 0.0),
    )
    payloads = await connector.fetch_new(now - timedelta(days=1))
    by_src = {p.source_name: p for p in payloads}

    assert by_src["peopleperhour"].structured_data["raw_metadata"]["payment_verified"] is True
    assert by_src["peopleperhour"].structured_data["match_score"] == 95.0
    assert by_src["freelancer"].structured_data["raw_metadata"]["payment_verified"] is True
    assert by_src["freelancer"].structured_data["raw_metadata"]["has_budget"] is True
    assert by_src["freelancer"].structured_data["match_score"] == 95.0
