"""Unit tests for StealthMarketplacesConnector and cold Boutique /feed exclusion."""

from __future__ import annotations

import uuid
from collections.abc import AsyncGenerator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient

from app.config import settings
from app.connectors.stealth_marketplaces import StealthMarketplacesConnector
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


@dataclass
class _FakeResponse:
    status_code: int
    text: str = ""
    json_data: Any = None
    cookies: dict[str, str] | None = None

    def json(self) -> Any:
        if self.json_data is not None:
            return self.json_data
        raise ValueError("No JSON payload")


class _FakeStealthSession:
    """In-memory mock for curl_cffi AsyncSession."""

    def __init__(
        self,
        routes: dict[str, list[_FakeResponse]],
        *,
        impersonate: str = "chrome",
        proxies: dict[str, str] | None = None,
        timeout: float = 25.0,
    ) -> None:
        self._routes = routes
        self.impersonate = impersonate
        self.proxies = proxies
        self.timeout = timeout
        self.calls: list[tuple[str, str, dict[str, str] | None, Any]] = []

    async def __aenter__(self) -> _FakeStealthSession:
        return self

    async def __aexit__(self, *_args: Any) -> None:
        return None

    async def get(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        proxies: dict[str, str] | None = None,
    ) -> _FakeResponse:
        self.calls.append(("GET", url, headers, proxies))
        return self._dispatch(url)

    async def post(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        json: Any = None,
        proxies: dict[str, str] | None = None,
    ) -> _FakeResponse:
        self.calls.append(("POST", url, headers, {"json": json, "proxies": proxies}))
        return self._dispatch(url)

    def _dispatch(self, url: str) -> _FakeResponse:
        for pattern, responses in self._routes.items():
            if pattern in url and responses:
                if len(responses) > 1:
                    return responses.pop(0)
                return responses[0]
        return _FakeResponse(status_code=404, text="")


@pytest.mark.asyncio
async def test_stealth_upwork_graphql_and_retry_on_403() -> None:
    """Verify Upwork visitor_gql_token + GraphQL search and 403/429 retry."""
    now = datetime.now(UTC)
    routes: dict[str, list[_FakeResponse]] = {
        "upwork.com/nx/search/jobs/": [
            _FakeResponse(status_code=403, text="blocked"),
            _FakeResponse(
                status_code=200,
                text="<html></html>",
                cookies={"visitor_gql_token": "tok_upwork_123"},
            ),
        ],
        "upwork.com/api/graphql/v1": [
            _FakeResponse(
                status_code=200,
                json_data={
                    "data": {
                        "marketplaceJobPostingsSearch": {
                            "edges": [
                                {
                                    "node": {
                                        "id": "job_991",
                                        "ciphertext": "~01abcdef",
                                        "title": "AWS OIDC & GitHub Actions DevSecOps Engineer",
                                        "description": (
                                            "Need freelance DevSecOps engineer to migrate "
                                            "Terraform and GitHub Actions to AWS OIDC."
                                        ),
                                        "publishedDateTime": now.isoformat(),
                                        "skills": [{"name": "Terraform"}, {"name": "OIDC"}],
                                    }
                                }
                            ]
                        }
                    }
                },
            )
        ],
    }
    sessions: list[_FakeStealthSession] = []

    def _factory(**kwargs: Any) -> _FakeStealthSession:
        sess = _FakeStealthSession(routes, **kwargs)
        sessions.append(sess)
        return sess

    connector = StealthMarketplacesConnector(
        proxy_url="http://user:pass@proxy.example:8080",
        session_factory=_factory,
        keywords=("AWS OIDC",),
        keywords_per_run=1,
        ats_slugs_per_provider=1,
        jitter_range=(0.0, 0.0),
        max_retries=2,
    )
    payloads = await connector.fetch_new(now - timedelta(days=1))

    assert sessions[0].impersonate == "chrome"
    assert sessions[0].proxies == {
        "http": "http://user:pass@proxy.example:8080",
        "https": "http://user:pass@proxy.example:8080",
    }
    upwork_items = [p for p in payloads if p.source_name == "upwork"]
    assert len(upwork_items) == 1
    assert upwork_items[0].structured_data["opportunity_type"] == "freelance"
    assert str(upwork_items[0].source_url) == "https://www.upwork.com/jobs/~01abcdef"

    gql_posts = [c for c in sessions[0].calls if c[0] == "POST" and "graphql" in c[1]]
    assert gql_posts and gql_posts[0][2]["Authorization"] == "Bearer tok_upwork_123"


@pytest.mark.asyncio
async def test_stealth_european_niche_freelance_linkedin_remotive_ats_and_lobsters() -> None:
    """Verify freelance boards, LinkedIn Guest, Remotive, ATS JSON, and Lobsters RSS."""
    now = datetime.now(UTC)
    routes: dict[str, list[_FakeResponse]] = {
        "codeur.com/projects": [
            _FakeResponse(
                status_code=200,
                text="""
                <div class="project-item">
                  <h3><a href="/projects/4455-audit-soc2-aws">Audit SOC 2 & Terraform AWS</a></h3>
                  <p>Recherche consultant DevSecOps pour audit Terraform et Vanta.</p>
                </div>
                """,
            )
        ],
        "freelance.de/projekte": [
            _FakeResponse(
                status_code=200,
                text="""
                <article>
                  <h2><a href="/projekte/9911">Kubernetes & eBPF Security Consultant</a></h2>
                  <p>Freelance project for Kubernetes hardening and eBPF runtime security.</p>
                </article>
                """,
            )
        ],
        (
            "linkedin.com/jobs-guest/jobs/api/seeMoreJobPostings/search"
            "?keywords=DevSecOps&f_TPR=r86400&f_JT=F,C"
        ): [
            _FakeResponse(
                status_code=200,
                text="""
                <ul><li><div class="base-card">
                  <a class="base-card__full-link" href="https://www.linkedin.com/jobs/view/12345"></a>
                  <h3 class="base-search-card__title">Senior DevSecOps Engineer (Kubernetes)</h3>
                  <h4 class="base-search-card__subtitle">CloudGuard Labs</h4>
                  <span class="job-search-card__location">Remote</span>
                </div></li></ul>
                """,
            )
        ],
        (
            "linkedin.com/jobs-guest/jobs/api/seeMoreJobPostings/search"
            "?keywords=DevSecOps&f_TPR=r86400&f_JT=I"
        ): [
            _FakeResponse(
                status_code=200,
                text="""
                <ul><li><div class="base-card">
                  <a class="base-card__full-link" href="https://www.linkedin.com/jobs/view/67890"></a>
                  <h3 class="base-search-card__title">Cloud Security Intern (DevSecOps)</h3>
                  <h4 class="base-search-card__subtitle">SecureStack Inc</h4>
                  <span class="job-search-card__location">New York, NY</span>
                </div></li></ul>
                """,
            )
        ],
        "remotive.com/api/remote-jobs": [
            _FakeResponse(
                status_code=200,
                json_data={
                    "jobs": [
                        {
                            "id": 701,
                            "title": "Platform Engineer (Terraform & Kubernetes)",
                            "company_name": "InfraFlow",
                            "url": "https://remotive.com/remote-jobs/devops/701",
                            "description": "Manage AWS IAM, Terraform, and GitHub Actions.",
                            "tags": ["terraform", "kubernetes"],
                            "publication_date": now.isoformat(),
                        },
                        {
                            "id": 702,
                            "title": "Graphic Designer",
                            "company_name": "ArtCo",
                            "url": "https://remotive.com/remote-jobs/design/702",
                            "description": "Photoshop and Figma.",
                            "tags": ["design"],
                        },
                    ]
                },
            )
        ],
        "boards-api.greenhouse.io/v1/boards/vanta/jobs": [
            _FakeResponse(
                status_code=200,
                json_data={
                    "jobs": [
                        {
                            "id": 501,
                            "title": "Security Engineering Intern (SOC 2 & AWS)",
                            "absolute_url": "https://boards.greenhouse.io/vanta/jobs/501",
                            "content": "Work on Compliance Automation and AWS IAM.",
                            "updated_at": now.isoformat(),
                        }
                    ]
                },
            )
        ],
        "api.ashbyhq.com/posting-api/job-board/sprinto": [
            _FakeResponse(
                status_code=200,
                json_data={
                    "jobs": [
                        {
                            "id": "ash-1",
                            "title": "Staff Cloud Security Engineer",
                            "jobUrl": "https://jobs.ashbyhq.com/sprinto/ash-1",
                            "descriptionPlain": "Own SOC 2, Drata/Sprinto automation, and AWS.",
                            "publishedAt": now.isoformat(),
                        }
                    ]
                },
            )
        ],
        "api.lever.co/v0/postings/fly": [
            _FakeResponse(
                status_code=200,
                json_data=[
                    {
                        "id": "lev-1",
                        "text": "Linux Kernel & eBPF Runtime Security Engineer",
                        "hostedUrl": "https://jobs.lever.co/fly/lev-1",
                        "descriptionPlain": "Container Sandbox, netns, nftables, and Go.",
                        "createdAt": int(now.timestamp() * 1000),
                    }
                ],
            )
        ],
        "lobste.rs/t/security,devops,linux,go,python.rss": [
            _FakeResponse(
                status_code=200,
                text="""<?xml version="1.0" encoding="UTF-8"?>
                <rss version="2.0"><channel>
                  <item>
                    <title>We are hiring a Kubernetes &amp; eBPF Security Engineer</title>
                    <link>https://acme-infra.io/careers/ebpf</link>
                    <description>Hiring full-time Go and eBPF runtime security role.</description>
                  </item>
                  <item>
                    <title>How to configure nftables tutorial</title>
                    <link>https://blog.example.com/nftables-guide</link>
                    <description>A beginner guide to nftables.</description>
                  </item>
                </channel></rss>""",
            )
        ],
    }

    connector = StealthMarketplacesConnector(
        proxy_url="",
        session_factory=lambda **kw: _FakeStealthSession(routes, **kw),
        keywords=("DevSecOps",),
        keywords_per_run=1,
        ats_slugs_per_provider=1,
        jitter_range=(0.0, 0.0),
    )
    payloads = await connector.fetch_new(now - timedelta(days=1))

    by_source: dict[str, list[Any]] = {}
    for p in payloads:
        by_source.setdefault(p.source_name, []).append(p)

    # Upwork skipped when MARKETPLACE_PROXY_URL is empty
    assert "upwork" not in by_source

    assert by_source["codeur"][0].structured_data["opportunity_type"] == "freelance"
    assert by_source["freelance_de"][0].structured_data["opportunity_type"] == "freelance"

    li_tracks = {p.structured_data["opportunity_type"] for p in by_source["linkedin"]}
    assert li_tracks == {"job", "internship"}

    assert len(by_source["remotive"]) == 1
    assert by_source["remotive"][0].company_name == "InfraFlow"

    assert by_source["greenhouse"][0].structured_data["opportunity_type"] == "internship"
    assert by_source["ashby"][0].structured_data["opportunity_type"] == "job"
    assert by_source["lever"][0].structured_data["opportunity_type"] == "job"

    assert len(by_source["lobsters"]) == 1
    assert str(by_source["lobsters"][0].source_url) == "https://acme-infra.io/careers/ebpf"


class _FakeResult:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def all(self) -> list[Any]:
        return self._rows


class _FakeFeedSession:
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
async def test_feed_and_channels_exclude_cold_boutique_partner_directory() -> None:
    """Verify /api/v1/opportunities and /channels exclude PARTNER_DIRECTORY Boutique rows."""
    now = datetime(2026, 12, 8, 10, 0, tzinfo=UTC)

    cold_comp_id = uuid.uuid4()
    cold_opp_id = uuid.uuid4()
    cold_sig_id = uuid.uuid4()
    cold_comp = Company(
        id=cold_comp_id,
        canonical_domain="coldboutique.io",
        name="Cold Boutique vCISO",
        tech_stack={"partner_boutique": True},
        is_disqualified=False,
    )
    cold_opp = Opportunity(
        id=cold_opp_id,
        company_id=cold_comp_id,
        state=OpportunityState.QUALIFIED_OPPORTUNITY,
        priority_tier=PriorityTier.A,
        total_score=90.0,
        status=OpportunityStatus.SCORED,
        created_at=now,
        updated_at=now,
    )
    cold_sig = Signal(
        id=cold_sig_id,
        opportunity_id=cold_opp_id,
        company_id=cold_comp_id,
        signal_type="boutique_partner_listing",
        signal_category=SignalCategory.ACTIVE_DEMAND,
        detected_at=now,
    )
    cold_ev = (cold_sig_id, cold_comp_id, "https://coldboutique.io", {}, "partner_dir")

    active_comp_id = uuid.uuid4()
    active_opp_id = uuid.uuid4()
    active_sig_id = uuid.uuid4()
    active_comp = Company(
        id=active_comp_id,
        canonical_domain="unverified:upwork-1",
        name="Active Upwork Lead",
        tech_stack={},
        is_disqualified=False,
    )
    active_opp = Opportunity(
        id=active_opp_id,
        company_id=active_comp_id,
        state=OpportunityState.ACTIVE_SEEKER,
        priority_tier=PriorityTier.A,
        total_score=95.0,
        status=OpportunityStatus.SCORED,
        opportunity_type="freelance",
        created_at=now,
        updated_at=now,
    )
    active_sig = Signal(
        id=active_sig_id,
        opportunity_id=active_opp_id,
        company_id=active_comp_id,
        signal_type="freelance_marketplace_lead",
        signal_category=SignalCategory.ACTIVE_DEMAND,
        detected_at=now,
    )
    active_ev = (
        active_sig_id,
        active_comp_id,
        "https://www.upwork.com/jobs/~1",
        {"platform": "upwork"},
        "upwork",
    )

    fake_db = _FakeFeedSession(
        [(active_opp, active_comp, "MARKETPLACE"), (cold_opp, cold_comp, "PARTNER_DIR")],
        [(active_sig, "upwork"), (cold_sig, "partner_dir")],
        [active_ev, cold_ev],
    )

    async def _override_get_db() -> AsyncGenerator[_FakeFeedSession, None]:
        yield fake_db

    app.dependency_overrides[get_db] = _override_get_db
    headers = {"X-Operator-Token": settings.OPERATOR_SECRET_KEY}
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            res = await client.get("/api/v1/opportunities", headers=headers)
            assert res.status_code == 200
            body = res.json()
            assert body["total"] == 1
            assert body["items"][0]["company"]["name"] == "Active Upwork Lead"
            assert body["channel_counts"]["boutique"] == 0

            ch_res = await client.get("/api/v1/opportunities/channels", headers=headers)
            assert ch_res.status_code == 200
            ch_body = ch_res.json()
            assert ch_body["total"] == 1
            assert ch_body["channel_counts"]["boutique"] == 0
    finally:
        app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_unrestricted_free_proxy_pool_feeds_health_check_and_eviction() -> None:
    """Verify multi-feed normalization, httpbin health-check filtering, and mark_bad()."""
    from app.connectors.stealth_marketplaces import (
        UnrestrictedFreeProxyPool,
        normalize_proxy_line,
    )

    assert normalize_proxy_line("1.2.3.4:8080", "http") == "http://1.2.3.4:8080"
    assert normalize_proxy_line("5.6.7.8:1080", "socks5") == "socks5://5.6.7.8:1080"
    assert normalize_proxy_line("socks5://9.9.9.9:1080", "http") == "socks5://9.9.9.9:1080"
    assert normalize_proxy_line("# comment", "http") is None
    assert normalize_proxy_line("invalid-line", "http") is None

    feed_responses = {
        "proxifly/free-proxy-list@main/proxies/protocols/http": (
            "10.0.0.1:8080\nhttp://10.0.0.2:3128\n"
        ),
        "proxifly/free-proxy-list@main/proxies/protocols/socks5": "10.0.0.3:1080\n",
        "api.proxyscrape.com": "10.0.0.1:8080\n10.0.0.4:8888\n",
        "TheSpeedX/PROXY-List": "10.0.0.5:8080\nbad-entry\n",
    }
    healthy_set = {"http://10.0.0.1:8080", "socks5://10.0.0.3:1080", "http://10.0.0.4:8888"}

    class _PoolSession:
        def __init__(self, *, proxies: dict[str, str] | None = None, **_kw: Any) -> None:
            self._proxies = proxies

        async def __aenter__(self) -> _PoolSession:
            return self

        async def __aexit__(self, *_args: Any) -> None:
            return None

        async def get(self, url: str) -> _FakeResponse:
            if "httpbin.org/ip" in url:
                proxy = (self._proxies or {}).get("http", "")
                if proxy in healthy_set:
                    return _FakeResponse(status_code=200, text='{"origin": "1.2.3.4"}')
                return _FakeResponse(status_code=502, text="bad gateway")
            for key, body in feed_responses.items():
                if key in url:
                    return _FakeResponse(status_code=200, text=body)
            return _FakeResponse(status_code=404, text="")

    pool = UnrestrictedFreeProxyPool(
        explicit_proxy_url="http://explicit:9000",
        session_factory=lambda **kw: _PoolSession(**kw),
        min_pool_size=3,
        health_check_batch_size=25,
    )
    verified = await pool.refresh(force=True)
    assert verified[0] == "http://explicit:9000"
    assert set(verified[1:]) == healthy_set

    # Evict explicit proxy via mark_bad and verify rotation continues with verified pool
    pool.mark_bad("http://explicit:9000")
    assert "http://explicit:9000" not in pool.verified_proxies
    p1 = await pool.get_proxy()
    p2 = await pool.get_proxy()
    assert p1 in healthy_set
    assert p2 in healthy_set
    assert p1 != p2


@pytest.mark.asyncio
async def test_stealth_connector_rotates_free_proxy_on_403_and_429() -> None:
    """Verify StealthMarketplacesConnector evicts 403/429 proxies and fails over cleanly."""
    from app.connectors.stealth_marketplaces import UnrestrictedFreeProxyPool

    now = datetime.now(UTC)
    pool = UnrestrictedFreeProxyPool(explicit_proxy_url="http://p1:8080", min_pool_size=1)
    pool._verified = ["http://p1:8080", "socks5://p2:1080", "http://p3:3128"]

    proxies_used: list[str | None] = []

    class _RotatingSession:
        def __init__(self, **_kw: Any) -> None:
            pass

        async def __aenter__(self) -> _RotatingSession:
            return self

        async def __aexit__(self, *_args: Any) -> None:
            return None

        async def get(
            self,
            url: str,
            headers: dict[str, str] | None = None,
            proxies: dict[str, str] | None = None,
        ) -> _FakeResponse:
            _ = headers
            proxy = (proxies or {}).get("http")
            proxies_used.append(proxy)
            if "upwork.com/nx/search/jobs" in url:
                if proxy == "http://p1:8080":
                    return _FakeResponse(status_code=403, text="cf block")
                if proxy == "socks5://p2:1080":
                    return _FakeResponse(status_code=429, text="rate limit")
                return _FakeResponse(
                    status_code=200,
                    text="<html></html>",
                    cookies={"visitor_gql_token": "tok_free_proxy"},
                )
            return _FakeResponse(status_code=404, text="")

        async def post(
            self,
            url: str,
            headers: dict[str, str] | None = None,
            json: Any = None,
            proxies: dict[str, str] | None = None,
        ) -> _FakeResponse:
            _ = (headers, json, proxies)
            if "upwork.com/api/graphql/v1" in url:
                return _FakeResponse(
                    status_code=200,
                    json_data={
                        "data": {
                            "marketplaceJobPostingsSearch": {
                                "edges": [
                                    {
                                        "node": {
                                            "id": "uw_free_1",
                                            "ciphertext": "~01freeproxy",
                                            "title": "DevSecOps Terraform & OIDC Specialist",
                                            "description": "Need AWS OIDC and Terraform hardening.",
                                            "publishedDateTime": now.isoformat(),
                                            "skills": [{"name": "OIDC"}],
                                        }
                                    }
                                ]
                            }
                        }
                    },
                )
            return _FakeResponse(status_code=404, text="")

    connector = StealthMarketplacesConnector(
        proxy_url="",
        proxy_pool=pool,
        session_factory=lambda **kw: _RotatingSession(**kw),
        keywords=("AWS OIDC",),
        keywords_per_run=1,
        ats_slugs_per_provider=1,
        jitter_range=(0.0, 0.0),
        max_retries=3,
    )
    payloads = await connector.fetch_new(now - timedelta(days=1))

    assert "http://p1:8080" not in pool.verified_proxies
    assert "socks5://p2:1080" not in pool.verified_proxies
    assert "http://p3:3128" in pool.verified_proxies
    upwork_items = [p for p in payloads if p.source_name == "upwork"]
    assert len(upwork_items) == 1
    assert str(upwork_items[0].source_url) == "https://www.upwork.com/jobs/~01freeproxy"


@pytest.mark.asyncio
async def test_freelancer_direct_json_api_budget_and_payment_verified() -> None:
    """Verify Freelancer.com direct JSON API parsing, budget, and payment_verified."""
    now = datetime.now(UTC)
    routes: dict[str, list[_FakeResponse]] = {
        "freelancer.com/api/projects/0.1/projects/active/": [
            _FakeResponse(
                status_code=200,
                json_data={
                    "result": {
                        "projects": [
                            {
                                "id": 391001,
                                "title": "AWS OIDC & Terraform CI/CD Security Audit",
                                "preview_description": (
                                    "Need DevSecOps engineer for GitHub Actions OIDC and Terraform."
                                ),
                                "seo_url": "devops/aws-oidc-terraform-391001",
                                "currency": {"code": "USD"},
                                "budget": {"minimum": 1500, "maximum": 3000},
                                "owner_id": 7701,
                                "submitdate": int(now.timestamp()),
                            }
                        ],
                        "users": {
                            "7701": {"status": {"payment_verified": True}},
                        },
                    }
                },
            )
        ]
    }

    connector = StealthMarketplacesConnector(
        proxy_url="http://explicit:8080",
        session_factory=lambda **kw: _FakeStealthSession(routes, **kw),
        keywords=("AWS OIDC",),
        keywords_per_run=1,
        ats_slugs_per_provider=1,
        jitter_range=(0.0, 0.0),
    )
    payloads = await connector.fetch_new(now - timedelta(days=1))
    fl_items = [p for p in payloads if p.source_name == "freelancer"]
    assert len(fl_items) == 1
    item = fl_items[0]
    assert str(item.source_url) == (
        "https://www.freelancer.com/projects/devops/aws-oidc-terraform-391001"
    )
    assert item.structured_data["payment_verified"] is True
    assert item.structured_data["budget"] == "3000 USD"
    assert item.structured_data["match_score"] == 95.0


@pytest.mark.asyncio
async def test_cloudflare_turnstile_detection_and_playwright_fallback() -> None:
    """Verify is_cloudflare_challenge detection and graceful Playwright fallback."""
    from app.connectors.stealth_marketplaces import is_cloudflare_challenge

    assert is_cloudflare_challenge(403, {"cf-mitigated": "challenge"}, "") is True
    assert is_cloudflare_challenge(503, {}, "<title>Just a moment...</title>") is True
    assert is_cloudflare_challenge(200, {}, '<div class="cf-turnstile"></div>') is True
    assert is_cloudflare_challenge(200, {"server": "nginx"}, "<html>OK</html>") is False

    now = datetime.now(UTC)
    routes: dict[str, list[_FakeResponse]] = {
        "peopleperhour.com": [
            _FakeResponse(
                status_code=403,
                text="<html><title>Just a moment...</title></html>",
            )
        ]
    }

    # 1) When Playwright/browser_fetcher is absent/returns None, gracefully skips without crash.
    async def _no_browser(_url: str) -> Any:
        return None

    c_no_pw = StealthMarketplacesConnector(
        proxy_url="http://explicit:8080",
        session_factory=lambda **kw: _FakeStealthSession(routes, **kw),
        browser_fetcher=_no_browser,
        keywords=("AWS OIDC",),
        keywords_per_run=1,
        ats_slugs_per_provider=1,
        jitter_range=(0.0, 0.0),
        max_retries=0,
    )
    await c_no_pw.fetch_new(now - timedelta(days=1))
    assert c_no_pw.last_stats["cloudflare_blocked_count"] >= 1

    # 2) When browser_fetcher succeeds, Turnstile-gated HTML is parsed into payloads.
    async def _working_browser(url: str) -> str:
        if "peopleperhour.com" in url:
            return """
            <div class="project-item">
              <h3><a href="/freelance-jobs/999">AWS OIDC &amp; DevSecOps Hardening</a></h3>
              <p>Payment Verified. Budget: $2000</p>
            </div>
            """
        return ""

    c_pw = StealthMarketplacesConnector(
        proxy_url="http://explicit:8080",
        session_factory=lambda **kw: _FakeStealthSession(routes, **kw),
        browser_fetcher=_working_browser,
        keywords=("AWS OIDC",),
        keywords_per_run=1,
        ats_slugs_per_provider=1,
        jitter_range=(0.0, 0.0),
        max_retries=0,
    )
    payloads = await c_pw.fetch_new(now - timedelta(days=1))
    pph_items = [p for p in payloads if p.source_name == "peopleperhour"]
    assert len(pph_items) == 1
    assert pph_items[0].structured_data["payment_verified"] is True


@pytest.mark.asyncio
async def test_proxy_pool_8s_cap_residential_priority_and_discovery_ordering(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify 8s proxy preflight cap, RESIDENTIAL_PROXY_URL priority, and connector order."""
    import asyncio as _asyncio

    from app.config import settings
    from app.connectors.stealth_marketplaces import UnrestrictedFreeProxyPool
    from app.workers import run_discovery as rd

    # 1) RESIDENTIAL_PROXY_URL takes priority over MARKETPLACE_PROXY_URL
    monkeypatch.setattr(settings, "RESIDENTIAL_PROXY_URL", "http://res-user:pass@res.proxy:7777")
    monkeypatch.setattr(settings, "MARKETPLACE_PROXY_URL", "http://mkt.proxy:8080")
    conn = StealthMarketplacesConnector()
    assert conn._proxy_url == "http://res-user:pass@res.proxy:7777"

    # 2) Strict preflight timeout cap returns quickly without hanging
    class _SlowSession:
        def __init__(self, **_kw: Any) -> None:
            pass

        async def __aenter__(self) -> _SlowSession:
            return self

        async def __aexit__(self, *_args: Any) -> None:
            return None

        async def get(self, _url: str) -> _FakeResponse:
            await _asyncio.sleep(1.0)
            return _FakeResponse(status_code=200, text="1.2.3.4:8080\n")

    pool = UnrestrictedFreeProxyPool(
        session_factory=lambda **kw: _SlowSession(**kw),
        preflight_timeout=0.05,
    )
    verified = await pool.refresh(force=True)
    assert verified == []

    # 3) Discovery execution ordering puts fast APIs first and stealth_marketplaces last
    execution_order: list[str] = []

    class _StubConnector:
        def __init__(self, name: str) -> None:
            self.source_name = name

        async def fetch_new(self, _since: datetime, **_kw: Any) -> list[Any]:
            execution_order.append(self.source_name)
            return []

    async def _noop_seed() -> None:
        return None

    async def _stub_ats() -> _StubConnector:
        return _StubConnector("hiring_ats")

    class _EmptyScalar:
        def all(self) -> list[Any]:
            return []

    class _StubDb:
        async def __aenter__(self) -> _StubDb:
            return self

        async def __aexit__(self, *_a: Any) -> None:
            return None

        async def execute(self, _stmt: Any) -> _EmptyScalar:
            return _EmptyScalar()

    monkeypatch.setattr(rd, "seed_registry", _noop_seed)
    monkeypatch.setattr(rd, "_build_hiring_corroboration_connector", _stub_ats)
    monkeypatch.setattr(rd, "AsyncSessionLocal", lambda: _StubDb())
    for cname in (
        "github_intel",
        "intent_communities",
        "compliance_ecosystem",
        "remotive",
        "stealth_marketplaces",
    ):
        monkeypatch.setitem(
            rd.CONNECTOR_FACTORIES,
            cname,
            lambda n=cname: _StubConnector(n),
        )

    await rd.run_discovery(
        [
            "stealth_marketplaces",
            "hiring_ats",
            "remotive",
            "compliance_ecosystem",
            "intent_communities",
            "github_intel",
        ]
    )
    assert execution_order == [
        "github_intel",
        "intent_communities",
        "compliance_ecosystem",
        "remotive",
        "hiring_ats",
        "stealth_marketplaces",
    ]
