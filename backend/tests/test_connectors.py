"""Mocked connector integration tests using httpx.MockTransport (zero live HTTP)."""

import json
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.config import settings
from app.connectors.crt_trust import CrtTrustConnector
from app.connectors.github_intel import GitHubIntelConnector
from app.connectors.hiring_ats import HiringAtsConnector, derive_candidate_slugs
from app.connectors.partner_dir import PartnerDirConnector
from app.db.models import (
    Company,
    Contact,
    EvidenceScope,
    FindingType,
    Opportunity,
    OpportunityStatus,
    Person,
    PersonaType,
    PriorityTier,
    SignalCategory,
    TechnicalFinding,
)
from app.db.seed import seed_registry
from app.pipeline.ingestion_service import ingest_payload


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


@pytest.mark.asyncio
async def test_crt_trust_filters_noise_and_deduplicates() -> None:
    """Verify crt_trust discards CDN/GRC noise and old certs, deduplicating root domains."""
    now = datetime.now(UTC)
    recent_ts = (now - timedelta(days=2)).isoformat()
    old_ts = (now - timedelta(days=15)).isoformat()

    crt_records = [
        {
            "id": 1001,
            "common_name": "trust.d111111abcdef8.cloudfront.net",
            "name_value": "trust.d111111abcdef8.cloudfront.net",
            "not_before": recent_ts,
            "issuer_name": "Amazon",
        },
        {
            "id": 1002,
            "common_name": "trust.compute-1.amazonaws.com",
            "name_value": "trust.compute-1.amazonaws.com",
            "not_before": recent_ts,
            "issuer_name": "Amazon",
        },
        {
            "id": 1003,
            "common_name": "trust.client.vanta.com",
            "name_value": "trust.client.vanta.com",
            "not_before": recent_ts,
            "issuer_name": "Let's Encrypt",
        },
        {
            "id": 1004,
            "common_name": "trust.stale-startup.io",
            "name_value": "trust.stale-startup.io",
            "not_before": old_ts,
            "issuer_name": "Let's Encrypt",
        },
        {
            "id": 1005,
            "common_name": "trust.veloceledger.io",
            "name_value": "trust.veloceledger.io\n*.trust.veloceledger.io",
            "not_before": recent_ts,
            "issuer_name": "R10",
        },
        {
            "id": 1006,
            "common_name": "trust.veloceledger.io",
            "name_value": "trust.veloceledger.io",
            "not_before": recent_ts,
            "issuer_name": "R10",
        },
    ]

    transport = httpx.MockTransport(
        lambda request: httpx.Response(200, json=crt_records)
    )
    connector = CrtTrustConnector(transport=transport)
    payloads = await connector.fetch_new(since=now - timedelta(days=7))

    assert len(payloads) == 1
    assert payloads[0].domain_hint == "veloceledger.io"
    assert payloads[0].signal_type == "new_trust_subdomain_cert"
    assert payloads[0].signal_category == SignalCategory.COMMERCIAL_TRIGGER
    assert payloads[0].evidence_scope == EvidenceScope.TRUST_CERT


@pytest.mark.asyncio
async def test_github_intel_filters_analyzes_persists_findings_and_scores(
    db_session: AsyncSession,
) -> None:
    """Verify github_intel filters forks/archived/stale repos, persists findings, and scores."""
    now = datetime.now(UTC)
    recent_push = (now - timedelta(days=5)).isoformat()
    stale_push = (now - timedelta(days=220)).isoformat()

    insecure_yaml = """
name: Deploy
on: [push]
permissions: write-all
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          aws-access-key-id: ${{ secrets.AWS_ACCESS_KEY_ID }}
          aws-secret-access-key: ${{ secrets.AWS_SECRET_ACCESS_KEY }}
      - run: terraform apply -auto-approve
"""
    hardened_yaml = """
name: Hardened
on: [push]
permissions: {}
jobs:
  ci:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
"""

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "/search/code" in url:
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "path": ".github/workflows/deploy.yml",
                            "html_url": "https://github.com/fork-org/app/blob/main/.github/workflows/deploy.yml",
                            "repository": {"full_name": "fork-org/app", "fork": True},
                        },
                        {
                            "path": ".github/workflows/deploy.yml",
                            "html_url": "https://github.com/arch-org/app/blob/main/.github/workflows/deploy.yml",
                            "repository": {"full_name": "arch-org/app", "fork": False},
                        },
                        {
                            "path": ".github/workflows/deploy.yml",
                            "html_url": "https://github.com/stale-org/app/blob/main/.github/workflows/deploy.yml",
                            "repository": {"full_name": "stale-org/app", "fork": False},
                        },
                        {
                            "path": ".github/workflows/hardened.yml",
                            "html_url": "https://github.com/clean-org/app/blob/main/.github/workflows/hardened.yml",
                            "repository": {"full_name": "clean-org/app", "fork": False},
                        },
                        {
                            "path": ".github/workflows/deploy.yml",
                            "html_url": "https://github.com/acme-cloud/infra/blob/main/.github/workflows/deploy.yml",
                            "repository": {"full_name": "acme-cloud/infra", "fork": False},
                        },
                    ]
                },
            )
        if url.endswith("/repos/arch-org/app"):
            return httpx.Response(
                200,
                json={"fork": False, "archived": True, "pushed_at": recent_push},
            )
        if url.endswith("/repos/stale-org/app"):
            return httpx.Response(
                200,
                json={"fork": False, "archived": False, "pushed_at": stale_push},
            )
        if url.endswith("/repos/clean-org/app"):
            return httpx.Response(
                200,
                json={
                    "fork": False,
                    "archived": False,
                    "pushed_at": recent_push,
                    "default_branch": "main",
                    "owner": {"login": "clean-org"},
                },
            )
        if url.endswith("/repos/acme-cloud/infra"):
            return httpx.Response(
                200,
                json={
                    "fork": False,
                    "archived": False,
                    "pushed_at": recent_push,
                    "default_branch": "main",
                    "homepage": "https://acmecloud.io",
                    "owner": {"login": "acme-cloud"},
                },
            )
        if "clean-org/app/main/.github/workflows/hardened.yml" in url:
            return httpx.Response(200, text=hardened_yaml)
        if "acme-cloud/infra/main/.github/workflows/deploy.yml" in url:
            return httpx.Response(200, text=insecure_yaml)
        if "/advisories" in url:
            return httpx.Response(
                200,
                json=[
                    {
                        "ghsa_id": "GHSA-xxxx-yyyy-zzzz",
                        "html_url": "https://github.com/advisories/GHSA-xxxx-yyyy-zzzz",
                        "summary": "Command injection in sample GitHub Action",
                        "severity": "high",
                        "published_at": recent_push,
                        "vulnerabilities": [{"package": {"name": "sample/action"}}],
                    }
                ],
            )
        return httpx.Response(404)

    connector = GitHubIntelConnector(
        token="test-token",
        transport=httpx.MockTransport(handler),
        queries=('path:.github/workflows "aws-access-key-id"',),
    )
    payloads = await connector.fetch_new(since=now - timedelta(days=7))

    assert len(payloads) == 2
    wf_payload = next(p for p in payloads if p.signal_type == "github_workflow_security_gap")
    adv_payload = next(p for p in payloads if p.signal_type == "github_actions_advisory")

    assert wf_payload.domain_hint == "acmecloud.io"
    assert wf_payload.github_org_hint == "acme-cloud"
    assert wf_payload.evidence_scope == EvidenceScope.PUBLIC_REPO_INDICATOR
    assert len(wf_payload.structured_data["findings"]) >= 4
    assert adv_payload.evidence_scope == EvidenceScope.ADVISORY

    result = await ingest_payload(db_session, wf_payload)
    assert result.duplicate is False
    assert result.opportunity_id is not None

    persisted_findings = (
        await db_session.scalars(
            select(TechnicalFinding).where(TechnicalFinding.evidence_id == result.evidence_id)
        )
    ).all()
    finding_types = {f.finding_type for f in persisted_findings}
    assert FindingType.STATIC_AWS_CREDENTIALS in finding_types
    assert FindingType.PERMISSIONS_WRITE_ALL in finding_types
    assert FindingType.UNPINNED_ACTION in finding_types
    assert FindingType.MISSING_IAC_SCANNER in finding_types

    opp = await db_session.get(Opportunity, result.opportunity_id)
    assert opp is not None
    assert opp.status == OpportunityStatus.SCORED
    assert opp.total_score is not None and opp.total_score > 0
    assert opp.recommended_demo_module == "modules/aws-oidc-federation"


@pytest.mark.asyncio
async def test_hiring_ats_parses_hn_and_ats_boards() -> None:
    """Verify hiring_ats parses HN Algolia and Greenhouse/Ashby/Lever JSON cleanly."""
    now = datetime.now(UTC)
    opened_25d = now - timedelta(days=25)

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "hn.algolia.com" in url:
            return httpx.Response(
                200,
                json={
                    "hits": [
                        {
                            "objectID": "42001",
                            "title": "AcmeFinTech (YC S24) hiring Senior DevOps AWS SOC 2 Engineer",
                            "url": "https://acmefintech.com/careers/devops",
                            "created_at_i": int((now - timedelta(days=3)).timestamp()),
                            "author": "acmefounder",
                        }
                    ]
                },
            )
        if "greenhouse.io" in url:
            return httpx.Response(
                200,
                json={
                    "jobs": [
                        {
                            "id": 901,
                            "title": "Senior Platform Engineer (AWS / Terraform)",
                            "absolute_url": "https://boards.greenhouse.io/veloce/jobs/901",
                            "first_published": opened_25d.isoformat(),
                        },
                        {
                            "id": 902,
                            "title": "Account Executive",
                            "absolute_url": "https://boards.greenhouse.io/veloce/jobs/902",
                            "first_published": opened_25d.isoformat(),
                        },
                    ]
                },
            )
        if "ashbyhq.com" in url:
            return httpx.Response(
                200,
                json={
                    "jobs": [
                        {
                            "id": "ash-1",
                            "title": "Cloud Security Engineer",
                            "jobUrl": "https://jobs.ashbyhq.com/betalabs/ash-1",
                            "publishedAt": opened_25d.isoformat(),
                        }
                    ]
                },
            )
        if "lever.co" in url:
            return httpx.Response(
                200,
                json=[
                    {
                        "id": "lev-1",
                        "text": "DevSecOps Lead",
                        "hostedUrl": "https://jobs.lever.co/gamma/lev-1",
                        "createdAt": int(opened_25d.timestamp() * 1000),
                    }
                ],
            )
        return httpx.Response(404)

    connector = HiringAtsConnector(
        transport=httpx.MockTransport(handler),
        greenhouse_slugs=["veloce"],
        ashby_slugs=["betalabs"],
        lever_slugs=["gamma"],
    )
    payloads = await connector.fetch_new(since=now - timedelta(days=30))

    assert len(payloads) == 4
    providers = {p.structured_data["ats_provider"] for p in payloads}
    assert providers == {"hn_algolia", "greenhouse", "ashby", "lever"}
    assert all(p.signal_category == SignalCategory.HIRING for p in payloads)
    assert all(p.evidence_scope == EvidenceScope.JOB_POST for p in payloads)
    gh = next(p for p in payloads if p.structured_data["ats_provider"] == "greenhouse")
    assert gh.structured_data["days_open"] >= 24.5


@pytest.mark.asyncio
async def test_partner_dir_filters_large_audit_firms() -> None:
    """Verify partner_dir keeps boutique vCISO consultancies and excludes >30 staff firms."""
    json_feed = [
        {
            "name": "ShieldBoutique vCISO",
            "website": "https://shieldboutique.io",
            "employee_count": 12,
            "program": "Vanta Partner",
            "queued_client": True,
        },
        {
            "name": "MegaAudit Global LLP",
            "website": "https://megaaudit.com",
            "employee_count": 450,
            "program": "Vanta Partner",
        },
    ]
    html_feed = f"""
    <html><head>
      <script type="application/ld+json">
        {json.dumps({
            "@type": "ProfessionalService",
            "name": "ZeroTrust Boutique",
            "url": "https://zerotrustboutique.co.uk",
            "numberOfEmployees": {"value": 8},
        })}
      </script>
    </head></html>
    """

    def handler(request: httpx.Request) -> httpx.Response:
        if "json" in str(request.url):
            return httpx.Response(200, json=json_feed)
        return httpx.Response(200, text=html_feed, headers={"content-type": "text/html"})

    connector = PartnerDirConnector(
        feed_urls=["https://partners.example.com/json", "https://partners.example.com/html"],
        transport=httpx.MockTransport(handler),
    )
    payloads = await connector.fetch_new(since=datetime.now(UTC) - timedelta(days=7))

    assert len(payloads) == 2
    names = {p.company_name for p in payloads}
    assert names == {"ShieldBoutique vCISO", "ZeroTrust Boutique"}
    assert all(p.signal_category == SignalCategory.PARTNER_FIT for p in payloads)
    assert all(p.evidence_scope == EvidenceScope.PARTNER_DIRECTORY for p in payloads)


@pytest.mark.asyncio
async def test_github_intel_enriches_org_filters_personal_users_and_upserts_contacts(
    db_session: AsyncSession,
) -> None:
    """Verify org enrichment, personal User filtering, owner caching, and S_fit/S_contact boost."""
    now = datetime.now(UTC)
    recent_push = (now - timedelta(days=3)).isoformat()
    user_calls: dict[str, int] = {}

    insecure_yaml = """
name: Deploy
on: [push]
permissions: write-all
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          aws-access-key-id: ${{ secrets.AWS_ACCESS_KEY_ID }}
          aws-secret-access-key: ${{ secrets.AWS_SECRET_ACCESS_KEY }}
      - run: terraform apply -auto-approve
"""

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "/search/code" in url:
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "path": ".github/workflows/homework.yml",
                            "html_url": "https://github.com/student-dev/demo-iac/blob/main/.github/workflows/homework.yml",
                            "repository": {"full_name": "student-dev/demo-iac", "fork": False},
                        },
                        {
                            "path": ".github/workflows/deploy.yml",
                            "html_url": "https://github.com/nimbus-saas/platform/blob/main/.github/workflows/deploy.yml",
                            "repository": {"full_name": "nimbus-saas/platform", "fork": False},
                        },
                        {
                            "path": ".github/workflows/tf.yml",
                            "html_url": "https://github.com/nimbus-saas/platform/blob/main/.github/workflows/tf.yml",
                            "repository": {"full_name": "nimbus-saas/platform", "fork": False},
                        },
                    ]
                },
            )
        if url.endswith("/repos/student-dev/demo-iac"):
            return httpx.Response(
                200,
                json={
                    "fork": False,
                    "archived": False,
                    "pushed_at": recent_push,
                    "default_branch": "main",
                    "owner": {"login": "student-dev", "type": "User"},
                },
            )
        if url.endswith("/repos/nimbus-saas/platform"):
            return httpx.Response(
                200,
                json={
                    "fork": False,
                    "archived": False,
                    "pushed_at": recent_push,
                    "default_branch": "main",
                    "owner": {"login": "nimbus-saas", "type": "Organization"},
                },
            )
        if url.endswith("/users/student-dev"):
            user_calls["student-dev"] = user_calls.get("student-dev", 0) + 1
            return httpx.Response(
                200,
                json={
                    "login": "student-dev",
                    "type": "User",
                    "company": None,
                    "blog": "",
                    "location": "Boston, MA",
                },
            )
        if url.endswith("/users/nimbus-saas"):
            user_calls["nimbus-saas"] = user_calls.get("nimbus-saas", 0) + 1
            return httpx.Response(
                200,
                json={
                    "login": "nimbus-saas",
                    "type": "Organization",
                    "name": "Nimbus SaaS Inc.",
                    "blog": "https://nimbussaas.io",
                    "location": "Austin, TX",
                    "bio": "Cloud-native compliance automation",
                    "public_repos": 14,
                },
            )
        if "/orgs/nimbus-saas/public_members" in url:
            return httpx.Response(
                200,
                json=[{"login": "priya-cto"}, {"login": "silent-dev"}],
            )
        if url.endswith("/users/priya-cto"):
            return httpx.Response(
                200,
                json={
                    "login": "priya-cto",
                    "name": "Priya Nair",
                    "bio": "Co-Founder & CTO building cloud security",
                    "email": "priya@nimbussaas.io",
                    "blog": "https://www.linkedin.com/in/priya-nair-cto",
                    "twitter_username": "priyacto",
                },
            )
        if url.endswith("/users/silent-dev"):
            return httpx.Response(
                200,
                json={"login": "silent-dev", "name": "Silent Dev", "email": None, "blog": ""},
            )
        if "raw.githubusercontent.com/nimbus-saas/platform/" in url:
            return httpx.Response(200, text=insecure_yaml)
        return httpx.Response(404)

    connector = GitHubIntelConnector(
        token="test-token",
        transport=httpx.MockTransport(handler),
        include_advisories=False,
        queries=('path:.github/workflows "aws-access-key-id"',),
    )
    payloads = await connector.fetch_new(since=now - timedelta(days=7))

    # Personal User repo excluded; only the two Organization workflows remain.
    assert len(payloads) == 2
    assert all(p.github_org_hint == "nimbus-saas" for p in payloads)
    assert user_calls["nimbus-saas"] == 1  # cached across multiple workflows in same org

    primary = payloads[0]
    assert primary.company_name == "Nimbus SaaS Inc."
    assert primary.domain_hint == "nimbussaas.io"
    assert primary.structured_data["org_profile"]["country_code"] == "US"
    assert primary.structured_data["org_profile"]["employee_count_est"] == 25
    assert primary.structured_data["org_profile"]["is_b2b_saas"] is True
    assert len(primary.structured_data["contacts"]) == 1
    assert primary.structured_data["contacts"][0]["github_username"] == "priya-cto"

    # Ingesting both files into Postgres enriches Company, upserts Person+Contacts cleanly,
    # and populates S_fit + S_contact immediately on Opportunity.
    first_result = await ingest_payload(db_session, payloads[0])
    second_result = await ingest_payload(db_session, payloads[1])
    assert first_result.company_id == second_result.company_id
    assert first_result.opportunity_id == second_result.opportunity_id

    company = await db_session.get(Company, first_result.company_id)
    assert company is not None
    assert company.country_code == "US"
    assert company.employee_count_est == 25
    assert company.tech_stack.get("is_b2b_saas") is True
    assert company.tech_stack.get("aws") is True
    assert company.tech_stack.get("terraform") is True

    people = (
        await db_session.scalars(select(Person).where(Person.company_id == company.id))
    ).all()
    assert len(people) == 1
    assert people[0].full_name == "Priya Nair"
    assert people[0].persona_type == PersonaType.CTO

    contacts = (
        await db_session.scalars(select(Contact).where(Contact.person_id == people[0].id))
    ).all()
    assert len(contacts) >= 3  # EMAIL, LINKEDIN_DM, GITHUB (+ OTHER twitter)

    opp = await db_session.get(Opportunity, first_result.opportunity_id)
    assert opp is not None
    assert opp.fit_score is not None and opp.fit_score >= 80.0
    assert opp.contact_score is not None and opp.contact_score >= 25.0
    assert opp.total_score is not None and opp.total_score > 0


@pytest.mark.asyncio
async def test_crt_trust_falls_back_to_certspotter_on_crtsh_502() -> None:
    """Verify crt_trust transparently falls back to Cert Spotter when crt.sh returns 502."""
    now = datetime.now(UTC)
    recent_ts = (now - timedelta(hours=12)).isoformat()
    crtsh_attempts = 0
    certspotter_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal crtsh_attempts, certspotter_calls
        url = str(request.url)
        if "crt.sh" in url:
            crtsh_attempts += 1
            return httpx.Response(502, text="Bad Gateway")
        if "api.certspotter.com" in url:
            certspotter_calls += 1
            return httpx.Response(
                200,
                json=[
                    {
                        "id": "cs-101",
                        "dns_names": ["trust.client.vanta.com"],
                        "not_before": recent_ts,
                        "issuer": {"name": "ZeroSSL"},
                    },
                    {
                        "id": "cs-102",
                        "dns_names": ["trust.finshield.io", "*.trust.finshield.io"],
                        "not_before": recent_ts,
                        "issuer": {"name": "Let's Encrypt R11"},
                    },
                ],
            )
        return httpx.Response(404)

    connector = CrtTrustConnector(transport=httpx.MockTransport(handler))
    payloads = await connector.fetch_new(since=now - timedelta(days=7))

    assert crtsh_attempts == 3
    assert certspotter_calls == 1
    assert len(payloads) == 1
    assert payloads[0].domain_hint == "finshield.io"
    assert payloads[0].structured_data["ct_provider"] == "certspotter"
    assert payloads[0].signal_category == SignalCategory.COMMERCIAL_TRIGGER
    assert payloads[0].evidence_scope == EvidenceScope.TRUST_CERT


@pytest.mark.asyncio
async def test_github_intel_filters_enterprises_educators_and_uses_contributors() -> (
    None
):
    """Exclude >120-repo orgs and edu/non-profit accounts; fall back to repo contributors."""
    now = datetime.now(UTC)
    recent_push = (now - timedelta(days=2)).isoformat()
    insecure_yaml = """
name: Deploy
on: [push]
permissions: write-all
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          aws-access-key-id: ${{ secrets.AWS_ACCESS_KEY_ID }}
"""

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "/search/code" in url:
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "path": ".github/workflows/ci.yml",
                            "html_url": "https://github.com/enterprise-org/core/blob/main/.github/workflows/ci.yml",
                            "repository": {"full_name": "enterprise-org/core", "fork": False},
                        },
                        {
                            "path": ".github/workflows/ci.yml",
                            "html_url": "https://github.com/cloud-academy/lab/blob/main/.github/workflows/ci.yml",
                            "repository": {"full_name": "cloud-academy/lab", "fork": False},
                        },
                        {
                            "path": ".github/workflows/deploy.yml",
                            "html_url": "https://github.com/privatemem-saas/infra/blob/main/.github/workflows/deploy.yml",
                            "repository": {"full_name": "privatemem-saas/infra", "fork": False},
                        },
                    ]
                },
            )
        if url.endswith("/repos/enterprise-org/core"):
            return httpx.Response(
                200,
                json={
                    "fork": False,
                    "archived": False,
                    "pushed_at": recent_push,
                    "default_branch": "main",
                    "owner": {"login": "enterprise-org"},
                },
            )
        if url.endswith("/repos/cloud-academy/lab"):
            return httpx.Response(
                200,
                json={
                    "fork": False,
                    "archived": False,
                    "pushed_at": recent_push,
                    "default_branch": "main",
                    "owner": {"login": "cloud-academy"},
                },
            )
        if url.endswith("/repos/privatemem-saas/infra"):
            return httpx.Response(
                200,
                json={
                    "fork": False,
                    "archived": False,
                    "pushed_at": recent_push,
                    "default_branch": "main",
                    "owner": {"login": "privatemem-saas"},
                },
            )
        if url.endswith("/users/enterprise-org"):
            return httpx.Response(
                200,
                json={
                    "login": "enterprise-org",
                    "type": "Organization",
                    "name": "Mega Enterprise Corp",
                    "blog": "https://megaenterprise.com",
                    "public_repos": 250,
                },
            )
        if url.endswith("/users/cloud-academy"):
            return httpx.Response(
                200,
                json={
                    "login": "cloud-academy",
                    "type": "Organization",
                    "name": "DevOps Bootcamp Academy",
                    "bio": "Free university tutorial course for students",
                    "blog": "https://cloudlab.edu",
                    "public_repos": 12,
                },
            )
        if url.endswith("/users/privatemem-saas"):
            return httpx.Response(
                200,
                json={
                    "login": "privatemem-saas",
                    "type": "Organization",
                    "name": "PrivateMem SaaS",
                    "blog": "https://privatemem.io",
                    "location": "London, UK",
                    "bio": "B2B developer observability",
                    "public_repos": 16,
                },
            )
        if "/orgs/privatemem-saas/public_members" in url:
            return httpx.Response(200, json=[])
        if "/repos/privatemem-saas/infra/contributors" in url:
            return httpx.Response(
                200,
                json=[
                    {"login": "dependabot[bot]", "type": "Bot"},
                    {"login": "alex-eng", "type": "User"},
                ],
            )
        if url.endswith("/users/alex-eng"):
            return httpx.Response(
                200,
                json={
                    "login": "alex-eng",
                    "type": "User",
                    "name": "Alex Rivera",
                    "bio": "Founder & VP Eng",
                    "email": "alex@privatemem.io",
                },
            )
        if "raw.githubusercontent.com/privatemem-saas/infra/" in url:
            return httpx.Response(200, text=insecure_yaml)
        return httpx.Response(404)

    connector = GitHubIntelConnector(
        token="test-token",
        transport=httpx.MockTransport(handler),
        include_advisories=False,
        queries=('path:.github/workflows "aws-access-key-id"',),
    )
    payloads = await connector.fetch_new(since=now - timedelta(days=7))

    assert len(payloads) == 1
    assert payloads[0].github_org_hint == "privatemem-saas"
    assert payloads[0].domain_hint == "privatemem.io"
    assert payloads[0].structured_data["org_profile"]["country_code"] == "GB"
    assert len(payloads[0].structured_data["contacts"]) == 1
    assert payloads[0].structured_data["contacts"][0]["github_username"] == "alex-eng"
    assert payloads[0].structured_data["contacts"][0]["email"] == "alex@privatemem.io"


@pytest.mark.asyncio
async def test_hiring_ats_candidate_slugs_corroborates_existing_company_and_boosts_score(
    db_session: AsyncSession,
) -> None:
    """Verify candidate_slugs probes ATS boards, merges on Company, and promotes score."""
    slugs, domain_map = derive_candidate_slugs(["unstructured.io", "acme-io.com"])
    assert slugs == ["unstructured", "acme-io", "acmeio"]
    assert domain_map == {
        "unstructured": "unstructured.io",
        "acme-io": "acme-io.com",
        "acmeio": "acme-io.com",
    }

    now = datetime.now(UTC)
    opened_25d = now - timedelta(days=25)

    # First ingest an initial GitHub tech-gap signal for unstructured.io (single signal < 52).
    from app.connectors.base import RawSignalPayload

    initial_payload = RawSignalPayload(
        source_name="github_intel",
        external_id="unstructured-io/platform:.github/workflows/deploy.yml",
        source_url="https://github.com/unstructured-io/platform/blob/main/.github/workflows/deploy.yml",
        company_name="Unstructured",
        domain_hint="unstructured.io",
        github_org_hint="unstructured-io",
        signal_type="github_workflow_security_gap",
        signal_category=SignalCategory.TECH_GAP,
        evidence_scope=EvidenceScope.PUBLIC_REPO_INDICATOR,
        raw_excerpt="[AWS-001] Static AWS credentials in deploy.yml",
        structured_data={
            "repo_name": "unstructured-io/platform",
            "file_path": ".github/workflows/deploy.yml",
            "findings": [
                {
                    "finding_type": "STATIC_AWS_CREDENTIALS",
                    "severity": "CRITICAL",
                    "repo_name": "unstructured-io/platform",
                    "file_path": ".github/workflows/deploy.yml",
                },
                {
                    "finding_type": "PERMISSIONS_WRITE_ALL",
                    "severity": "HIGH",
                    "repo_name": "unstructured-io/platform",
                    "file_path": ".github/workflows/deploy.yml",
                },
                {
                    "finding_type": "MISSING_IAC_SCANNER",
                    "severity": "HIGH",
                    "repo_name": "unstructured-io/platform",
                    "file_path": ".github/workflows/deploy.yml",
                },
            ],
            "org_profile": {
                "company_name": "Unstructured",
                "country_code": "US",
                "employee_count_est": 40,
                "tech_stack": {
                    "is_b2b_saas": True,
                    "aws": True,
                    "github": True,
                    "terraform": True,
                },
            },
        },
        captured_at=now - timedelta(days=1),
    )
    first = await ingest_payload(db_session, initial_payload)
    assert first.opportunity_id is not None

    opp_before = await db_session.get(Opportunity, first.opportunity_id)
    assert opp_before is not None
    assert opp_before.total_score is not None and opp_before.total_score < 52.0

    def ats_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "greenhouse.io/v1/boards/unstructured/jobs" in url:
            return httpx.Response(
                200,
                json={
                    "jobs": [
                        {
                            "id": 8801,
                            "title": "Senior Cloud & DevOps Security Engineer",
                            "absolute_url": "https://boards.greenhouse.io/unstructured/jobs/8801",
                            "first_published": opened_25d.isoformat(),
                        }
                    ]
                },
            )
        return httpx.Response(404)

    connector = HiringAtsConnector(
        candidate_slugs=["unstructured"],
        transport=httpx.MockTransport(ats_handler),
    )
    hiring_payloads = await connector.fetch_new(since=now - timedelta(days=7))
    assert len(hiring_payloads) == 1
    assert hiring_payloads[0].structured_data["ats_provider"] == "greenhouse"

    second = await ingest_payload(db_session, hiring_payloads[0])
    assert second.company_id == first.company_id
    assert second.opportunity_id == first.opportunity_id

    opp_after = await db_session.get(Opportunity, first.opportunity_id)
    assert opp_after is not None
    assert opp_after.intent_score is not None and opp_after.intent_score >= 35.0
    assert opp_after.urgency_score is not None and opp_after.urgency_score >= 35.0
    assert opp_after.total_score is not None and opp_after.total_score >= 52.0
    assert opp_after.priority_tier in {PriorityTier.A, PriorityTier.B}


@pytest.mark.asyncio
async def test_github_intel_search_pagination_per_page_and_sort_indexed() -> None:
    """Verify fetch_new clamps per_page to [10, 50], sets sort=indexed, and rotates page."""
    captured_params: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if "/search/code" in str(request.url):
            captured_params.append(dict(request.url.params))
            return httpx.Response(200, json={"total_count": 0, "items": []})
        return httpx.Response(404)

    connector = GitHubIntelConnector(
        token="test-token",
        transport=httpx.MockTransport(handler),
        include_advisories=False,
        queries=('path:.github/workflows "aws-access-key-id"',),
    )
    since = datetime.now(UTC) - timedelta(days=7)

    await connector.fetch_new(since, limit=4)
    await connector.fetch_new(since, limit=30)
    await connector.fetch_new(since, limit=80)

    assert len(captured_params) == 3
    assert [p["per_page"] for p in captured_params] == ["10", "30", "50"]
    assert all(p["sort"] == "indexed" for p in captured_params)
    pages = [int(p["page"]) for p in captured_params]
    assert set(pages) == {1, 2, 3}


@pytest.mark.asyncio
async def test_hiring_ats_default_slugs_and_new_public_connectors() -> None:
    """Verify 30+ default ATS slugs, urlscan CT fallback, Remotive, Lobsters, WAAS, Funding."""
    from app.connectors.funding_intel import FundingIntelConnector
    from app.connectors.hiring_ats import (
        DEFAULT_ASHBY_SLUGS,
        DEFAULT_ATS_DOMAINS,
        DEFAULT_GREENHOUSE_SLUGS,
        DEFAULT_LEVER_SLUGS,
    )
    from app.connectors.job_boards import RemotiveConnector, WorkAtAStartupConnector
    from app.connectors.lobsters import LobstersConnector

    unique_default_slugs = (
        set(DEFAULT_ASHBY_SLUGS) | set(DEFAULT_GREENHOUSE_SLUGS) | set(DEFAULT_LEVER_SLUGS)
    )
    assert len(unique_default_slugs) >= 30
    required_slugs = {
        "notion",
        "linear",
        "vercel",
        "anthropic",
        "openai",
        "stripe",
        "figma",
        "ramp",
    }
    assert required_slugs.issubset(unique_default_slugs)
    assert DEFAULT_ATS_DOMAINS["linear"] == "linear.app"

    now = datetime.now(UTC)
    recent_ts = (now - timedelta(hours=6)).isoformat()

    # 1) crt_trust urlscan + per-domain CertSpotter fallback when crt.sh=502 & domain=trust=403
    def ct_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "crt.sh" in url:
            return httpx.Response(502, text="Bad Gateway")
        if "domain=trust" in url:
            return httpx.Response(403, json={"code": "not_allowed_by_plan"})
        if "urlscan.io" in url:
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "_id": "us-1",
                            "task": {
                                "uuid": "us-1",
                                "domain": "trust.acmecloud.io",
                                "time": recent_ts,
                                "tags": [],
                            },
                            "page": {
                                "domain": "trust.acmecloud.io",
                                "tlsIssuer": "Let's Encrypt",
                            },
                        }
                    ]
                },
            )
        if "domain=linear.app" in url:
            return httpx.Response(
                200,
                json=[
                    {
                        "id": "cs-lin-1",
                        "dns_names": ["trust.linear.app"],
                        "not_before": recent_ts,
                    }
                ],
            )
        return httpx.Response(404)

    crt = CrtTrustConnector(
        transport=httpx.MockTransport(ct_handler),
        probe_domains=("linear.app",),
    )
    ct_payloads = await crt.fetch_new(now - timedelta(days=7))
    assert {p.domain_hint for p in ct_payloads} == {"acmecloud.io", "linear.app"}

    # 2) Remotive
    remotive = RemotiveConnector(
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(
                200,
                json={
                    "jobs": [
                        {
                            "id": 101,
                            "title": "Senior DevOps & AWS Security Engineer",
                            "company_name": "CloudAcme",
                            "url": "https://remotive.com/remote-jobs/devops/aws-sec-101",
                            "publication_date": recent_ts,
                            "tags": ["aws", "terraform"],
                            "description": "<p>Harden GitHub Actions and AWS IAM.</p>",
                        }
                    ]
                },
            )
        )
    )
    rem_payloads = await remotive.fetch_new(now - timedelta(days=7))
    assert len(rem_payloads) == 1
    assert rem_payloads[0].structured_data["platform"] == "remotive"

    # 3) Lobsters
    lobsters = LobstersConnector(
        feeds=("https://lobste.rs/t/security.json",),
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(
                200,
                json=[
                    {
                        "short_id": "abc123",
                        "created_at": recent_ts,
                        "title": "Migrating GitHub Actions to AWS OIDC & Terraform",
                        "url": "https://secops.example.io/blog/oidc",
                        "comments_url": "https://lobste.rs/s/abc123/migrating_oidc",
                        "tags": ["security", "devops"],
                        "submitter_user": "alice",
                        "score": 12,
                        "comment_count": 3,
                    }
                ],
            )
        ),
    )
    lob_payloads = await lobsters.fetch_new(now - timedelta(days=7))
    assert len(lob_payloads) == 1
    assert lob_payloads[0].domain_hint == "secops.example.io"
    assert lob_payloads[0].structured_data["platform"] == "lobsters"

    # 4) Work at a Startup (data-page + yc-oss)
    waas_payload_json = (
        '{"props":{"jobs":[{"id":55,"title":"Founding Infrastructure Engineer",'
        '"companyName":"Flair Labs","companySlug":"flair-labs",'
        '"roleType":"Backend","companyOneLiner":"AWS infra"}]}}'
    )
    import html as _html

    waas_html = f'<div id="app" data-page="{_html.escape(waas_payload_json)}"></div>'
    waas = WorkAtAStartupConnector(
        transport=httpx.MockTransport(
            lambda req: httpx.Response(200, text=waas_html)
            if "workatastartup.com" in str(req.url)
            else httpx.Response(200, json=[])
        )
    )
    waas_payloads = await waas.fetch_new(now - timedelta(days=7))
    assert len(waas_payloads) == 1
    assert waas_payloads[0].structured_data["platform"] == "workatastartup"

    # 5) Funding Intel (SEC Form D + YC OSS)
    def fund_handler(req: httpx.Request) -> httpx.Response:
        if "efts.sec.gov" in str(req.url):
            return httpx.Response(
                200,
                json={
                    "hits": {
                        "hits": [
                            {
                                "_source": {
                                    "ciks": ["0001234567"],
                                    "display_names": ["CloudPulse Inc.  (CIK 0001234567)"],
                                    "adsh": "0001234567-26-000001",
                                    "file_date": "2026-12-01",
                                }
                            }
                        ]
                    }
                },
            )
        return httpx.Response(
            200,
            json=[
                {
                    "name": "SecureStack",
                    "slug": "securestack",
                    "batch": "W26",
                    "website": "https://securestack.io",
                    "one_liner": "Cloud security automation",
                    "industry": "B2B",
                    "team_size": 12,
                }
            ],
        )

    funding = FundingIntelConnector(transport=httpx.MockTransport(fund_handler))
    fund_payloads = await funding.fetch_new(now - timedelta(days=30))
    assert len(fund_payloads) == 2
    assert all(p.structured_data["platform"] == "funding_intel" for p in fund_payloads)
