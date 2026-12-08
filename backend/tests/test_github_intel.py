"""Unit and integration tests for the Deep GitHub Lead Intelligence Engine."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from urllib.parse import unquote_plus

import httpx
import pytest

from app.connectors.github_intel import GitHubIntelConnector
from app.db.models import EvidenceScope, SignalCategory


@pytest.mark.asyncio
async def test_github_intel_track_a_and_track_b_40kw_leads_and_no_workflow_blobs() -> None:
    """Verify Track A & Track B cover CI/CD, Vanta/SOC2, eBPF/Sandbox, K8s, and never emit blobs."""
    now = datetime.now(UTC)
    recent_push = (now - timedelta(days=3)).isoformat()
    stale_push = (now - timedelta(days=45)).isoformat()
    recent_issue = (now - timedelta(hours=12)).isoformat()
    code_search_called = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal code_search_called
        url = str(request.url)
        decoded_url = unquote_plus(url)

        if "/search/code" in url:
            code_search_called = True
            return httpx.Response(200, json={"total_count": 0, "items": []})

        if "/advisories" in url:
            return httpx.Response(200, json=[])

        if "/search/issues" in url:
            # Track B1: CI/CD hardening (not Track A is:issue bounty query)
            if "Zizmor" in decoded_url and "bounty" not in decoded_url:
                return httpx.Response(
                    200,
                    json={
                        "items": [
                            {
                                "number": 101,
                                "html_url": "https://github.com/nimbuscloud/platform/issues/101",
                                "repository_url": (
                                    "https://api.github.com/repos/nimbuscloud/platform"
                                ),
                                "title": (
                                    "Need Zizmor, SHA Pinning, Checkov, and OIDC migration "
                                    "from AWS_ACCESS_KEY_ID"
                                ),
                                "body": (
                                    "Pipeline Hardening for GitHub Actions using Trivy & Gitleaks."
                                ),
                                "labels": [{"name": "security"}],
                                "created_at": recent_issue,
                                "user": {"login": "nimbus-cto", "type": "User"},
                            },
                            {
                                "number": 102,
                                "html_url": "https://github.com/hobbyuser/toy-app/issues/102",
                                "repository_url": "https://api.github.com/repos/hobbyuser/toy-app",
                                "title": "Testing OIDC with Zizmor",
                                "body": "Personal weekend toy project.",
                                "labels": [],
                                "created_at": recent_issue,
                                "user": {"login": "hobbyuser", "type": "User"},
                            },
                            {
                                "number": 103,
                                "html_url": "https://github.com/nimbuscloud/platform/issues/103",
                                "repository_url": (
                                    "https://api.github.com/repos/nimbuscloud/platform"
                                ),
                                "title": (
                                    "chore(deps): bump aws-actions/configure-aws-credentials "
                                    "from 3 to 4"
                                ),
                                "body": "Automated dependency update for AWS_ACCESS_KEY_ID",
                                "labels": [],
                                "created_at": recent_issue,
                                "user": {"login": "dependabot[bot]", "type": "Bot"},
                            },
                        ]
                    },
                )
            # Track B2: Compliance Automation & vCISO (SOC 2, Vanta, Drata)
            if "Vanta" in decoded_url:
                return httpx.Response(
                    200,
                    json={
                        "items": [
                            {
                                "number": 201,
                                "html_url": "https://github.com/finledger/core/issues/201",
                                "repository_url": "https://api.github.com/repos/finledger/core",
                                "title": (
                                    "Need Vanta & Drata Compliance Automation audit for SOC 2"
                                ),
                                "body": (
                                    "Seeking vCISO guidance for AWS & Terraform "
                                    "Security Guardrails."
                                ),
                                "labels": [{"name": "compliance"}],
                                "created_at": recent_issue,
                                "user": {"login": "finledger-lead", "type": "User"},
                            }
                        ]
                    },
                )
            # Track B3: Runtime / eBPF / Container Sandbox & Prompt Injection Containment
            if "eBPF" in decoded_url and "nftables" in decoded_url:
                return httpx.Response(
                    200,
                    json={
                        "items": [
                            {
                                "number": 251,
                                "html_url": "https://github.com/finledger/core/issues/251",
                                "repository_url": "https://api.github.com/repos/finledger/core",
                                "title": (
                                    "Build eBPF Container Sandbox with netns, nftables, and "
                                    "Prompt Injection Containment"
                                ),
                                "body": (
                                    "AI Agent Security & Runtime Security hardening on "
                                    "Linux Kernel in Golang."
                                ),
                                "labels": [{"name": "security"}],
                                "created_at": recent_issue,
                                "user": {"login": "finledger-lead", "type": "User"},
                            }
                        ]
                    },
                )
            # Track B4: Kubernetes, Helm, ArgoCD, GitOps, Terraform hardening
            if "ArgoCD" in decoded_url:
                return httpx.Response(
                    200,
                    json={
                        "items": [
                            {
                                "number": 301,
                                "html_url": "https://github.com/nimbuscloud/platform/issues/301",
                                "repository_url": (
                                    "https://api.github.com/repos/nimbuscloud/platform"
                                ),
                                "title": (
                                    "Kubernetes, Helm, and ArgoCD GitOps hardening remediation"
                                ),
                                "body": "Platform Engineering audit for Terraform drift.",
                                "labels": [{"name": "security"}],
                                "created_at": recent_issue,
                                "user": {"login": "nimbus-cto", "type": "User"},
                            }
                        ]
                    },
                )
            # Track A1: Hiring & Freelance/Bounty issues
            if "bounty" in decoded_url:
                return httpx.Response(
                    200,
                    json={
                        "items": [
                            {
                                "number": 401,
                                "html_url": "https://github.com/vaultflow/api/issues/401",
                                "repository_url": "https://api.github.com/repos/vaultflow/api",
                                "title": (
                                    "[Bounty] Paid vCISO consultant for Terraform & Kubernetes "
                                    "Cloud Security audit"
                                ),
                                "body": "Hiring a freelance contractor with budget $2500.",
                                "labels": [{"name": "bounty"}, {"name": "help wanted"}],
                                "created_at": recent_issue,
                                "user": {"login": "vault-founder", "type": "User"},
                            },
                            {
                                "number": 402,
                                "html_url": "https://github.com/vaultflow/api/issues/402",
                                "repository_url": "https://api.github.com/repos/vaultflow/api",
                                "title": "feat: add dark mode toggle",
                                "body": "Generic feature request without hiring or stack.",
                                "labels": [{"name": "enhancement"}],
                                "created_at": recent_issue,
                                "user": {"login": "random-user", "type": "User"},
                            },
                            {
                                "number": 403,
                                "html_url": "https://github.com/vaultflow/api/issues/403",
                                "repository_url": "https://api.github.com/repos/vaultflow/api",
                                "title": "[For Hire] DevSecOps engineer looking for work in AWS",
                                "body": "Hire me for Kubernetes!",
                                "labels": [],
                                "created_at": recent_issue,
                                "user": {"login": "applicant1", "type": "User"},
                            },
                        ]
                    },
                )
            # Track A2: Internship issues
            if "internship" in decoded_url:
                return httpx.Response(
                    200,
                    json={
                        "items": [
                            {
                                "number": 501,
                                "html_url": "https://github.com/vaultflow/api/issues/501",
                                "repository_url": "https://api.github.com/repos/vaultflow/api",
                                "title": (
                                    "[Hiring] Summer 2027 Cloud Security & eBPF Internship"
                                ),
                                "body": (
                                    "Paid Linux Kernel & Kubernetes co-op for "
                                    "student engineer."
                                ),
                                "labels": [{"name": "hiring"}],
                                "created_at": recent_issue,
                                "user": {"login": "vault-founder", "type": "User"},
                            }
                        ]
                    },
                )

        if "/graphql" in url:
            return httpx.Response(
                200,
                json={
                    "data": {
                        "search": {
                            "nodes": [
                                {
                                    "id": "DISC_1",
                                    "title": (
                                        "We are hiring a Platform Engineering SRE "
                                        "(Kubernetes, Go, Terraform)"
                                    ),
                                    "url": "https://github.com/vaultflow/api/discussions/12",
                                    "bodyText": "Join our team! Apply with your GitHub profile.",
                                    "createdAt": recent_issue,
                                    "author": {"login": "vault-founder"},
                                    "labels": {"nodes": [{"name": "hiring"}]},
                                    "repository": {
                                        "nameWithOwner": "vaultflow/api",
                                        "isArchived": False,
                                        "isFork": False,
                                    },
                                }
                            ]
                        }
                    }
                },
            )

        if url.endswith("/repos/nimbuscloud/platform"):
            return httpx.Response(
                200,
                json={
                    "fork": False,
                    "archived": False,
                    "stargazers_count": 42,
                    "pushed_at": recent_push,
                    "homepage": "https://nimbuscloud.io",
                    "owner": {"login": "nimbuscloud", "type": "Organization"},
                },
            )
        if url.endswith("/repos/finledger/core"):
            return httpx.Response(
                200,
                json={
                    "fork": False,
                    "archived": False,
                    "stargazers_count": 6,
                    "pushed_at": recent_push,
                    "homepage": "https://finledger.dev",
                    "owner": {"login": "finledger", "type": "Organization"},
                },
            )
        if url.endswith("/repos/hobbyuser/toy-app"):
            return httpx.Response(
                200,
                json={
                    "fork": False,
                    "archived": False,
                    "stargazers_count": 2,
                    "pushed_at": stale_push,
                    "owner": {"login": "hobbyuser", "type": "User"},
                },
            )
        if url.endswith("/repos/vaultflow/api"):
            return httpx.Response(
                200,
                json={
                    "fork": False,
                    "archived": False,
                    "stargazers_count": 30,
                    "pushed_at": recent_push,
                    "homepage": "https://vaultflow.ai",
                    "owner": {"login": "vaultflow", "type": "Organization"},
                },
            )
        if url.endswith("/users/nimbuscloud"):
            return httpx.Response(
                200,
                json={
                    "login": "nimbuscloud",
                    "type": "Organization",
                    "name": "Nimbus Cloud Inc.",
                    "blog": "https://nimbuscloud.io",
                    "description": "Cloud data platform",
                    "location": "San Francisco, CA",
                    "public_repos": 14,
                },
            )
        if url.endswith("/users/finledger"):
            return httpx.Response(
                200,
                json={
                    "login": "finledger",
                    "type": "Organization",
                    "name": "FinLedger",
                    "blog": "https://finledger.dev",
                    "location": "New York, NY",
                    "public_repos": 9,
                },
            )
        if url.endswith("/users/vaultflow"):
            return httpx.Response(
                200,
                json={
                    "login": "vaultflow",
                    "type": "Organization",
                    "name": "VaultFlow AI",
                    "blog": "https://vaultflow.ai",
                    "location": "London, UK",
                    "public_repos": 12,
                },
            )
        if url.endswith("/users/nimbus-cto"):
            return httpx.Response(
                200,
                json={
                    "login": "nimbus-cto",
                    "type": "User",
                    "name": "Alex Rivera",
                    "bio": "CTO @nimbuscloud",
                    "email": "alex@nimbuscloud.io",
                },
            )
        if url.endswith("/users/finledger-lead"):
            return httpx.Response(
                200,
                json={
                    "login": "finledger-lead",
                    "type": "User",
                    "name": "Sam Patel",
                    "bio": "Infrastructure Lead",
                    "email": "sam@finledger.dev",
                },
            )
        if url.endswith("/users/vault-founder"):
            return httpx.Response(
                200,
                json={
                    "login": "vault-founder",
                    "type": "User",
                    "name": "Maya Chen",
                    "bio": "Co-Founder",
                    "email": "maya@vaultflow.ai",
                },
            )
        if "/public_members" in url or "/contributors" in url:
            return httpx.Response(200, json=[])
        return httpx.Response(404)

    connector = GitHubIntelConnector(
        token="test-token",
        transport=httpx.MockTransport(handler),
        include_advisories=False,
    )
    payloads = await connector.fetch_new(since=now - timedelta(days=7), limit=40)

    # Production default must NOT run /search/code for raw .yml workflow blobs.
    assert code_search_called is False
    assert all("/blob/" not in str(p.source_url) for p in payloads)

    by_url = {str(p.source_url): p for p in payloads}

    # Toy repo, bot bump, generic feature request, and [For Hire] spam must be excluded.
    assert "https://github.com/hobbyuser/toy-app/issues/102" not in by_url
    assert "https://github.com/nimbuscloud/platform/issues/103" not in by_url
    assert "https://github.com/vaultflow/api/issues/402" not in by_url
    assert "https://github.com/vaultflow/api/issues/403" not in by_url

    # Track B1: CI/CD & OIDC hardening
    cicd = by_url["https://github.com/nimbuscloud/platform/issues/101"]
    assert cicd.signal_type == "github_remediation_oidc_pain"
    assert cicd.signal_category == SignalCategory.ACTIVE_DEMAND
    assert cicd.domain_hint == "nimbuscloud.io"
    assert cicd.structured_data["opportunity_type"] == "freelance"
    assert cicd.structured_data["signal_reason"] == "GitHub CI/CD & OIDC Hardening"
    assert cicd.structured_data["proof_of_work_angle"] == "AWS-CICD-Security-Baseline"
    assert {"Zizmor", "Checkov", "Trivy", "Gitleaks", "SHA Pinning", "OIDC"}.issubset(
        set(cicd.structured_data["matched_pain_signals"])
    )

    # Track B2: Compliance / Vanta / Drata / SOC 2 / vCISO
    comp = by_url["https://github.com/finledger/core/issues/201"]
    assert comp.signal_type == "github_remediation_compliance_pain"
    assert comp.structured_data["opportunity_type"] == "freelance"
    assert comp.structured_data["signal_reason"] == "GitHub Compliance / SOC 2 Pain"
    assert {"Vanta", "Drata", "SOC 2", "vCISO", "Compliance Automation"}.issubset(
        set(comp.structured_data["matched_pain_signals"])
    )

    # Track B3: eBPF / Container Sandbox / netns / nftables / Prompt Injection Containment
    runtime = by_url["https://github.com/finledger/core/issues/251"]
    assert runtime.signal_type == "github_remediation_runtime_sandbox"
    assert runtime.structured_data["opportunity_type"] == "freelance"
    assert runtime.structured_data["signal_reason"] == "GitHub Runtime & eBPF Security"
    assert runtime.structured_data["proof_of_work_angle"] == "AgentSandbox Runtime"
    assert {
        "eBPF",
        "Container Sandbox",
        "netns",
        "nftables",
        "Prompt Injection Containment",
    }.issubset(set(runtime.structured_data["matched_pain_signals"]))

    # Track B4: Kubernetes / Helm / ArgoCD / GitOps
    k8s = by_url["https://github.com/nimbuscloud/platform/issues/301"]
    assert k8s.signal_type == "github_remediation_k8s_tf_pain"
    assert k8s.structured_data["opportunity_type"] == "freelance"
    assert k8s.structured_data["signal_reason"] == "GitHub K8s/GitOps Hardening"

    # Track A: Bounty/Consulting issue -> freelance
    bounty = by_url["https://github.com/vaultflow/api/issues/401"]
    assert bounty.structured_data["opportunity_type"] == "freelance"
    assert bounty.structured_data["signal_track"] == "track_a_hiring"
    assert bounty.domain_hint == "vaultflow.ai"

    # Track A: Internship issue -> internship
    intern = by_url["https://github.com/vaultflow/api/issues/501"]
    assert intern.structured_data["opportunity_type"] == "internship"
    assert intern.signal_category == SignalCategory.HIRING
    assert intern.evidence_scope == EvidenceScope.JOB_POST

    # Track A: GraphQL Hiring Discussion -> job
    disc = by_url["https://github.com/vaultflow/api/discussions/12"]
    assert disc.structured_data["opportunity_type"] == "job"
    assert disc.signal_type == "github_hiring_discussion"


@pytest.mark.asyncio
async def test_github_intel_etag_caching_and_rate_limit_graceful_degradation() -> None:
    """Verify ETag 304 reuse and graceful stop on HTTP 429 rate-limit."""
    now = datetime.now(UTC)
    recent_push = (now - timedelta(days=2)).isoformat()
    recent_issue = (now - timedelta(hours=5)).isoformat()

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        decoded = unquote_plus(url)
        if "/advisories" in url:
            return httpx.Response(200, json=[])
        if "/search/issues" in url:
            if "Zizmor" in decoded:
                return httpx.Response(200, json={"items": []})
            if "Vanta" in decoded:
                if request.headers.get("If-None-Match") == '"etag-vanta-1"':
                    return httpx.Response(304)
                return httpx.Response(
                    200,
                    headers={"ETag": '"etag-vanta-1"'},
                    json={
                        "items": [
                            {
                                "number": 77,
                                "html_url": "https://github.com/acme/compliance/issues/77",
                                "repository_url": "https://api.github.com/repos/acme/compliance",
                                "title": "Vanta & SOC 2 Compliance Automation audit needed",
                                "body": "Need vCISO remediation for AWS IAM",
                                "labels": [],
                                "created_at": recent_issue,
                                "user": {"login": "cto", "type": "User"},
                            }
                        ]
                    },
                )
            return httpx.Response(429, headers={"X-RateLimit-Remaining": "0"})
        if url.endswith("/repos/acme/compliance"):
            return httpx.Response(
                200,
                json={
                    "fork": False,
                    "archived": False,
                    "stargazers_count": 20,
                    "pushed_at": recent_push,
                    "homepage": "https://acme.io",
                    "owner": {"login": "acme", "type": "Organization"},
                },
            )
        if url.endswith("/users/acme"):
            return httpx.Response(
                200, json={"login": "acme", "type": "Organization", "name": "Acme"}
            )
        if url.endswith("/users/cto"):
            return httpx.Response(
                200, json={"login": "cto", "type": "User", "email": "cto@acme.io"}
            )
        if "/public_members" in url or "/contributors" in url:
            return httpx.Response(200, json=[])
        return httpx.Response(404)

    connector = GitHubIntelConnector(
        token="tok",
        transport=httpx.MockTransport(handler),
        include_advisories=False,
    )
    first_run = await connector.fetch_new(now - timedelta(days=7), limit=20)
    assert any(
        str(p.source_url) == "https://github.com/acme/compliance/issues/77"
        for p in first_run
    )
    assert '"etag-vanta-1"' in {v[0] for v in connector._etag_cache.values()}

    second_run = await connector.fetch_new(now - timedelta(days=7), limit=20)
    assert any(
        str(p.source_url) == "https://github.com/acme/compliance/issues/77"
        for p in second_run
    )


@pytest.mark.asyncio
async def test_github_multi_token_rotation_and_graphql_issue_batching(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify GITHUB_TOKENS round-robin rotation on 429 and GraphQL ISSUE batching."""
    import json
    import time

    from app.config import settings
    from app.connectors.github_intel import GitHubTokenPool

    monkeypatch.setattr(settings, "GITHUB_TOKENS", "pat_one, pat_two, pat_three")
    monkeypatch.setattr(settings, "GITHUB_TOKEN", "pat_fallback")

    pool = GitHubTokenPool.from_config()
    assert pool.tokens == ["pat_one", "pat_two", "pat_three"]

    now = datetime.now(UTC)
    recent_push = (now - timedelta(days=2)).isoformat()
    recent_issue = (now - timedelta(hours=3)).isoformat()
    auth_headers_seen: list[str] = []
    graphql_types_seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        auth = request.headers.get("Authorization", "")
        if "/search/" in url or "/graphql" in url:
            auth_headers_seen.append(auth)

        # Simulate pat_one exhausted on first call -> must rotate to pat_two.
        if auth == "Bearer pat_one":
            return httpx.Response(
                429,
                headers={
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": str(int(time.time()) + 3600),
                },
            )

        if "/search/issues" in url:
            return httpx.Response(
                200,
                headers={"X-RateLimit-Remaining": "25"},
                json={"items": []},
            )

        if "/graphql" in url:
            payload = json.loads(request.content.decode("utf-8"))
            q = payload.get("query", "")
            if "type: ISSUE" in q:
                graphql_types_seen.append("ISSUE")
                return httpx.Response(
                    200,
                    headers={"X-RateLimit-Remaining": "4990"},
                    json={
                        "data": {
                            "search": {
                                "nodes": [
                                    {
                                        "id": "ISSUE_GQL_1",
                                        "number": 88,
                                        "title": (
                                            "Hiring freelance DevSecOps engineer for "
                                            "GitHub Actions OIDC & Zizmor hardening"
                                        ),
                                        "url": "https://github.com/secscale/infra/issues/88",
                                        "bodyText": (
                                            "Looking for a contractor to migrate static AWS IAM "
                                            "keys to OIDC and pin actions with SHA Pinning."
                                        ),
                                        "createdAt": recent_issue,
                                        "author": {"login": "sec-cto"},
                                        "labels": {"nodes": [{"name": "bounty"}]},
                                        "repository": {
                                            "nameWithOwner": "secscale/infra",
                                            "isArchived": False,
                                            "isFork": False,
                                            "stargazerCount": 42,
                                            "pushedAt": recent_push,
                                            "owner": {"login": "secscale"},
                                        },
                                    }
                                ]
                            }
                        }
                    },
                )
            graphql_types_seen.append("DISCUSSION")
            return httpx.Response(200, json={"data": {"search": {"nodes": []}}})

        if url.endswith("/repos/secscale/infra"):
            return httpx.Response(
                200,
                json={
                    "fork": False,
                    "archived": False,
                    "stargazers_count": 42,
                    "pushed_at": recent_push,
                    "homepage": "https://secscale.io",
                    "owner": {"login": "secscale", "type": "Organization"},
                },
            )
        if url.endswith("/users/secscale"):
            return httpx.Response(
                200, json={"login": "secscale", "type": "Organization", "name": "SecScale"}
            )
        if url.endswith("/users/sec-cto"):
            return httpx.Response(
                200, json={"login": "sec-cto", "type": "User", "email": "cto@secscale.io"}
            )
        if "/public_members" in url or "/contributors" in url:
            return httpx.Response(200, json=[])
        return httpx.Response(404)

    connector = GitHubIntelConnector(
        transport=httpx.MockTransport(handler),
        include_advisories=False,
    )
    payloads = await connector.fetch_new(now - timedelta(days=7), limit=20)

    assert "Bearer pat_one" in auth_headers_seen
    assert "Bearer pat_two" in auth_headers_seen
    assert "Bearer pat_three" in auth_headers_seen
    assert "ISSUE" in graphql_types_seen

    urls = {str(p.source_url): p for p in payloads}
    assert "https://github.com/secscale/infra/issues/88" in urls
    issue_payload = urls["https://github.com/secscale/infra/issues/88"]
    assert issue_payload.domain_hint == "secscale.io"
    assert issue_payload.structured_data["opportunity_type"] == "freelance"
