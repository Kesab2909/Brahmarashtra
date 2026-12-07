"""Unit and integration tests for the Deep GitHub Lead Intelligence Engine."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from urllib.parse import unquote_plus

import httpx
import pytest

from app.connectors.github_intel import GitHubIntelConnector
from app.db.models import EvidenceScope, SignalCategory


@pytest.mark.asyncio
async def test_github_intel_track_a_and_track_b_leads_and_noise_filtering() -> None:
    """Verify Track A hiring/bounty/internship, Track B OIDC/PITR/K8s pain, and noise filtering."""
    now = datetime.now(UTC)
    recent_push = (now - timedelta(days=3)).isoformat()
    stale_push = (now - timedelta(days=45)).isoformat()
    recent_issue = (now - timedelta(hours=12)).isoformat()

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        decoded_url = unquote_plus(url)

        if "/search/code" in url:
            return httpx.Response(200, json={"total_count": 0, "items": []})

        if "/advisories" in url:
            return httpx.Response(200, json=[])

        if "/search/issues" in url:
            # Track B1: OIDC / AWS_ACCESS_KEY_ID pain
            if "AWS_ACCESS_KEY_ID" in decoded_url:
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
                                    "Migrate AWS_ACCESS_KEY_ID to GitHub Actions OIDC "
                                    "before SOC 2 audit"
                                ),
                                "body": (
                                    "We need to rotate IAM keys and adopt "
                                    "sts:AssumeRoleWithWebIdentity."
                                ),
                                "labels": [{"name": "security"}],
                                "created_at": recent_issue,
                                "user": {"login": "nimbus-cto", "type": "User"},
                            },
                            {
                                "number": 102,
                                "html_url": "https://github.com/hobbyuser/toy-app/issues/102",
                                "repository_url": "https://api.github.com/repos/hobbyuser/toy-app",
                                "title": "Testing OIDC with AWS_ACCESS_KEY_ID",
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
            # Track B2: PITR / RDS / Disaster Recovery pain
            if "PITR" in decoded_url:
                return httpx.Response(
                    200,
                    json={
                        "items": [
                            {
                                "number": 201,
                                "html_url": "https://github.com/finledger/core/issues/201",
                                "repository_url": "https://api.github.com/repos/finledger/core",
                                "title": (
                                    "Need RDS backup PITR and Postgres failover "
                                    "for RPO/RTO compliance"
                                ),
                                "body": (
                                    "Preparing disaster recovery runbook for "
                                    "point-in-time recovery."
                                ),
                                "labels": [{"name": "infrastructure"}],
                                "created_at": recent_issue,
                                "user": {"login": "finledger-lead", "type": "User"},
                            }
                        ]
                    },
                )
            # Track B3: Terraform drift / EKS hardening
            if "terraform drift" in decoded_url:
                return httpx.Response(
                    200,
                    json={
                        "items": [
                            {
                                "number": 301,
                                "html_url": "https://github.com/nimbuscloud/platform/issues/301",
                                "repository_url": "https://api.github.com/repos/nimbuscloud/platform",
                                "title": "EKS security & terraform drift remediation needed",
                                "body": "Enforce IAM least privilege and CI/CD hardening.",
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
                                    "[Bounty] Paid consultant for Terraform & Kubernetes "
                                    "AWS security audit"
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
                                "title": "[For Hire] DevOps engineer looking for work in AWS",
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
                                    "[Hiring] Summer 2027 Cloud Security & Kubernetes Internship"
                                ),
                                "body": "Paid infrastructure co-op for student engineer.",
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
                                    "title": "We are hiring a Senior Platform SRE (AWS, Terraform)",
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
            # < 15 stars, but org-owned with commits < 14 days!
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
            # Personal toy repo (<15 stars, User, stale) -> must be excluded!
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
    payloads = await connector.fetch_new(since=now - timedelta(days=7), limit=30)

    by_url = {str(p.source_url): p for p in payloads}

    # Toy repo, bot bump, generic feature request, and [For Hire] spam must be excluded.
    assert "https://github.com/hobbyuser/toy-app/issues/102" not in by_url
    assert "https://github.com/nimbuscloud/platform/issues/103" not in by_url
    assert "https://github.com/vaultflow/api/issues/402" not in by_url
    assert "https://github.com/vaultflow/api/issues/403" not in by_url

    # Track B1: OIDC / IAM pain
    oidc = by_url["https://github.com/nimbuscloud/platform/issues/101"]
    assert oidc.signal_type == "github_remediation_oidc_pain"
    assert oidc.signal_category == SignalCategory.ACTIVE_DEMAND
    assert oidc.domain_hint == "nimbuscloud.io"
    assert oidc.structured_data["opportunity_type"] == "freelance"
    assert oidc.structured_data["signal_reason"] == "GitHub OIDC/IAM Pain"
    assert oidc.structured_data["proof_of_work_angle"] == "AWS-CICD-Security-Baseline"
    assert "AWS_ACCESS_KEY_ID" in oidc.structured_data["matched_pain_signals"]
    assert len(oidc.structured_data["contacts"]) == 1

    # Track B2: PITR / DR pain (low stars but org with <14d commits)
    pitr = by_url["https://github.com/finledger/core/issues/201"]
    assert pitr.signal_type == "github_remediation_pitr_pain"
    assert pitr.domain_hint == "finledger.dev"
    assert pitr.structured_data["opportunity_type"] == "freelance"
    assert pitr.structured_data["signal_reason"] == "GitHub PITR/DR Pain"
    assert pitr.structured_data["proof_of_work_angle"] == "VaultSweep DR"
    assert "PITR" in pitr.structured_data["matched_pain_signals"]

    # Track B3: K8s / Terraform drift hardening
    k8s = by_url["https://github.com/nimbuscloud/platform/issues/301"]
    assert k8s.signal_type == "github_remediation_k8s_tf_pain"
    assert k8s.structured_data["opportunity_type"] == "freelance"
    assert k8s.structured_data["signal_reason"] == "GitHub K8s/Terraform Hardening"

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
    call_counts = {"search_issues": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        decoded = unquote_plus(url)
        if "/search/code" in url:
            return httpx.Response(200, json={"items": []})
        if "/advisories" in url:
            return httpx.Response(200, json=[])
        if "/search/issues" in url:
            call_counts["search_issues"] += 1
            if "AWS_ACCESS_KEY_ID" in decoded:
                return httpx.Response(200, json={"items": []})
            if "PITR" in decoded:
                if request.headers.get("If-None-Match") == '"etag-pitr-1"':
                    return httpx.Response(304)
                return httpx.Response(
                    200,
                    headers={"ETag": '"etag-pitr-1"'},
                    json={
                        "items": [
                            {
                                "number": 77,
                                "html_url": "https://github.com/acme/db/issues/77",
                                "repository_url": "https://api.github.com/repos/acme/db",
                                "title": "RDS backup PITR failover test",
                                "body": "Need disaster recovery check",
                                "labels": [],
                                "created_at": recent_issue,
                                "user": {"login": "cto", "type": "User"},
                            }
                        ]
                    },
                )
            # Simulate rate limit on remaining queries
            return httpx.Response(429, headers={"X-RateLimit-Remaining": "0"})
        if url.endswith("/repos/acme/db"):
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
    assert any(str(p.source_url) == "https://github.com/acme/db/issues/77" for p in first_run)
    assert '"etag-pitr-1"' in {v[0] for v in connector._etag_cache.values()}

    second_run = await connector.fetch_new(now - timedelta(days=7), limit=20)
    assert any(str(p.source_url) == "https://github.com/acme/db/issues/77" for p in second_run)
