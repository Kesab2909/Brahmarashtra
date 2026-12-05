"""Unit tests for Bucket 1 upgrades across connectors, CLI, prompts, and scheduler."""

from __future__ import annotations

import imaplib
import json
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage
from pathlib import Path

import httpx
import pytest

from app.ai.brief_agent import render_locked_sow_markdown
from app.ai.outreach_agent import (
    CTO_RISK_REVERSAL_CLAUSE,
    OUTREACH_SYSTEM_PROMPT,
    PARTNER_RISK_REVERSAL_CLAUSE,
    _extract_evidence_hooks,
    enforce_outreach_guardrails,
)
from app.connectors.github_intel import GitHubIntelConnector
from app.connectors.github_issues import (
    TARGET_ISSUE_REPOS,
    GitHubIssuesConnector,
)
from app.connectors.launch_radar import (
    LAUNCH_RADAR_TRIGGERS,
    LaunchRadarConnector,
)
from app.connectors.marketplace_imap import (
    ALERT_DOMAIN_TAGS,
    MarketplaceImapConnector,
    _extract_sender_domain,
    parse_marketplace_email,
)
from app.connectors.partner_dir import (
    DEFAULT_PARTNER_SEED_FILE,
    WHOLESALE_OFFER_LABEL,
    PartnerDirConnector,
)
from app.db.models import FindingSeverity, FindingType, PriorityTier, SignalCategory
from app.pipeline.scorer import classify_priority_tier, score_from_subscores
from app.pipeline.yaml_analyzer import TechnicalFindingCandidate
from app.workers.scheduler import create_scheduler
from scripts.harden_workflow import (
    harden_workflow_yaml,
    render_pr_summary_markdown,
)
from scripts.harden_workflow import (
    main as harden_workflow_main,
)


@pytest.mark.asyncio
async def test_partner_dir_loads_seed_json_and_csv_and_filters_over_25(tmp_path: Path) -> None:
    """Verify >=40 curated seeds, CSV bulk import, domain dedup, and strict size/Big-4 filtering."""
    raw_seeds = json.loads(DEFAULT_PARTNER_SEED_FILE.read_text(encoding="utf-8"))
    assert len(raw_seeds) >= 40
    required_keys = {
        "company_name",
        "domain",
        "partner_type",
        "employee_count",
        "compliance_focus",
        "contact_title",
        "pitch_angle",
    }
    categories = {item["partner_type"] for item in raw_seeds}
    assert categories == {
        "Boutique vCISO Consultancy",
        "Boutique Pentest Firm",
        "SaaS MVP Agency",
    }
    for item in raw_seeds:
        assert required_keys.issubset(item.keys())
        assert 1 <= int(item["employee_count"]) <= 25
        assert item["compliance_focus"]
        assert item["contact_title"]
        assert item["pitch_angle"]

    csv_seed = tmp_path / "partner_import.csv"
    csv_rows = [
        (
            "company_name,domain,employee_count,partner_type,"
            "compliance_focus,contact_title,pitch_angle,country_code"
        ),
        (
            "MicroSec Advisory, https://WWW.MicroSec.io/ ,4,Boutique vCISO Consultancy,"
            "Vanta;SOC 2,Principal vCISO,Fast AWS fixes,US"
        ),
        (
            "MicroSec Duplicate,microsec.io,10,Boutique Pentest Firm,"
            "Drata,Founder,Updated wholesale fit,US"
        ),
        "Enterprise Audit Group,mega-audit.io,26,Global Audit,SOC 2,Partner,Too big,US",
        (
            "Deloitte Cyber Boutique,deloittecyber.com,15,Boutique vCISO Consultancy,"
            "Vanta,Partner,Big-4 rejected,US"
        ),
        (
            "MidMarket Range Firm,midrange.io,11-50,Boutique Pentest Firm,"
            "SOC 2,Founder,Over 25 range rejected,US"
        ),
        "Drata,drata.com,12,Boutique vCISO Consultancy,Drata,Founder,Aggregator host rejected,US",
    ]
    csv_seed.write_text("\n".join(csv_rows) + "\n", encoding="utf-8")

    connector = PartnerDirConnector(
        feed_urls=(),
        seed_files=[DEFAULT_PARTNER_SEED_FILE, csv_seed],
    )
    payloads = await connector.fetch_new(datetime.now(UTC) - timedelta(days=1))

    names = {p.company_name for p in payloads}
    domains = [p.domain_hint for p in payloads]
    assert len(domains) == len(set(domains))
    assert "Bastion vCISO Advisory" in names
    assert "MicroSec Duplicate" in names
    assert "MicroSec Advisory" not in names
    assert "Enterprise Audit Group" not in names
    assert "Deloitte Cyber Boutique" not in names
    assert "MidMarket Range Firm" not in names
    assert "Drata" not in names
    assert len(payloads) == len(raw_seeds) + 1

    micro = next(p for p in payloads if p.domain_hint == "microsec.io")
    assert micro.structured_data["org_profile"]["employee_count_est"] == 10
    assert micro.structured_data["org_profile"]["tech_stack"]["partner_boutique"] is True
    assert micro.structured_data["partner_fit_score"] >= 80.0
    assert micro.structured_data["wholesale_offer"] == WHOLESALE_OFFER_LABEL
    assert micro.structured_data["fit_evidence"]["target_tier"] == "Priority A"
    assert WHOLESALE_OFFER_LABEL in micro.raw_excerpt
    assert classify_priority_tier(micro.structured_data["partner_fit_score"]) == PriorityTier.A
    assert (
        score_from_subscores(
            80.0, 0.0, 55.0, 0.0, 0.0, signal_categories=[SignalCategory.PARTNERSHIP]
        ).fit_score
        == 80.0
    )


def test_marketplace_imap_20_domain_tags_html_fallback_and_folder_fallback() -> None:
    """Verify 20-domain tagging, HTML title/link fallback, and Brahmastra-Alerts fallback."""
    # 1) HTML fallback with no regex-matched job URL (e.g., Blogtrottr / F5Bot / Bark)
    msg = EmailMessage()
    msg["Subject"] = "F5Bot Alert: GitHub Actions"
    msg["From"] = "F5Bot <alerts@f5bot.com>"
    msg["Date"] = "Sun, 29 Nov 2026 12:00:00 +0000"
    msg["Message-ID"] = "<f5bot-test-1@f5bot.com>"
    msg.add_alternative(
        """
        <html><body>
          <h2>New mention on Reddit</h2>
          <a href="https://example.org/thread/12345?utm_source=f5bot">
            Need help migrating AWS static keys to GitHub Actions OIDC
          </a>
        </body></html>
        """,
        subtype="html",
    )
    f5_payloads = parse_marketplace_email(msg.as_bytes())
    assert len(f5_payloads) == 1
    assert f5_payloads[0].structured_data["platform"] == "f5bot"
    assert "GitHub Actions" in f5_payloads[0].structured_data["keywords"]

    # 2) Blogtrottr wrapping a Himalayas RSS job link
    bt_msg = EmailMessage()
    bt_msg["Subject"] = "Remote jobs from Himalayas"
    bt_msg["From"] = "Blogtrottr <no-reply@blogtrottr.com>"
    bt_msg["Date"] = "Sun, 29 Nov 2026 12:15:00 +0000"
    bt_msg.set_content(
        "Senior AWS DevSecOps Engineer\n"
        "https://himalayas.app/companies/acme/jobs/aws-devsecops-terraform\n"
    )
    bt_payloads = parse_marketplace_email(bt_msg.as_bytes())
    assert len(bt_payloads) == 1
    assert bt_payloads[0].structured_data["platform"] == "himalayas"
    assert bt_payloads[0].structured_data["via_sender"] == "blogtrottr"

    # 3) Plain-text alert without any URL still produces a payload (never dropped)
    bark_msg = EmailMessage()
    bark_msg["Subject"] = "New Bark Lead: Cloud Security & Terraform Hardening"
    bark_msg["From"] = "Bark Leads <noreply@bark.com>"
    bark_msg["Date"] = "Sun, 29 Nov 2026 12:30:00 +0000"
    bark_msg.set_content("Client looking for AWS IAM + SOC 2 audit hardening ($500 budget).")
    bark_payloads = parse_marketplace_email(bark_msg.as_bytes())
    assert len(bark_payloads) == 1
    assert bark_payloads[0].structured_data["platform"] == "bark"

    # 4) Folder selection falls back cleanly from Brahmastra-Alerts to INBOX
    class _FakeImap:
        def __init__(self) -> None:
            self.selected_calls: list[str] = []

        def select(self, mailbox: str = "INBOX", readonly: bool = False):
            _ = readonly
            self.selected_calls.append(mailbox)
            if mailbox == "INBOX":
                return ("OK", [b"1"])
            raise imaplib.IMAP4.error("Mailbox does not exist")

    imap_conn = MarketplaceImapConnector(
        host="imap.gmail.com", user="test@gmail.com", password="app", folder="INBOX"
    )
    fake = _FakeImap()
    chosen = imap_conn._select_folder_with_fallback(fake)  # type: ignore[arg-type]
    assert chosen == "INBOX"
    assert "Brahmastra-Alerts" in fake.selected_calls
    assert fake.selected_calls[-1] == "INBOX"


@pytest.mark.asyncio
async def test_marketplace_imap_digest_splitting_sniper_tier_and_dedup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify 16+ domain tags, Blogtrottr/F5Bot multi-link splitting, <5m_SNIPER, and dedup."""
    expected_domains = {
        "upwork.com",
        "contra.com",
        "wellfound.com",
        "peopleperhour.com",
        "bark.com",
        "kolabtree.com",
        "workatastartup.com",
        "workingnomads.com",
        "devo.zone",
        "startup.jobs",
        "f5bot.com",
        "blogtrottr.com",
        "himalayas.app",
        "weworkremotely.com",
        "remoteok.com",
        "remotive.com",
    }
    assert expected_domains.issubset(ALERT_DOMAIN_TAGS.keys())
    assert _extract_sender_domain("Upwork <upwork@email.upwork.com>") == "upwork.com"
    assert _extract_sender_domain("Team Bark <team@cmail.bark.com>") == "bark.com"
    assert _extract_sender_domain("Alert <alerts@amazon.com>") == "amazon.com"

    now = datetime(2026, 11, 30, 5, 0, 0, tzinfo=UTC)

    # 1) Blogtrottr multi-link RSS digest splits into 4 distinct job leads
    bt_digest = EmailMessage()
    bt_digest["Subject"] = "Daily Digest: Remote Security & DevOps Feeds"
    bt_digest["From"] = "Blogtrottr <busybee@blogtrottr.com>"
    bt_digest["Date"] = "Mon, 30 Nov 2026 04:50:00 +0000"
    bt_digest["Message-ID"] = "<bt-digest-1@blogtrottr.com>"
    bt_digest.add_alternative(
        """
        <html><body>
          <div><a href="https://remoteok.com/remote-jobs/remote-devsecops-aws-101?utm_source=rss">
            Senior AWS DevSecOps Engineer at CloudNine
          </a></div>
          <div><a href="https://remotive.com/remote-jobs/devops/platform-security-202">
            Platform Security &amp; Terraform Engineer
          </a></div>
          <div><a href="https://himalayas.app/companies/acme/jobs/github-actions-hardening">
            GitHub Actions CI/CD Hardening Specialist
          </a></div>
          <div><a href="https://weworkremotely.com/remote-jobs/fintech-cloud-security-lead">
            Cloud Security Lead (SOC 2 &amp; OIDC)
          </a></div>
          <a href="https://blogtrottr.com/unsubscribe/xyz">Unsubscribe</a>
        </body></html>
        """,
        subtype="html",
    )
    bt_items = parse_marketplace_email(bt_digest.as_bytes(), default_captured_at=now)
    assert len(bt_items) == 4
    assert {p.structured_data["platform"] for p in bt_items} == {
        "remoteok",
        "remotive",
        "himalayas",
        "weworkremotely",
    }
    assert {p.structured_data["board_name"] for p in bt_items} == {
        "Remote OK",
        "Remotive",
        "Himalayas",
        "We Work Remotely",
    }
    assert all(p.structured_data["via_sender"] == "blogtrottr" for p in bt_items)
    assert all(p.structured_data["sniper_tier"] == "STANDARD" for p in bt_items)

    # 2) F5Bot multi-link digest unwraps /url?u=... and marks <5m_SNIPER
    f5_digest = EmailMessage()
    f5_digest["Subject"] = "F5Bot found something: aws iam, github actions"
    f5_digest["From"] = "F5Bot Alerts <alerts@f5bot.com>"
    f5_digest["Date"] = "Mon, 30 Nov 2026 04:56:00 +0000"
    f5_digest["Message-ID"] = "<f5-digest-2@f5bot.com>"
    f5_digest.set_content(
        'Keyword: "aws iam"\n'
        "  Reddit Posts (/r/aws/): 'Need urgent help fixing AWS IAM &amp; GitHub OIDC' by cto1\n"
        "    https://f5bot.com/url?u=https%3A%2F%2Fwww.reddit.com%2Fr%2Faws%2Fcomments%2Fabc123%2Ffix_iam%2F&i=1&h=aa\n"
        "  Hacker News: 'Migrating CI from static AWS keys to OIDC' by founder2\n"
        "    https://f5bot.com/url?u=https%3A%2F%2Fnews.ycombinator.com%2Fitem%3Fid%3D50683074&i=2&h=bb\n"
    )
    f5_items = parse_marketplace_email(f5_digest.as_bytes(), default_captured_at=now)
    assert len(f5_items) == 2
    assert {p.structured_data["platform"] for p in f5_items} == {"f5bot_reddit", "f5bot_hn"}
    assert all(p.structured_data["speed_priority"] == "<5m_SNIPER" for p in f5_items)
    assert all(p.structured_data["sniper_tier"] == "<5m_SNIPER" for p in f5_items)
    assert "https://www.reddit.com/r/aws/comments/abc123/fix_iam" in {
        str(p.source_url) for p in f5_items
    }
    assert "https://news.ycombinator.com/item?id=50683074" in {
        str(p.source_url) for p in f5_items
    }

    # 3) Verification / confirmation emails without job links return []
    verify_msg = EmailMessage()
    verify_msg["Subject"] = "Confirm your subscription to Remote OK"
    verify_msg["From"] = "Blogtrottr <busybee@blogtrottr.com>"
    verify_msg["Date"] = "Mon, 30 Nov 2026 04:00:00 +0000"
    verify_msg.set_content("Click https://blogtrottr.com/confirm/12345 to confirm.")
    assert parse_marketplace_email(verify_msg.as_bytes(), default_captured_at=now) == []

    # 4) Connector deduplicates identical Message-ID and canonical URLs across emails
    upwork_dup = EmailMessage()
    upwork_dup["Subject"] = "New Upwork Job: Harden GitHub Actions"
    upwork_dup["From"] = "Upwork <alerts@upwork.com>"
    upwork_dup["Date"] = "Mon, 30 Nov 2026 04:58:00 +0000"
    upwork_dup["Message-ID"] = "<upwork-1@upwork.com>"
    upwork_dup.set_content(
        "Harden GitHub Actions OIDC ($600)\n"
        "https://www.upwork.com/jobs/~01xyz777?utm_source=email\n"
    )
    upwork_dup_copy = EmailMessage()
    upwork_dup_copy["Subject"] = "Reminder: Harden GitHub Actions"
    upwork_dup_copy["From"] = "Upwork <alerts@upwork.com>"
    upwork_dup_copy["Date"] = "Mon, 30 Nov 2026 04:59:00 +0000"
    upwork_dup_copy["Message-ID"] = "<upwork-2@upwork.com>"
    upwork_dup_copy.set_content(
        "Harden GitHub Actions OIDC ($600)\n"
        "https://www.upwork.com/jobs/~01xyz777?ref=digest\n"
    )

    conn = MarketplaceImapConnector(host="imap.gmail.com", user="u@g.com", password="p")
    monkeypatch.setattr(
        conn,
        "_fetch_raw_emails_sync",
        lambda _since: [
            f5_digest.as_bytes(),
            f5_digest.as_bytes(),
            upwork_dup.as_bytes(),
            upwork_dup_copy.as_bytes(),
        ],
    )
    fetched = await conn.fetch_new(now - timedelta(days=1))
    assert len(fetched) == 3
    up_item = next(p for p in fetched if p.structured_data["platform"] == "upwork")
    assert up_item.structured_data["sniper_tier"] == "<5m_SNIPER"
    assert up_item.structured_data["speed_priority"] == "<5m_SNIPER"


@pytest.mark.asyncio
async def test_github_issues_and_hn_pain_and_cve_correlation() -> None:
    """Verify GitHub Issues + HN Algolia polling and GHSA <-> pull_request_target correlation."""
    now = datetime.now(UTC)
    recent_iso = (now - timedelta(days=1)).isoformat()
    stale_iso = (now - timedelta(days=30)).isoformat()

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "/repos/bridgecrewio/checkov/issues" in url:
            return httpx.Response(
                200,
                json=[
                    {
                        "number": 5510,
                        "html_url": "https://github.com/bridgecrewio/checkov/issues/5510",
                        "title": "OIDC role checkov Terraform AWS action failing",
                        "body": "We hit IAM issues during SOC 2 CI checks.",
                        "created_at": recent_iso,
                        "updated_at": recent_iso,
                        "user": {"login": "commercial-cto", "type": "User"},
                    },
                    {
                        "number": 5511,
                        "html_url": "https://github.com/bridgecrewio/checkov/issues/5511",
                        "title": "Hobbyist question",
                        "body": "Learning terraform",
                        "created_at": recent_iso,
                        "updated_at": recent_iso,
                        "user": {"login": "hobby-dev", "type": "User"},
                    },
                    {
                        "number": 5512,
                        "html_url": "https://github.com/bridgecrewio/checkov/pull/5512",
                        "title": "Fix AWS OIDC workflow",
                        "body": "PR should be excluded",
                        "pull_request": {"url": "https://api.github.com/..."},
                        "created_at": recent_iso,
                        "updated_at": recent_iso,
                        "user": {"login": "commercial-cto", "type": "User"},
                    },
                    {
                        "number": 5513,
                        "html_url": "https://github.com/bridgecrewio/checkov/issues/5513",
                        "title": "docs: fix typo in README",
                        "body": "Small typo fix in docs",
                        "labels": [{"name": "documentation"}],
                        "created_at": recent_iso,
                        "updated_at": recent_iso,
                        "user": {"login": "commercial-cto", "type": "User"},
                    },
                    {
                        "number": 5514,
                        "html_url": "https://github.com/bridgecrewio/checkov/issues/5514",
                        "title": "Old bumped AWS OIDC issue",
                        "body": "Opened 30 days ago and bumped today",
                        "created_at": stale_iso,
                        "updated_at": recent_iso,
                        "user": {"login": "commercial-cto", "type": "User"},
                    },
                    {
                        "number": 5515,
                        "html_url": "https://github.com/bridgecrewio/checkov/issues/5515",
                        "title": "Automated bot AWS issue",
                        "body": "AWS IAM credentials error",
                        "created_at": recent_iso,
                        "updated_at": recent_iso,
                        "user": {"login": "dependabot[bot]", "type": "Bot"},
                    },
                ],
            )
        if "/issues" in url:
            return httpx.Response(200, json=[])
        if url.endswith("/users/commercial-cto"):
            return httpx.Response(
                200,
                json={
                    "login": "commercial-cto",
                    "name": "Jordan Lee",
                    "company": "@fintech-startup",
                    "blog": "https://fintechstartup.io",
                    "location": "San Francisco, CA",
                    "email": "jordan@fintechstartup.io",
                },
            )
        if url.endswith("/users/commercial-cto/orgs"):
            return httpx.Response(200, json=[{"login": "fintech-startup"}])
        if url.endswith("/users/fintech-startup"):
            return httpx.Response(
                200,
                json={
                    "login": "fintech-startup",
                    "type": "Organization",
                    "name": "FinTech Startup Inc.",
                    "blog": "https://fintechstartup.io",
                    "location": "San Francisco, CA",
                    "public_repos": 18,
                },
            )
        if url.endswith("/users/hobby-dev"):
            return httpx.Response(
                200,
                json={"login": "hobby-dev", "type": "User", "company": None, "blog": ""},
            )
        if url.endswith("/users/hobby-dev/orgs"):
            return httpx.Response(200, json=[])
        if "hn.algolia.com" in url:
            if "migrated+off+Heroku" in url or "migrated%20off%20Heroku" in url:
                return httpx.Response(
                    200,
                    json={
                        "hits": [
                            {
                                "objectID": "998811",
                                "title": "Lessons learned after we migrated off Heroku to AWS ECS",
                                "url": "https://saasbuilder.dev/blog/heroku-to-aws",
                                "created_at_i": int((now - timedelta(hours=6)).timestamp()),
                                "author": "saasbuilder",
                            }
                        ]
                    },
                )
            return httpx.Response(200, json={"hits": []})
        return httpx.Response(404)

    issues_connector = GitHubIssuesConnector(
        token="test",
        transport=httpx.MockTransport(handler),
    )
    assert set(TARGET_ISSUE_REPOS) == {
        "bridgecrewio/checkov",
        "aquasecurity/trivy",
        "woodruffw/zizmor",
        "aws-actions/configure-aws-credentials",
    }

    issue_payloads = await issues_connector.fetch_new(now - timedelta(days=7))
    assert len(issue_payloads) == 1
    gh_p = issue_payloads[0]
    assert gh_p.external_id.startswith("gh_issue:")
    assert gh_p.domain_hint == "fintechstartup.io"
    assert gh_p.structured_data["commercial_domain"] == "fintechstartup.io"
    assert gh_p.structured_data["issue_url"] == "https://github.com/bridgecrewio/checkov/issues/5510"
    assert "IAM issues" in gh_p.structured_data["pain_snippet"]
    assert gh_p.structured_data["has_github_issue_channel"] is True

    # Correlation test: GHSA advisory + pull_request_target workflow
    advisory_payload = (
        await GitHubIntelConnector(
            token="test",
            transport=httpx.MockTransport(
                lambda req: httpx.Response(
                    200,
                    json=[
                        {
                            "ghsa_id": "GHSA-aaaa-bbbb-cccc",
                            "html_url": "https://github.com/advisories/GHSA-aaaa-bbbb-cccc",
                            "summary": "Arbitrary code execution in pull_request_target workflow",
                            "severity": "critical",
                            "published_at": recent_iso,
                            "vulnerabilities": [{"package": {"name": "actions/checkout"}}],
                        }
                    ],
                )
                if "/advisories" in str(req.url)
                else httpx.Response(404)
            ),
            queries=(),
        ).fetch_new(now - timedelta(days=7))
    )
    assert len(advisory_payload) == 1

    pr_target_yaml = (
        "on:\n  pull_request_target:\njobs:\n  pr:\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - uses: actions/checkout@v4\n"
    )
    correlated = GitHubIntelConnector.correlate_advisories_with_workflow(
        pr_target_yaml,
        [
            TechnicalFindingCandidate(
                rule_id="PR_TARGET_RISK",
                finding_type=FindingType.PULL_REQUEST_TARGET_EXPOSURE,
                severity=FindingSeverity.CRITICAL,
                remediation_summary="Fix pull_request_target",
            )
        ],
        advisory_payload,
    )
    assert len(correlated) == 1
    assert correlated[0]["ghsa_id"] == "GHSA-aaaa-bbbb-cccc"


@pytest.mark.asyncio
async def test_github_advisories_and_3vector_cve_workflow_correlation() -> None:
    """Verify GHSA CVE/range extraction and 3-vector correlation (version, PR head, AWS chain)."""
    from app.connectors.github_advisories import GitHubAdvisoriesConnector
    from app.workers.run_discovery import CONNECTOR_FACTORIES

    assert "github_advisories" in CONNECTOR_FACTORIES

    now = datetime.now(UTC)
    disclosed = (now - timedelta(days=20)).isoformat()

    def handler(request: httpx.Request) -> httpx.Response:
        if "/advisories" in str(request.url):
            return httpx.Response(
                200,
                json=[
                    {
                        "ghsa_id": "GHSA-2qvg-qr73-mqxp",
                        "cve_id": "CVE-2026-55158",
                        "html_url": "https://github.com/advisories/GHSA-2qvg-qr73-mqxp",
                        "summary": (
                            "conflibot vulnerable to command injection via crafted pull request"
                        ),
                        "severity": "critical",
                        "published_at": disclosed,
                        "vulnerabilities": [
                            {
                                "package": {"name": "wktk/conflibot"},
                                "vulnerable_version_range": "< 1.2.1",
                                "first_patched_version": {"identifier": "1.2.1"},
                            }
                        ],
                    },
                    {
                        "ghsa_id": "GHSA-8q5r-mmjf-575q",
                        "cve_id": "CVE-2026-47751",
                        "html_url": "https://github.com/advisories/GHSA-8q5r-mmjf-575q",
                        "summary": "Malicious MCP server configuration in pull_request_target",
                        "severity": "medium",
                        "published_at": disclosed,
                        "vulnerabilities": [
                            {
                                "package": {"name": "anthropics/claude-code-action"},
                                "vulnerable_version_range": "< 1.0.74",
                            }
                        ],
                    },
                ],
            )
        return httpx.Response(404)

    adv_conn = GitHubAdvisoriesConnector(token="test", transport=httpx.MockTransport(handler))
    advisories = await adv_conn.fetch_new(now - timedelta(days=7))
    assert len(advisories) == 2
    first_sd = advisories[0].structured_data
    assert first_sd["ghsa_id"] == "GHSA-2qvg-qr73-mqxp"
    assert first_sd["cve_id"] == "CVE-2026-55158"
    assert first_sd["severity"] == "CRITICAL"
    assert first_sd["affected_actions"] == ["wktk/conflibot"]
    assert first_sd["vulnerable_version_range"] == "< 1.2.1"
    assert advisories[1].structured_data["severity"] == "MODERATE"

    # 1) Affected action slug with vulnerable version (< 1.2.1) matches
    vuln_yaml = (
        "on: [push]\njobs:\n  docs:\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - uses: wktk/conflibot@v1.1.0\n"
    )
    corr1 = GitHubIntelConnector.correlate_advisories_with_workflow(
        vuln_yaml, [], advisories, file_path=".github/workflows/docs.yml"
    )
    assert len(corr1) == 1
    assert corr1[0]["cve_id"] == "CVE-2026-55158"
    assert corr1[0]["affected_action"] == "wktk/conflibot"
    assert corr1[0]["workflow_path"] == ".github/workflows/docs.yml"
    assert corr1[0]["exploit_vector"] == "affected_action_vulnerable_ref"

    # Patched version (>= 1.2.1) does NOT match
    safe_yaml = (
        "on: [push]\njobs:\n  docs:\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - uses: wktk/conflibot@v1.2.1\n"
    )
    assert GitHubIntelConnector.correlate_advisories_with_workflow(safe_yaml, [], advisories) == []

    # 2) pull_request_target + PR head checkout matches
    prt_yaml = (
        "on:\n  pull_request_target:\njobs:\n  pr:\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - uses: actions/checkout@v4\n"
        "        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"
    )
    corr2 = GitHubIntelConnector.correlate_advisories_with_workflow(
        prt_yaml, [], advisories, file_path=".github/workflows/prt.yml"
    )
    assert any(c["exploit_vector"] == "pull_request_target_pr_head_checkout" for c in corr2)

    # 3) configure-aws-credentials + unpinned third-party action matches supply-chain vector
    aws_chain_yaml = (
        "on: [push]\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - uses: aws-actions/configure-aws-credentials@v4\n"
        "      - uses: custom-vendor/deploy-helper@v2\n"
    )
    corr3 = GitHubIntelConnector.correlate_advisories_with_workflow(
        aws_chain_yaml, [], advisories, file_path=".github/workflows/deploy.yml"
    )
    assert any(c["exploit_vector"] == "aws_credentials_unpinned_supply_chain" for c in corr3)


@pytest.mark.asyncio
async def test_launch_radar_extracts_commercial_domains_and_registers_wiring() -> None:
    """Verify LaunchRadarConnector 14d triggers, domain fallback, and CLI/scheduler wiring."""
    from app.workers.run_discovery import CONNECTOR_FACTORIES

    assert "launch_radar" in CONNECTOR_FACTORIES
    assert {"migrated off Heroku", "Vercel to AWS", "AWS Marketplace", "SOC 2 Type I"}.issubset(
        set(LAUNCH_RADAR_TRIGGERS)
    )

    now = datetime.now(UTC)

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "search_by_date" in url:
            if "migrated+off+Heroku" in url or "migrated%20off%20Heroku" in url:
                return httpx.Response(
                    200,
                    json={
                        "hits": [
                            {
                                "objectID": "998811",
                                "title": "Lessons learned after we migrated off Heroku to AWS ECS",
                                "url": "https://saasbuilder.dev/blog/heroku-to-aws",
                                "created_at_i": int((now - timedelta(hours=6)).timestamp()),
                                "author": "saasbuilder",
                            },
                            {
                                "objectID": "998812",
                                "title": "Show HN: Hobby app leaving Heroku",
                                "url": "https://demo-app.vercel.app/",
                                "created_at_i": int((now - timedelta(hours=4)).timestamp()),
                                "author": "hobbyuser",
                            },
                        ]
                    },
                )
            if "Vercel+to+AWS" in url or "Vercel%20to%20AWS" in url:
                return httpx.Response(
                    200,
                    json={
                        "hits": [
                            {
                                "objectID": "998813",
                                "title": "Why we moved from Vercel to AWS Fargate",
                                "url": None,
                                "story_text": "",
                                "created_at_i": int((now - timedelta(days=10)).timestamp()),
                                "author": "antho1404",
                            }
                        ]
                    },
                )
            if "AWS+Marketplace" in url or "AWS%20Marketplace" in url:
                return httpx.Response(
                    200,
                    json={
                        "hits": [
                            {
                                "objectID": "998814",
                                "title": "Show HN: Nuv1 cloud sync on AWS Marketplace",
                                "url": None,
                                "story_text": (
                                    "Check out https://nuv1.com/ for SOC 2 Type I readiness"
                                ),
                                "created_at_i": int((now - timedelta(days=2)).timestamp()),
                                "author": "nuvfounder",
                            }
                        ]
                    },
                )
            return httpx.Response(200, json={"hits": []})
        if url.endswith("/users/antho1404"):
            return httpx.Response(
                200,
                json={"about": "Founder of https:&#x2F;&#x2F;orbytelabs.com &#183; Builder"},
            )
        if "/users/" in url:
            return httpx.Response(200, json={"about": ""})
        return httpx.Response(404)

    radar = LaunchRadarConnector(transport=httpx.MockTransport(handler))
    payloads = await radar.fetch_new(now - timedelta(days=7))
    domains = {p.domain_hint for p in payloads}
    assert domains == {"saasbuilder.dev", "orbytelabs.com", "nuv1.com"}
    assert "demo-app.vercel.app" not in domains

    orbyte = next(p for p in payloads if p.domain_hint == "orbytelabs.com")
    assert orbyte.source_name == "launch_radar"
    assert orbyte.structured_data["has_hn_founder_channel"] is True
    assert orbyte.structured_data["startup_domain"] == "orbytelabs.com"
    assert orbyte.structured_data["founder_handle"] == "antho1404"
    assert orbyte.structured_data["hn_thread_url"] == "https://news.ycombinator.com/item?id=998813"
    assert orbyte.structured_data["migration_trigger"] == "Vercel to AWS"


def test_harden_workflow_cli_pins_shas_restricts_perms_and_flags_aws_keys() -> None:
    """Verify harden_workflow.py pins actions, locks permissions, and flags static AWS keys."""
    insecure_yml = Path(
        "tests/fixtures/workflows/insecure_static_aws_and_tf.yml"
    ).read_text(encoding="utf-8")
    hardened, report = harden_workflow_yaml(insecure_yml)

    assert "permissions:\n  contents: read\n\njobs:" in hardened
    assert "permissions: write-all" not in hardened
    assert "actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11" in hardened
    assert (
        "aws-actions/configure-aws-credentials@e3dd6a429d7300a6a4c196c26e071d42e0343502"
        in hardened
    )
    assert report.permissions_updated is True
    assert len(report.pinned_actions) == 2
    assert len(report.static_aws_findings) >= 2
    assert hardened.count("SECURITY_TODO: Replace static AWS keys with OIDC") == 1
    assert report.oidc_migration_snippet is not None
    assert "id-token: write" in report.oidc_migration_snippet
    assert "role-to-assume" in report.oidc_migration_snippet


def test_harden_workflow_edge_cases_subactions_injection_prt_and_batch_cli(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify nested sub-actions, SHA caching, job id-token preservation, injection, and --dir."""
    api_calls: list[str] = []
    sub_sha = "1111111111111111111111111111111111111111"
    main_sha = "3333333333333333333333333333333333333333"
    pinned_sha = "2222222222222222222222222222222222222222"

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        api_calls.append(url)
        if "/repos/custom-org/toolkit/git/ref/tags/v2.1.0" in url:
            return httpx.Response(200, json={"object": {"type": "commit", "sha": sub_sha}})
        if "/repos/branch-org/helper/git/ref/heads/main" in url:
            return httpx.Response(
                200,
                json=[{"ref": "refs/heads/main", "object": {"type": "commit", "sha": main_sha}}],
            )
        return httpx.Response(404)

    wf_yaml = (
        "# Preserve top comment\n"
        "name: Security & OIDC\n"
        "on:\n"
        "  pull_request_target:\n"
        "permissions:\n"
        "  contents: write\n"
        "  packages: write\n\n"
        "jobs:\n"
        "  verify:\n"
        "    runs-on: ubuntu-latest\n"
        "    permissions:\n"
        "      id-token: write\n"
        "      contents: read\n"
        "    steps:\n"
        "      # Existing comment preserved\n"
        "      - uses: actions/checkout@v4\n"
        "        with:\n"
        "          ref: ${{ github.event.pull_request.head.sha }}\n"
        f"      - uses: already/pinned@{pinned_sha}\n"
        "      - uses: custom-org/toolkit/subpath@v2.1.0\n"
        "      - uses: custom-org/toolkit/other@v2.1.0\n"
        "      - uses: branch-org/helper@main\n"
        "      - name: Echo PR title\n"
        "        run: |\n"
        "          echo ${{ github.event.pull_request.title }}\n"
    )

    sha_cache: dict[str, str | None] = {}
    hardened, report = harden_workflow_yaml(
        wf_yaml,
        resolve_live=True,
        transport=httpx.MockTransport(handler),
        sha_cache=sha_cache,
    )

    assert "# Preserve top comment" in hardened
    assert "# Existing comment preserved" in hardened
    assert "id-token: write" in hardened
    assert "permissions:\n  contents: read\n\njobs:" in hardened
    assert f"custom-org/toolkit/subpath@{sub_sha} # v2.1.0" in hardened
    assert f"custom-org/toolkit/other@{sub_sha} # v2.1.0" in hardened
    assert f"branch-org/helper@{main_sha} # main" in hardened
    assert f"already/pinned@{pinned_sha}" in hardened
    assert report.already_pinned_actions == [f"already/pinned@{pinned_sha}"]
    assert len([u for u in api_calls if "custom-org/toolkit" in u]) == 1
    assert len(report.script_injection_findings) == 1
    assert report.script_injection_findings[0]["recommended_env_var"] == "GH_TITLE"
    assert len(report.pr_target_findings) == 1

    pr_md = render_pr_summary_markdown("ci.yml", report)
    assert "SHA Pinning Table" in pr_md
    assert "Verification Checklist" in pr_md
    assert "persist-credentials: false" in pr_md
    assert sub_sha in pr_md

    # Test CLI single-file (.hardened.yml + .pr-summary.md) and --dir batch mode
    wf_dir = tmp_path / "workflows"
    wf_dir.mkdir()
    wf_a = wf_dir / "deploy.yml"
    wf_b = wf_dir / "lint.yaml"
    wf_a.write_text(
        Path("tests/fixtures/workflows/insecure_static_aws_and_tf.yml").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    wf_b.write_text(
        "name: Lint\non: [push]\njobs:\n  lint:\n    steps:\n      - uses: actions/checkout@v4\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("GITHUB_TOKEN", "")
    rc_single = harden_workflow_main([str(wf_a), "--offline"])
    assert rc_single == 0
    assert (wf_dir / "deploy.hardened.yml").exists()
    assert (wf_dir / "deploy.pr-summary.md").exists()
    assert "AWS OIDC Drop-In Migration Snippet" in (wf_dir / "deploy.pr-summary.md").read_text(
        encoding="utf-8"
    )

    rc_dir = harden_workflow_main(["--dir", str(wf_dir), "--offline", "--in-place"])
    assert rc_dir == 0
    assert "actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11" in wf_b.read_text(
        encoding="utf-8"
    )
    assert (wf_dir / "lint.pr-summary.md").exists()


def test_risk_reversal_clauses_and_daily_scheduler_wiring() -> None:
    """Verify mandatory risk-reversal clauses in prompts/SOW and daily scheduler jobs."""
    assert PARTNER_RISK_REVERSAL_CLAUSE in OUTREACH_SYSTEM_PROMPT
    assert CTO_RISK_REVERSAL_CLAUSE in OUTREACH_SYSTEM_PROMPT

    _, partner_sow = render_locked_sow_markdown("Bastion vCISO", package_tier="partner_wholesale")
    _, cto_sow = render_locked_sow_markdown("Acme Cloud", package_tier="founding")
    assert PARTNER_RISK_REVERSAL_CLAUSE in partner_sow
    assert CTO_RISK_REVERSAL_CLAUSE in cto_sow

    scheduler = create_scheduler()
    jobs_by_id = {j.id: j for j in scheduler.get_jobs()}
    assert set(jobs_by_id.keys()) == {
        "marketplace_imap_15m",
        "github_intel_2h",
        "public_boards_6h",
        "daily_discovery_0600_utc",
        "daily_partner_issues_advisories_0700_utc",
    }


def test_enforce_outreach_guardrails_injects_clauses_hooks_and_respects_word_limit() -> None:
    """Verify deterministic guardrail enforcement for partner & CTO drafts under 95 words."""
    import uuid
    from types import SimpleNamespace

    from app.ai.outreach_agent import OutreachCandidateDTO
    from app.db.models import EvidenceScope
    from app.pipeline.grounding_validator import MAX_OUTREACH_WORDS, validate_outreach_draft

    ev_id = uuid.uuid4()

    # 1. Direct CTO GHSA-correlated lead where LLM omitted clause & GHSA ID and rambled > 85 words.
    cto_company = SimpleNamespace(
        id=uuid.uuid4(),
        name="Unstructured Cloud",
        canonical_domain="unstructured.io",
        github_org="Unstructured-IO",
        linkedin_slug=None,
        funding_stage=None,
        tech_stack={},
    )
    cto_evidence = [
        SimpleNamespace(
            id=ev_id,
            company_id=cto_company.id,
            evidence_scope=EvidenceScope.PUBLIC_REPO_INDICATOR,
            source_url="https://github.com/Unstructured-IO/unstructured/blob/main/.github/workflows/ci.yml",
            raw_excerpt=(
                "Workflow .github/workflows/ci.yml uses pull_request_target with vulnerable "
                "tj-actions/changed-files@v44 matching GHSA-mrrh-fwg8-r2c3 (CVE-2025-30066)."
            ),
            structured_data={
                "ghsa_id": "GHSA-mrrh-fwg8-r2c3",
                "cve_id": "CVE-2025-30066",
                "repo_name": "Unstructured-IO/unstructured",
                "workflow_path": ".github/workflows/ci.yml",
                "commercial_domain": "unstructured.io",
            },
        )
    ]
    cto_findings = [
        SimpleNamespace(
            company_id=cto_company.id,
            repo_name="Unstructured-IO/unstructured",
            file_path=".github/workflows/ci.yml",
            finding_type=FindingType.PULL_REQUEST_TARGET_EXPOSURE,
            severity=FindingSeverity.CRITICAL,
            evidence_snippet="pull_request_target + unpinned action",
            remediation_summary=None,
        )
    ]
    cto_hooks = _extract_evidence_hooks(cto_company, [], cto_evidence, cto_findings)
    assert cto_hooks["advisory_id"] == "GHSA-mrrh-fwg8-r2c3"

    verbose_candidate = OutreachCandidateDTO(
        workflow_type="ghsa_remediation",
        candidate_rank=1,
        subject_line="PR fix for unstructured CI workflow",
        body_text=(
            "Saw Unstructured-IO/unstructured runs .github/workflows/ci.yml with "
            "unpinned action refs and pull_request_target exposure. "
            + " ".join(["We help engineering teams clean up workflow security debt fast."] * 8)
            + " Let me know if you want a quick chat next week."
        ),
        selection_rationale="Strong CI workflow match",
        grounded_evidence_ids=[str(ev_id)],
    )
    enforced_cto = enforce_outreach_guardrails(
        verbose_candidate,
        offer_clause=CTO_RISK_REVERSAL_CLAUSE,
        hooks=cto_hooks,
    )
    assert CTO_RISK_REVERSAL_CLAUSE.lower() in enforced_cto.body_text.lower()
    assert ". Zero production AWS admin credentials required" in enforced_cto.body_text
    assert "GHSA-mrrh-fwg8-r2c3" in enforced_cto.body_text
    assert len(enforced_cto.body_text.split()) <= MAX_OUTREACH_WORDS

    # Inline lowercase clause right after sentence punctuation must be capitalized cleanly.
    lowercase_inline = OutreachCandidateDTO(
        workflow_type="ghsa_remediation",
        candidate_rank=2,
        subject_line="PR fix for unstructured CI workflow",
        body_text=(
            "Saw Unstructured-IO/unstructured runs .github/workflows/ci.yml with "
            "GHSA-mrrh-fwg8-r2c3 exposure. "
            f"{CTO_RISK_REVERSAL_CLAUSE} Ready to review a PR?"
        ),
        selection_rationale="Inline capitalization check",
        grounded_evidence_ids=[str(ev_id)],
    )
    enforced_inline_cto = enforce_outreach_guardrails(
        lowercase_inline,
        offer_clause=CTO_RISK_REVERSAL_CLAUSE,
        hooks=cto_hooks,
    )
    assert ". Zero production AWS admin credentials required" in enforced_inline_cto.body_text
    assert CTO_RISK_REVERSAL_CLAUSE.lower() in enforced_inline_cto.body_text.lower()
    cto_check = validate_outreach_draft(
        enforced_cto,
        company=cto_company,
        evidence_rows=cto_evidence,
        technical_findings=cto_findings,
    )
    assert cto_check.passed, cto_check.failure_reasons

    # 2. Boutique vCISO Partner where LLM softened terms instead of using exact clause.
    partner_ev_id = uuid.uuid4()
    partner_company = SimpleNamespace(
        id=uuid.uuid4(),
        name="Bastion vCISO Advisory",
        canonical_domain="bastionvciso.io",
        github_org=None,
        linkedin_slug=None,
        funding_stage=None,
        tech_stack={},
    )
    partner_evidence = [
        SimpleNamespace(
            id=partner_ev_id,
            company_id=partner_company.id,
            evidence_scope=EvidenceScope.PUBLIC_TRUST_CENTER,
            source_url="https://bastionvciso.io",
            raw_excerpt="Bastion vCISO Advisory helps SaaS teams get Vanta and Drata audit ready.",
            structured_data={
                "partner_type": "vciso_boutique",
                "compliance_focus": ["Vanta", "Drata", "SOC 2 Type II"],
                "commercial_domain": "bastionvciso.io",
            },
        )
    ]
    partner_hooks = _extract_evidence_hooks(partner_company, [], partner_evidence, [])
    partner_candidate = OutreachCandidateDTO(
        workflow_type="partner_wholesale",
        candidate_rank=1,
        subject_line="White-label PR remediation for Bastion vCISO",
        body_text=(
            "Bastion vCISO Advisory teams on bastionvciso.io often run into stalled AWS OIDC "
            "checks. We charge a flexible fee after client approval."
        ),
        selection_rationale="Boutique vCISO partner match",
        grounded_evidence_ids=[str(partner_ev_id)],
    )
    enforced_partner = enforce_outreach_guardrails(
        partner_candidate,
        offer_clause=PARTNER_RISK_REVERSAL_CLAUSE,
        hooks=partner_hooks,
    )
    assert PARTNER_RISK_REVERSAL_CLAUSE in enforced_partner.body_text
    assert len(enforced_partner.body_text.split()) <= MAX_OUTREACH_WORDS
    partner_check = validate_outreach_draft(
        enforced_partner,
        company=partner_company,
        evidence_rows=partner_evidence,
        technical_findings=[],
    )
    assert partner_check.passed, partner_check.failure_reasons


def test_render_locked_sow_markdown_covers_delivery_scope_and_pay_on_green() -> None:
    """Verify 1-page SOW encodes 48h PR-only scope, zero admin access, and pricing."""
    amt_cto, cto_sow = render_locked_sow_markdown(
        "Unstructured Cloud",
        package_tier="founding",
        canonical_domain="unstructured.io",
        evidence_highlights=["ghsa_id: GHSA-mrrh-fwg8-r2c3"],
    )
    assert amt_cto == 500
    assert "$500 USD" in cto_sow
    assert "48 hours" in cto_sow
    assert "Feature-Branch PR-Only" in cto_sow
    assert "Zero Production AWS Console Admin Credentials Required" in cto_sow
    assert "Checkov" in cto_sow and "Trivy" in cto_sow and "OIDC" in cto_sow
    assert "Pay-on-Green Payment Terms" in cto_sow
    assert "GHSA-mrrh-fwg8-r2c3" in cto_sow

    amt_partner, partner_sow = render_locked_sow_markdown(
        "Bastion vCISO Advisory",
        package_tier="partner_wholesale",
        canonical_domain="bastionvciso.io",
    )
    assert amt_partner == 350
    assert "$350 USD" in partner_sow
    assert PARTNER_RISK_REVERSAL_CLAUSE in partner_sow


def test_post_outreach_sow_endpoint_auto_detects_partner_and_cto_tier() -> None:
    """Verify POST /api/v1/outreach/sow auto-selects $350 for partner vs $500 for CTO lead."""
    import uuid
    from types import SimpleNamespace

    from fastapi.testclient import TestClient

    from app.api.deps import require_operator
    from app.db.models import EvidenceScope
    from app.db.session import get_db
    from app.main import app

    partner_opp_id = uuid.uuid4()
    partner_company_id = uuid.uuid4()
    cto_opp_id = uuid.uuid4()
    cto_company_id = uuid.uuid4()

    opps = {
        partner_opp_id: SimpleNamespace(
            id=partner_opp_id,
            company_id=partner_company_id,
            recommended_demo_module="modules/aws-oidc-federation",
        ),
        cto_opp_id: SimpleNamespace(
            id=cto_opp_id,
            company_id=cto_company_id,
            recommended_demo_module="modules/aws-oidc-federation",
        ),
    }
    companies = {
        partner_company_id: SimpleNamespace(
            id=partner_company_id,
            name="Bastion vCISO Advisory",
            canonical_domain="bastionvciso.io",
        ),
        cto_company_id: SimpleNamespace(
            id=cto_company_id,
            name="Unstructured Cloud",
            canonical_domain="unstructured.io",
        ),
    }
    signals_by_company = {
        partner_company_id: [SimpleNamespace(signal_category=SignalCategory.PARTNERSHIP)],
        cto_company_id: [SimpleNamespace(signal_category=SignalCategory.TECH_GAP)],
    }
    evidence_by_company = {
        partner_company_id: [
            SimpleNamespace(
                evidence_scope=EvidenceScope.PUBLIC_TRUST_CENTER,
                raw_excerpt="Bastion Vanta vCISO boutique",
                structured_data={"partner_type": "vciso_boutique"},
            )
        ],
        cto_company_id: [
            SimpleNamespace(
                evidence_scope=EvidenceScope.PUBLIC_REPO_INDICATOR,
                raw_excerpt="Workflow uses GHSA-mrrh-fwg8-r2c3",
                structured_data={"ghsa_id": "GHSA-mrrh-fwg8-r2c3"},
            )
        ],
    }

    class _FakeScalarResult:
        def __init__(self, items: list[object]) -> None:
            self._items = items

        def all(self) -> list[object]:
            return self._items

    class _FakeDb:
        def __init__(self) -> None:
            self.logs: list[object] = []

        async def get(self, model: object, key: uuid.UUID) -> object | None:
            name = getattr(model, "__name__", "")
            if name == "Opportunity":
                return opps.get(key)
            if name == "Company":
                return companies.get(key)
            return None

        async def scalars(self, stmt: object) -> _FakeScalarResult:
            text_sql = str(stmt)
            if "FROM signals" in text_sql:
                # Inspect bound params order cleanly by matching company_id in compiled params
                cid = next(iter(stmt.compile().params.values()))
                return _FakeScalarResult(signals_by_company.get(cid, []))
            cid = next(iter(stmt.compile().params.values()))
            return _FakeScalarResult(evidence_by_company.get(cid, []))

        def add(self, obj: object) -> None:
            self.logs.append(obj)

        async def commit(self) -> None:
            return None

    fake_db = _FakeDb()

    async def _override_db():
        yield fake_db

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[require_operator] = lambda: "operator"
    try:
        client = TestClient(app)
        p_resp = client.post(
            "/api/v1/outreach/sow",
            json={"opportunity_id": str(partner_opp_id)},
        )
        assert p_resp.status_code == 200, p_resp.text
        p_data = p_resp.json()
        assert p_data["is_partner"] is True
        assert p_data["package_tier"] == "partner_wholesale"
        assert p_data["amount_usd"] == 350
        assert PARTNER_RISK_REVERSAL_CLAUSE in p_data["sow_markdown"]

        c_resp = client.post(
            "/api/v1/outreach/sow",
            json={"opportunity_id": str(cto_opp_id)},
        )
        assert c_resp.status_code == 200, c_resp.text
        c_data = c_resp.json()
        assert c_data["is_partner"] is False
        assert c_data["package_tier"] == "founding"
        assert c_data["amount_usd"] == 500
        assert "GHSA-mrrh-fwg8-r2c3" in c_data["sow_markdown"]
        assert CTO_RISK_REVERSAL_CLAUSE in c_data["sow_markdown"]
    finally:
        app.dependency_overrides.clear()


def test_github_intel_filters_non_yaml_workflows_and_doc_hosts() -> None:
    """Verify .github/workflows/*.md and .github.io / .readthedocs.io hosts are excluded."""
    from app.connectors.github_intel import (
        _is_workflow_yaml_path,
        _normalize_commercial_domain,
    )

    assert _is_workflow_yaml_path(".github/workflows/ci.yml") is True
    assert _is_workflow_yaml_path(".github/workflows/deploy.yaml") is True
    assert _is_workflow_yaml_path(".github/workflows/README.md") is False
    assert _is_workflow_yaml_path(".github/workflows/scripts/check.sh") is False
    assert _is_workflow_yaml_path("README.md") is False

    assert _normalize_commercial_domain("https://ambient-code.github.io") is None
    assert _normalize_commercial_domain("https://myproject.readthedocs.io/en/latest/") is None
    assert _normalize_commercial_domain("https://github.io") is None
    assert _normalize_commercial_domain("https://readthedocs.io") is None
    assert _normalize_commercial_domain("https://acme-security.io") == "acme-security.io"


@pytest.mark.asyncio
async def test_cloud_deploy_health_neon_sleep_safety_and_smtp_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify /health skips DB, empty IMAP skips DB writes, and blocked SMTP falls back."""
    import uuid
    from types import SimpleNamespace

    from fastapi.testclient import TestClient

    from app.config import settings
    from app.db.models import ApprovalStatus, ContactChannel
    from app.db.session import get_db, normalize_async_database_url
    from app.main import app
    from app.services.mailer import dispatch_approved_message
    from app.workers import scheduler as sched

    # 1) /health returns 200 OK without touching Postgres
    async def _fail_if_db_called():
        raise AssertionError("/health must not open a DB session")
        yield  # pragma: no cover

    app.dependency_overrides[get_db] = _fail_if_db_called
    try:
        client = TestClient(app)
        resp = client.get("/health")
        assert resp.status_code == 200
        assert resp.json()["status"] == "ok"
    finally:
        app.dependency_overrides.clear()

    # 2) enqueue_marketplace_imap_job skips Postgres when 0 emails arrive
    session_opened = False

    def _forbidden_session_factory():
        nonlocal session_opened
        session_opened = True
        raise AssertionError("DB session must not be opened when 0 IMAP emails arrive")

    class _EmptyImap:
        async def fetch_new(self, _since):
            return []

    monkeypatch.setattr(sched, "MarketplaceImapConnector", _EmptyImap)
    await sched.enqueue_marketplace_imap_job(session_factory=_forbidden_session_factory)
    assert session_opened is False

    # 3) Neon DATABASE_URL normalization strips sslmode/channel_binding into connect_args
    norm_url, c_args = normalize_async_database_url(
        "postgresql://user:pass@ep-demo.neon.tech/brahmastra?sslmode=require&channel_binding=require"
    )
    assert norm_url == "postgresql+asyncpg://user:pass@ep-demo.neon.tech/brahmastra"
    assert c_args == {"ssl": "require"}

    # 4) Blocked SMTP port falls back cleanly to MANUAL_DISPATCH_LOGGED
    opp_id = uuid.uuid4()
    comp_id = uuid.uuid4()
    contact_id = uuid.uuid4()

    class _FakeMailerDb:
        async def get(self, model, key):
            name = model.__name__
            if name == "Opportunity" and key == opp_id:
                return SimpleNamespace(id=opp_id, company_id=comp_id)
            if name == "Company" and key == comp_id:
                return SimpleNamespace(
                    id=comp_id,
                    is_disqualified=False,
                    disqualification_reason=None,
                )
            if name == "Contact" and key == contact_id:
                return SimpleNamespace(
                    id=contact_id,
                    channel=ContactChannel.EMAIL,
                    contact_value="cto@example.com",
                )
            return None

    def _blocked_smtp(**_kwargs):
        raise OSError("Network unreachable (SMTP port 587 blocked)")

    monkeypatch.setattr(settings, "RESEND_API_KEY", "")
    monkeypatch.setattr(settings, "SMTP_HOST", "smtp.gmail.com")
    monkeypatch.setattr(settings, "SMTP_PORT", 587)
    monkeypatch.setattr("app.services.mailer._send_smtp_sync", _blocked_smtp)

    approved_msg = SimpleNamespace(
        id=uuid.uuid4(),
        opportunity_id=opp_id,
        contact_id=contact_id,
        subject_line="CI Hardening",
        body_text="Hello world",
        approval_status=ApprovalStatus.APPROVED,
        approved_by_human_at=datetime.now(UTC),
    )
    result = await dispatch_approved_message(_FakeMailerDb(), approved_msg)
    assert result.mode == "MANUAL_DISPATCH_LOGGED"
    assert result.recipient == "cto@example.com"
