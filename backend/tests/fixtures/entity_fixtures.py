"""Deterministic RawSignalPayload fixtures for entity resolution tests."""

from datetime import UTC, datetime

from app.connectors.base import RawSignalPayload
from app.db.models import EvidenceScope, SignalCategory


def acme_cross_channel_payloads() -> list[RawSignalPayload]:
    """Return 3 cross-channel payloads (crt_trust, github_intel, hiring_ats) for Acme-IO."""
    now = datetime(2026, 11, 27, 12, 0, 0, tzinfo=UTC)
    return [
        RawSignalPayload(
            source_name="crt_trust",
            external_id="crt-acme-001",
            source_url="https://trust.acme-io.com",
            company_name="Acme-IO",
            signal_type="trust_center_cert_issued",
            signal_category=SignalCategory.COMPLIANCE,
            evidence_scope=EvidenceScope.PUBLIC_CT_LOG,
            raw_excerpt="CN=trust.acme-io.com issued 2026-11-20",
            structured_data={"common_name": "trust.acme-io.com", "country_code": "US"},
            captured_at=now,
        ),
        RawSignalPayload(
            source_name="github_intel",
            external_id="gh-acme-001",
            source_url="https://github.com/acme-io/infra/blob/main/.github/workflows/deploy.yml",
            company_name="Acme-IO Inc.",
            github_org_hint="acme-io",
            signal_type="static_aws_credentials",
            signal_category=SignalCategory.TECH_GAP,
            evidence_scope=EvidenceScope.PUBLIC_REPO_INDICATOR,
            raw_excerpt="AWS_ACCESS_KEY_ID: ${{ secrets.AWS_ACCESS_KEY_ID }}",
            structured_data={
                "repo": "acme-io/infra",
                "file": ".github/workflows/deploy.yml",
                "country_code": "US",
            },
            captured_at=now,
        ),
        RawSignalPayload(
            source_name="hiring_ats",
            external_id="ats-acme-001",
            source_url="https://wellfound.com/company/acme-io/jobs/senior-devops-engineer",
            company_name="Acme-IO",
            domain_hint="acme-io.com",
            signal_type="open_devops_role",
            signal_category=SignalCategory.HIRING,
            evidence_scope=EvidenceScope.PUBLIC_JOB_BOARD,
            raw_excerpt="Senior DevOps Engineer (AWS, Terraform, SOC 2) — open 28 days",
            structured_data={"open_days": 28, "country_code": "US"},
            captured_at=now,
        ),
    ]


def beta_labs_upgrade_payloads() -> tuple[RawSignalPayload, RawSignalPayload]:
    """Return a GitHub-only payload followed by a domain-bearing trust center payload."""
    now = datetime(2026, 11, 27, 13, 0, 0, tzinfo=UTC)
    github_only = RawSignalPayload(
        source_name="github_intel",
        external_id="gh-betalabs-001",
        source_url="https://github.com/beta-labs/platform/blob/main/.github/workflows/ci.yml",
        company_name="Beta Labs",
        github_org_hint="beta-labs",
        signal_type="unpinned_action",
        signal_category=SignalCategory.TECH_GAP,
        evidence_scope=EvidenceScope.PUBLIC_REPO_INDICATOR,
        raw_excerpt="uses: actions/checkout@v4",
        structured_data={"repo": "beta-labs/platform"},
        captured_at=now,
    )
    trust_domain = RawSignalPayload(
        source_name="crt_trust",
        external_id="crt-betalabs-001",
        source_url="https://trust.betalabs.io",
        company_name="Beta Labs",
        github_org_hint="beta-labs",
        signal_type="trust_center_cert_issued",
        signal_category=SignalCategory.COMPLIANCE,
        evidence_scope=EvidenceScope.PUBLIC_CT_LOG,
        raw_excerpt="CN=trust.betalabs.io issued 2026-11-25",
        structured_data={"common_name": "trust.betalabs.io"},
        captured_at=now,
    )
    return github_only, trust_domain
