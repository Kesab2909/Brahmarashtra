"""Connector DTO contract and idempotent source registry seed tests."""

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError
from sqlalchemy import func, select

from app.connectors.base import BaseConnector, RawSignalPayload
from app.db.models import AcquisitionChannel, EvidenceScope, SignalCategory, Source
from app.db.seed import seed_registry
from app.db.session import AsyncSessionLocal


def _valid_payload_kwargs() -> dict:
    """Return baseline valid kwargs for constructing RawSignalPayload."""
    return {
        "source_name": "github_intel",
        "external_id": "gh-wf-12345",
        "source_url": "https://github.com/acme/infra/blob/main/.github/workflows/deploy.yml",
        "company_name": "Acme Cloud Inc.",
        "domain_hint": "acmecloud.io",
        "github_org_hint": "acme",
        "signal_type": "static_aws_credentials_in_workflow",
        "signal_category": SignalCategory.TECH_GAP,
        "evidence_scope": EvidenceScope.PUBLIC_REPO_INDICATOR,
        "raw_excerpt": "uses: aws-actions/configure-aws-credentials@v4",
        "structured_data": {"workflow": ".github/workflows/deploy.yml"},
        "captured_at": datetime.now(UTC),
    }


def test_raw_signal_payload_valid() -> None:
    """Verify valid RawSignalPayload instantiates cleanly."""
    payload = RawSignalPayload(**_valid_payload_kwargs())
    assert payload.source_name == "github_intel"
    assert payload.evidence_scope == EvidenceScope.PUBLIC_REPO_INDICATOR
    assert payload.signal_category == SignalCategory.TECH_GAP


def test_raw_signal_payload_rejects_invalid_source_url() -> None:
    """Verify invalid source_url raises Pydantic ValidationError."""
    kwargs = _valid_payload_kwargs()
    kwargs["source_url"] = "not-a-valid-url"
    with pytest.raises(ValidationError):
        RawSignalPayload(**kwargs)


def test_raw_signal_payload_rejects_invalid_evidence_scope() -> None:
    """Verify invalid evidence_scope raises Pydantic ValidationError."""
    kwargs = _valid_payload_kwargs()
    kwargs["evidence_scope"] = "PRIVATE_PRODUCTION_ACCESS"
    with pytest.raises(ValidationError):
        RawSignalPayload(**kwargs)


@pytest.mark.parametrize("bad_excerpt", ["", "   \n\t  "])
def test_raw_signal_payload_rejects_empty_raw_excerpt(bad_excerpt: str) -> None:
    """Verify empty or blank raw_excerpt raises Pydantic ValidationError."""
    kwargs = _valid_payload_kwargs()
    kwargs["raw_excerpt"] = bad_excerpt
    with pytest.raises(ValidationError):
        RawSignalPayload(**kwargs)


def test_base_connector_is_abstract() -> None:
    """Verify BaseConnector cannot be instantiated without implementing fetch_new."""
    with pytest.raises(TypeError):
        BaseConnector()  # type: ignore[abstract]


@pytest.mark.asyncio
async def test_seed_registry_is_idempotent() -> None:
    """Verify calling seed_registry() twice yields exactly 7 channels and 6 sources."""
    first_counts = await seed_registry()
    second_counts = await seed_registry()

    assert first_counts == {"acquisition_channels": 7, "sources": 8}
    assert second_counts == {"acquisition_channels": 7, "sources": 8}

    async with AsyncSessionLocal() as session:
        channel_codes = set(
            (await session.scalars(select(AcquisitionChannel.code))).all()
        )
        source_names = set((await session.scalars(select(Source.name))).all())
        total_channels = await session.scalar(
            select(func.count()).select_from(AcquisitionChannel)
        )
        total_sources = await session.scalar(select(func.count()).select_from(Source))

    assert total_channels == 7
    assert total_sources == 8
    assert channel_codes == {
        "MARKETPLACE",
        "GITHUB_INTEL",
        "PARTNER_DIR",
        "LIVE_DISCUSSION",
        "HIRING_ATS",
        "COMPLIANCE_CT",
        "FUNDING_INTEL",
    }
    assert source_names == {
        "crt_trust",
        "github_advisories",
        "github_intel",
        "github_issues",
        "hiring_ats",
        "launch_radar",
        "partner_dir",
        "marketplace_imap",
    }
