"""Unit and HTTP endpoint tests for opportunity channel derivation and date filtering."""

import uuid
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient

from app.config import settings
from app.connectors.marketplace_imap import parse_marketplace_email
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
from app.pipeline.normalizer import is_aggregator_domain
from app.services.channel_resolver import (
    SignalEvidenceMeta,
    compute_discovered_at,
    derive_opportunity_channel,
    get_configured_channel_labels,
    normalize_channel,
)


def _meta(
    *,
    signal_source_name: str | None = None,
    evidence_source_name: str | None = None,
    source_url: str | None = None,
    structured_data: dict[str, Any] | None = None,
    signal_type: str | None = None,
) -> SignalEvidenceMeta:
    return SignalEvidenceMeta(
        signal_type=signal_type,
        detected_at=datetime(2026, 12, 1, 12, 0, tzinfo=UTC),
        signal_source_name=signal_source_name,
        evidence_source_name=evidence_source_name,
        source_url=source_url,
        structured_data=structured_data,
    )


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        (
            {
                "signals_meta": [_meta(signal_source_name="github_intel")],
                "canonical_domain": "acme.io",
                "state": OpportunityState.QUALIFIED_OPPORTUNITY,
            },
            ("github", "GitHub"),
        ),
        (
            {
                "signals_meta": [],
                "canonical_domain": "github-org:acme-cloud",
                "state": OpportunityState.POTENTIAL_SIGNAL,
            },
            ("github", "GitHub"),
        ),
        (
            {
                "signals_meta": [],
                "canonical_domain": "acme.io",
                "state": OpportunityState.VERIFIED_TECH_GAP,
            },
            ("github", "GitHub"),
        ),
        (
            {
                "signals_meta": [
                    _meta(
                        signal_source_name="marketplace_imap",
                        structured_data={"platform": "f5bot_reddit"},
                    )
                ],
                "canonical_domain": "unverified:reddit-lead-1234",
                "state": OpportunityState.ACTIVE_SEEKER,
            },
            ("reddit", "Reddit"),
        ),
        (
            {
                "signals_meta": [],
                "canonical_domain": "unverified:reddit-lead-999",
                "state": OpportunityState.ACTIVE_SEEKER,
            },
            ("reddit", "Reddit"),
        ),
        (
            {
                "signals_meta": [
                    _meta(
                        signal_source_name="marketplace_imap",
                        structured_data={"platform": "f5bot_hn"},
                    )
                ],
                "canonical_domain": "unverified:hacker-news-lead-42",
                "state": OpportunityState.ACTIVE_SEEKER,
            },
            ("hacker_news", "Hacker News"),
        ),
        (
            {
                "signals_meta": [],
                "canonical_domain": "unverified:hacker-news-lead-abc",
                "state": OpportunityState.ACTIVE_SEEKER,
            },
            ("hacker_news", "Hacker News"),
        ),
        (
            {
                "signals_meta": [
                    _meta(
                        signal_source_name="marketplace_imap",
                        structured_data={"platform": "upwork"},
                    )
                ],
                "canonical_domain": "unverified:upwork-lead-1",
                "state": OpportunityState.ACTIVE_SEEKER,
            },
            ("upwork", "Upwork"),
        ),
        (
            {
                "signals_meta": [_meta(signal_source_name="fiverr")],
                "canonical_domain": "acme.io",
                "state": OpportunityState.ACTIVE_SEEKER,
            },
            ("fiverr", "Fiverr"),
        ),
        (
            {
                "signals_meta": [],
                "canonical_domain": "unverified:fiverr-lead-77",
                "state": OpportunityState.ACTIVE_SEEKER,
            },
            ("fiverr", "Fiverr"),
        ),
        (
            {
                "signals_meta": [_meta(structured_data={"platform": "himalayas"})],
                "canonical_domain": "acme.io",
                "state": OpportunityState.ACTIVE_SEEKER,
            },
            ("himalayas", "Himalayas"),
        ),
        (
            {
                "signals_meta": [_meta(structured_data={"platform": "wellfound"})],
                "canonical_domain": "acme.io",
                "state": OpportunityState.ACTIVE_SEEKER,
            },
            ("wellfound", "Wellfound"),
        ),
        (
            {
                "signals_meta": [_meta(structured_data={"platform": "contra"})],
                "canonical_domain": "acme.io",
                "state": OpportunityState.ACTIVE_SEEKER,
            },
            ("contra", "Contra"),
        ),
        (
            {
                "signals_meta": [_meta(structured_data={"platform": "bark"})],
                "canonical_domain": "acme.io",
                "state": OpportunityState.ACTIVE_SEEKER,
            },
            ("bark", "Bark"),
        ),
        (
            {
                "signals_meta": [_meta(structured_data={"platform": "peopleperhour"})],
                "canonical_domain": "acme.io",
                "state": OpportunityState.ACTIVE_SEEKER,
            },
            ("peopleperhour", "PeoplePerHour"),
        ),
        (
            {
                "signals_meta": [
                    _meta(
                        signal_source_name="marketplace_imap",
                        source_url="https://www.codeur.com/projects/12345-aws-oidc",
                    )
                ],
                "canonical_domain": "unverified:codeur-com-lead-abc123",
                "state": OpportunityState.ACTIVE_SEEKER,
            },
            ("codeur", "Codeur.com"),
        ),
        (
            {
                "signals_meta": [
                    _meta(
                        signal_source_name="marketplace_imap",
                        structured_data={"sender_domain": "freelance.de"},
                    )
                ],
                "canonical_domain": "acme.de",
                "state": OpportunityState.ACTIVE_SEEKER,
            },
            ("freelance_de", "freelance.de"),
        ),
        (
            {
                "signals_meta": [
                    _meta(
                        signal_source_name="marketplace_imap",
                        source_url="https://www.infojobs.net/madrid/devops-security/of-i123",
                    )
                ],
                "canonical_domain": "acme.es",
                "state": OpportunityState.ACTIVE_SEEKER,
            },
            ("infojobs", "InfoJobs"),
        ),
        (
            {
                "signals_meta": [
                    _meta(
                        signal_source_name="marketplace_imap",
                        source_url="https://www.infojobs.it/milano/cloud-security/of-i456",
                    )
                ],
                "canonical_domain": "acme.it",
                "state": OpportunityState.ACTIVE_SEEKER,
            },
            ("infojobs", "InfoJobs"),
        ),
        (
            {
                "signals_meta": [_meta(signal_source_name="addlance")],
                "canonical_domain": "addlance.com",
                "state": OpportunityState.ACTIVE_SEEKER,
            },
            ("addlance", "AddLance"),
        ),
        (
            {
                "signals_meta": [
                    _meta(
                        signal_source_name="marketplace_imap",
                        source_url="https://www.freelance.nl/opdrachten/aws-terraform-99",
                    )
                ],
                "canonical_domain": "acme.nl",
                "state": OpportunityState.ACTIVE_SEEKER,
            },
            ("freelance_nl", "freelance.nl"),
        ),
        (
            {
                "signals_meta": [],
                "canonical_domain": "bastionvciso.io",
                "state": OpportunityState.QUALIFIED_OPPORTUNITY,
                "fit_score": 95.0,
                "tech_score": 0.0,
            },
            ("boutique", "Boutique"),
        ),
        (
            {
                "signals_meta": [_meta(signal_source_name="partner_dir")],
                "canonical_domain": "partner.io",
                "state": OpportunityState.ICP_MATCH,
                "fit_score": 85.0,
                "tech_score": 0.0,
            },
            ("boutique", "Boutique"),
        ),
        (
            {
                "signals_meta": [_meta(signal_source_name="crt_trust")],
                "canonical_domain": "trustcorp.io",
                "state": OpportunityState.COMMERCIAL_TRIGGER,
            },
            ("crt_trust", "CRT Trust"),
        ),
        (
            {
                "signals_meta": [
                    _meta(
                        signal_source_name="hiring_ats",
                        source_url="https://jobs.ashbyhq.com/linear/123",
                        structured_data={"ats_provider": "ashby"},
                    )
                ],
                "canonical_domain": "linear.app",
                "state": OpportunityState.COMMERCIAL_TRIGGER,
            },
            ("ashby", "Ashby"),
        ),
        (
            {
                "signals_meta": [
                    _meta(
                        signal_source_name="hiring_ats",
                        source_url="https://boards.greenhouse.io/vercel/jobs/456",
                        structured_data={"ats_provider": "greenhouse"},
                    )
                ],
                "canonical_domain": "vercel.com",
                "state": OpportunityState.COMMERCIAL_TRIGGER,
            },
            ("greenhouse", "Greenhouse"),
        ),
        (
            {
                "signals_meta": [
                    _meta(
                        signal_source_name="hiring_ats",
                        source_url="https://jobs.lever.co/spotify/789",
                        structured_data={"ats_provider": "lever"},
                    )
                ],
                "canonical_domain": "spotify.com",
                "state": OpportunityState.COMMERCIAL_TRIGGER,
            },
            ("lever", "Lever"),
        ),
        (
            {
                "signals_meta": [_meta(signal_source_name="remotive")],
                "canonical_domain": "acme.io",
                "state": OpportunityState.COMMERCIAL_TRIGGER,
            },
            ("remotive", "Remotive"),
        ),
        (
            {
                "signals_meta": [_meta(signal_source_name="lobsters")],
                "canonical_domain": "lobste.rs",
                "state": OpportunityState.ACTIVE_SEEKER,
            },
            ("lobsters", "Lobsters"),
        ),
        (
            {
                "signals_meta": [_meta(signal_source_name="custom_discord_feed")],
                "canonical_domain": "discordlead.io",
                "state": OpportunityState.ACTIVE_SEEKER,
            },
            ("custom_discord_feed", "Custom Discord Feed"),
        ),
    ],
)
def test_derive_opportunity_channel_covers_all_platforms_and_fallbacks(
    kwargs: dict[str, Any],
    expected: tuple[str, str],
) -> None:
    """Verify every platform, domain/state fallback, boutique rule, and dynamic source."""
    result = derive_opportunity_channel(
        signals_meta=kwargs.get("signals_meta", []),
        canonical_domain=kwargs["canonical_domain"],
        tech_stack=kwargs.get("tech_stack"),
        state=kwargs["state"],
        fit_score=kwargs.get("fit_score"),
        tech_score=kwargs.get("tech_score"),
        channel_code=kwargs.get("channel_code"),
    )
    assert result == expected


def test_normalize_channel_preserves_dynamic_sources() -> None:
    """Ensure arbitrary source strings normalize to clean slugs and title-cased labels."""
    assert normalize_channel("Product Hunt") == ("product_hunt", "Product Hunt")
    assert normalize_channel("hn") == ("hacker_news", "Hacker News")
    assert normalize_channel("weworkremotely") == ("weworkremotely", "We Work Remotely")


def test_get_configured_channel_labels_covers_all_registries_and_db_rows() -> None:
    """Verify all 41+ configured sites plus live DB channels/sources are registered."""
    labels = get_configured_channel_labels(
        db_channel_codes=["CUSTOM_PARTNER_FEED"],
        db_sources=[("custom_board", {"providers": ["workable"], "directories": ["trustpage"]})],
    )
    assert len(labels) >= 41
    for slug, expected_label in (
        ("codeur", "Codeur.com"),
        ("freelance_de", "freelance.de"),
        ("infojobs", "InfoJobs"),
        ("addlance", "AddLance"),
        ("freelance_nl", "freelance.nl"),
        ("linkedin", "LinkedIn"),
        ("ashby", "Ashby"),
        ("greenhouse", "Greenhouse"),
        ("lever", "Lever"),
        ("vanta", "Vanta"),
        ("drata", "Drata"),
        ("sprinto", "Sprinto"),
        ("aws_partners", "AWS Partners"),
        ("clutch", "Clutch"),
        ("custom_partner_feed", "Custom Partner Feed"),
        ("custom_board", "Custom Board"),
        ("workable", "Workable"),
        ("trustpage", "Trustpage"),
    ):
        assert labels[slug] == expected_label


def test_compute_discovered_at_uses_earliest_signal_or_created_at() -> None:
    """Verify discovered_at uses earliest signal detected_at or falls back to created_at."""
    created = datetime(2026, 12, 2, 10, 0, tzinfo=UTC)
    early = datetime(2026, 11, 30, 8, 15, tzinfo=UTC)
    later = datetime(2026, 12, 1, 14, 0, tzinfo=UTC)
    assert compute_discovered_at([later, early], created) == early
    assert compute_discovered_at([], created) == created


class _FakeExecuteResult:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def all(self) -> list[Any]:
        return self._rows

    def first(self) -> Any:
        return self._rows[0] if self._rows else None


_EvRow = tuple[
    uuid.UUID | None,
    uuid.UUID | None,
    str | None,
    dict[str, Any] | None,
    str | None,
]


class _FakeAsyncSession:
    """Minimal AsyncSession stub supporting opportunities list and channels queries."""

    def __init__(
        self,
        opp_rows: list[tuple[Opportunity, Company, str | None]],
        sig_rows: list[tuple[Signal, str | None]],
        ev_rows: list[_EvRow],
    ) -> None:
        self._opp_rows = opp_rows
        self._sig_rows = sig_rows
        self._ev_rows = ev_rows
        self._opp_ids = {opp.id for opp, _, _ in opp_rows}

    async def execute(self, stmt: Any) -> _FakeExecuteResult:
        sql = str(stmt)
        if "FROM outreach_messages" in sql:
            return _FakeExecuteResult([])
        if "count(evidence.id)" in sql.lower():
            counts: dict[uuid.UUID, int] = {}
            for _sig_id, comp_id, _url, _sd, _src in self._ev_rows:
                if comp_id is not None:
                    counts[comp_id] = counts.get(comp_id, 0) + 1
            return _FakeExecuteResult(list(counts.items()))
        if "FROM evidence" in sql:
            return _FakeExecuteResult(self._ev_rows)
        if "FROM signals" in sql:
            return _FakeExecuteResult(self._sig_rows)
        if "FROM opportunities" in sql:
            # Apply simple WHERE checks when present in stmt compile params.
            params = stmt.compile().params
            filtered = self._opp_rows
            for key, val in params.items():
                if "priority_tier" in key:
                    filtered = [r for r in filtered if r[0].priority_tier == val]
                elif "state" in key:
                    filtered = [r for r in filtered if r[0].state == val]
                elif "status" in key:
                    filtered = [r for r in filtered if r[0].status == val]
                elif "name" in key or "canonical_domain" in key:
                    needle = str(val).strip("%").lower()
                    filtered = [
                        r
                        for r in filtered
                        if needle in r[1].name.lower()
                        or needle in r[1].canonical_domain.lower()
                    ]
            return _FakeExecuteResult(filtered)
        return _FakeExecuteResult([])


def _build_fixture_rows() -> tuple[
    list[tuple[Opportunity, Company, str | None]],
    list[tuple[Signal, str | None]],
    list[tuple[uuid.UUID | None, uuid.UUID | None, str | None, dict[str, Any] | None, str | None]],
]:
    day_today = datetime(2026, 12, 2, 11, 0, tzinfo=UTC)
    day_yesterday = datetime(2026, 12, 1, 15, 30, tzinfo=UTC)

    def _make_record(
        *,
        name: str,
        domain: str,
        score: float,
        tier: PriorityTier,
        state: OpportunityState,
        detected_at: datetime,
        source_name: str | None,
        platform: str | None = None,
        fit_score: float = 70.0,
        tech_score: float = 20.0,
        channel_code: str | None = None,
    ) -> tuple[
        tuple[Opportunity, Company, str | None],
        tuple[Signal, str | None],
        tuple[uuid.UUID | None, uuid.UUID | None, str | None, dict[str, Any] | None, str | None],
    ]:
        comp_id = uuid.uuid4()
        opp_id = uuid.uuid4()
        sig_id = uuid.uuid4()
        comp = Company(
            id=comp_id,
            canonical_domain=domain,
            name=name,
            tech_stack={},
            is_disqualified=False,
        )
        opp = Opportunity(
            id=opp_id,
            company_id=comp_id,
            state=state,
            priority_tier=tier,
            fit_score=fit_score,
            tech_score=tech_score,
            intent_score=60.0,
            urgency_score=50.0,
            contact_score=40.0,
            total_score=score,
            status=OpportunityStatus.SCORED,
            created_at=detected_at + timedelta(hours=1),
            updated_at=detected_at + timedelta(hours=1),
        )
        sig = Signal(
            id=sig_id,
            opportunity_id=opp_id,
            company_id=comp_id,
            signal_type="test_signal",
            signal_category=SignalCategory.ACTIVE_DEMAND,
            detected_at=detected_at,
        )
        sdata = {"platform": platform} if platform else {}
        ev = (sig_id, comp_id, f"https://{domain}/lead", sdata, source_name)
        return (opp, comp, channel_code), (sig, source_name), ev

    records = [
        _make_record(
            name="Acme GitHub",
            domain="github-org:acme",
            score=88.0,
            tier=PriorityTier.A,
            state=OpportunityState.VERIFIED_TECH_GAP,
            detected_at=day_today,
            source_name="github_intel",
            channel_code="GITHUB_INTEL",
        ),
        _make_record(
            name="Reddit Lead 1",
            domain="unverified:reddit-lead-1",
            score=96.0,
            tier=PriorityTier.A,
            state=OpportunityState.ACTIVE_SEEKER,
            detected_at=day_yesterday,
            source_name="marketplace_imap",
            platform="f5bot_reddit",
            channel_code="MARKETPLACE",
        ),
        _make_record(
            name="Upwork Lead 1",
            domain="unverified:upwork-lead-1",
            score=98.0,
            tier=PriorityTier.A,
            state=OpportunityState.ACTIVE_SEEKER,
            detected_at=day_today,
            source_name="marketplace_imap",
            platform="upwork",
            channel_code="MARKETPLACE",
        ),
        _make_record(
            name="Bastion vCISO",
            domain="bastionvciso.io",
            score=95.0,
            tier=PriorityTier.A,
            state=OpportunityState.QUALIFIED_OPPORTUNITY,
            detected_at=day_yesterday,
            source_name=None,
            fit_score=95.0,
            tech_score=0.0,
        ),
    ]
    opp_rows = sorted([r[0] for r in records], key=lambda x: x[0].total_score or 0.0, reverse=True)
    sig_rows = sorted([r[1] for r in records], key=lambda x: x[0].detected_at)
    ev_rows = [r[2] for r in records]
    return opp_rows, sig_rows, ev_rows


@pytest.mark.asyncio
async def test_opportunities_endpoint_returns_channels_dates_and_counts() -> None:
    """Verify GET /api/v1/opportunities & /channels return channel metadata, counts, and filters."""
    opp_rows, sig_rows, ev_rows = _build_fixture_rows()
    fake_db = _FakeAsyncSession(opp_rows, sig_rows, ev_rows)

    async def _override_get_db() -> AsyncGenerator[_FakeAsyncSession, None]:
        yield fake_db

    app.dependency_overrides[get_db] = _override_get_db
    headers = {"X-Operator-Token": settings.OPERATOR_SECRET_KEY}
    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            res = await client.get("/api/v1/opportunities", headers=headers)
            assert res.status_code == 200
            body = res.json()
            assert body["total"] == 4
            configured = get_configured_channel_labels()
            assert len(configured) >= 41
            assert set(configured.keys()).issubset(body["channel_counts"].keys())
            assert set(configured.keys()).issubset(body["channel_labels"].keys())
            assert body["channel_counts"]["boutique"] == 1
            assert body["channel_counts"]["github"] == 1
            assert body["channel_counts"]["reddit"] == 1
            assert body["channel_counts"]["upwork"] == 1
            for zero_slug in (
                "codeur",
                "freelance_de",
                "infojobs",
                "addlance",
                "freelance_nl",
                "linkedin",
                "ashby",
                "greenhouse",
                "lever",
                "vanta",
                "drata",
                "sprinto",
                "aws_partners",
                "clutch",
            ):
                assert body["channel_counts"][zero_slug] == 0
                assert body["channel_labels"][zero_slug] == configured[zero_slug]
            assert sum(body["channel_counts"].values()) == 4
            assert body["channel_labels"]["github"] == "GitHub"
            assert body["channel_labels"]["boutique"] == "Boutique"
            assert body["available_dates"] == ["2026-12-02", "2026-12-01"]

            for item in body["items"]:
                assert item["channel"] in {"github", "reddit", "upwork", "boutique"}
                assert item["channel_label"]
                assert item["discovered_at"]

            # Filter by channel=reddit
            reddit_res = await client.get(
                "/api/v1/opportunities?channel=reddit", headers=headers
            )
            assert reddit_res.status_code == 200
            assert reddit_res.json()["total"] == 1
            assert reddit_res.json()["items"][0]["channel"] == "reddit"
            # channel_counts stays populated across all channels
            assert reddit_res.json()["channel_counts"]["upwork"] == 1

            # Filter by date_from & date_to
            today_res = await client.get(
                "/api/v1/opportunities?date_from=2026-12-02&date_to=2026-12-02",
                headers=headers,
            )
            assert today_res.status_code == 200
            assert today_res.json()["total"] == 2
            assert {i["channel"] for i in today_res.json()["items"]} == {"github", "upwork"}
            assert today_res.json()["channel_counts"]["reddit"] == 0

            # /opportunities/channels endpoint
            ch_res = await client.get("/api/v1/opportunities/channels", headers=headers)
            assert ch_res.status_code == 200
            ch_body = ch_res.json()
            assert ch_body["total"] == 4
            assert ch_body["channel_counts"]["boutique"] == 1
            assert len(ch_body["channels"]) >= 41
            counts_seq = [entry["count"] for entry in ch_body["channels"]]
            assert counts_seq[:4] == [1, 1, 1, 1]
            assert all(c == 0 for c in counts_seq[4:])
            zero_labels = [entry["label"] for entry in ch_body["channels"] if entry["count"] == 0]
            assert zero_labels == sorted(zero_labels, key=str.lower)
    finally:
        app.dependency_overrides.clear()


@pytest.mark.parametrize(
    ("sender", "subject", "body_url", "expected_slug", "expected_label"),
    [
        (
            "Codeur.com <notifications@codeur.com>",
            "Nouveau projet : Audit GitHub Actions et AWS OIDC",
            "https://www.codeur.com/projects/421000-audit-aws-oidc",
            "codeur",
            "Codeur.com",
        ),
        (
            "freelance.de <alerts@mail.freelance.de>",
            "Neues Projekt: DevSecOps Terraform & AWS IAM",
            "https://www.freelance.de/projekte/projekt-98765-aws-iam",
            "freelance_de",
            "freelance.de",
        ),
        (
            "InfoJobs <alertas@infojobs.net>",
            "Nueva oferta: Cloud Security Engineer (SOC 2)",
            "https://www.infojobs.net/barcelona/cloud-security/of-i777888",
            "infojobs",
            "InfoJobs",
        ),
        (
            "InfoJobs Italia <alert@infojobs.it>",
            "Nuova offerta: AWS DevOps & GitHub Actions",
            "https://www.infojobs.it/milano/aws-devops/of-i999111",
            "infojobs",
            "InfoJobs",
        ),
        (
            "AddLance <noreply@addlance.com>",
            "Nuovo progetto: Hardening CI/CD GitHub Actions",
            "https://www.addlance.com/progetti/hardening-github-actions-55",
            "addlance",
            "AddLance",
        ),
        (
            "freelance.nl <alerts@freelance.nl>",
            "Nieuwe opdracht: AWS IAM & Terraform Security",
            "https://www.freelance.nl/opdrachten/aws-iam-terraform-332",
            "freelance_nl",
            "freelance.nl",
        ),
    ],
)
def test_european_marketplace_imap_emails_parse_and_tag_channels(
    sender: str,
    subject: str,
    body_url: str,
    expected_slug: str,
    expected_label: str,
) -> None:
    """Verify IMAP email alerts from all 5 EU boards parse with exact slugs & labels."""
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["Date"] = "Wed, 02 Dec 2026 10:00:00 +0000"
    msg["Message-ID"] = f"<{expected_slug}-test@example.eu>"
    msg.set_content(f"{subject}\nBudget: $800\n{body_url}\n")

    now = datetime(2026, 12, 2, 10, 5, 0, tzinfo=UTC)
    payloads = parse_marketplace_email(msg.as_bytes(), default_captured_at=now)
    assert len(payloads) == 1
    p = payloads[0]
    assert p.source_name == "marketplace_imap"
    assert p.structured_data["platform"] == expected_slug
    assert p.structured_data["channel"] == expected_slug
    assert p.structured_data["board_name"] == expected_label
    assert p.structured_data["sniper_tier"] == "<5m_SNIPER"
    assert p.signal_category == SignalCategory.ACTIVE_SEEKER


def test_european_marketplace_domains_marked_as_aggregators() -> None:
    """Ensure EU marketplace hosts do not collapse distinct leads into one Company."""
    for domain in (
        "codeur.com",
        "freelance.de",
        "infojobs.net",
        "infojobs.it",
        "addlance.com",
        "freelance.nl",
    ):
        assert is_aggregator_domain(domain) is True


@pytest.mark.asyncio
async def test_opportunities_endpoint_supports_all_5_european_channels() -> None:
    """Verify /opportunities & /channels expose and filter all 5 European channels."""
    now = datetime(2026, 12, 2, 11, 0, tzinfo=UTC)
    eu_specs = [
        ("Codeur.com Lead (1)", "unverified:codeur-com-lead-1", "codeur", "Codeur.com"),
        ("freelance.de Lead (2)", "unverified:freelance-de-lead-2", "freelance_de", "freelance.de"),
        ("InfoJobs Lead (3)", "unverified:infojobs-lead-3", "infojobs", "InfoJobs"),
        ("AddLance Lead (4)", "unverified:addlance-lead-4", "addlance", "AddLance"),
        ("freelance.nl Lead (5)", "unverified:freelance-nl-lead-5", "freelance_nl", "freelance.nl"),
    ]
    opp_rows: list[tuple[Opportunity, Company, str | None]] = []
    sig_rows: list[tuple[Signal, str | None]] = []
    ev_rows: list[_EvRow] = []

    for idx, (name, domain, slug, _label) in enumerate(eu_specs):
        comp_id = uuid.uuid4()
        opp_id = uuid.uuid4()
        sig_id = uuid.uuid4()
        comp = Company(
            id=comp_id,
            canonical_domain=domain,
            name=name,
            tech_stack={},
            is_disqualified=False,
        )
        opp = Opportunity(
            id=opp_id,
            company_id=comp_id,
            state=OpportunityState.ACTIVE_SEEKER,
            priority_tier=PriorityTier.A,
            total_score=98.0 - idx,
            status=OpportunityStatus.SCORED,
            created_at=now,
            updated_at=now,
        )
        sig = Signal(
            id=sig_id,
            opportunity_id=opp_id,
            company_id=comp_id,
            signal_type="marketplace_job_post",
            signal_category=SignalCategory.ACTIVE_SEEKER,
            detected_at=now,
        )
        opp_rows.append((opp, comp, "MARKETPLACE"))
        sig_rows.append((sig, "marketplace_imap"))
        ev_rows.append(
            (
                sig_id,
                comp_id,
                f"https://{slug}.example/job",
                {"platform": slug},
                "marketplace_imap",
            )
        )

    fake_db = _FakeAsyncSession(opp_rows, sig_rows, ev_rows)

    async def _override_get_db() -> AsyncGenerator[_FakeAsyncSession, None]:
        yield fake_db

    app.dependency_overrides[get_db] = _override_get_db
    headers = {"X-Operator-Token": settings.OPERATOR_SECRET_KEY}
    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            ch_res = await client.get("/api/v1/opportunities/channels", headers=headers)
            assert ch_res.status_code == 200
            ch_counts = ch_res.json()["channel_counts"]
            assert len(ch_counts) >= 41
            for slug in ("codeur", "freelance_de", "infojobs", "addlance", "freelance_nl"):
                assert ch_counts[slug] == 1
            assert sum(ch_counts.values()) == 5

            for _name, _domain, slug, label in eu_specs:
                res = await client.get(
                    f"/api/v1/opportunities?channel={slug}", headers=headers
                )
                assert res.status_code == 200
                body = res.json()
                assert body["total"] == 1
                assert body["items"][0]["channel"] == slug
                assert body["items"][0]["channel_label"] == label
    finally:
        app.dependency_overrides.clear()


def test_linkedin_channel_normalization_and_derivation() -> None:
    """Verify linkedin.com, LinkedIn alert senders, and slugs normalize to linkedin / LinkedIn."""
    for raw in (
        "linkedin",
        "linkedin.com",
        "jobalerts-noreply@linkedin.com",
        "jobs-listings@linkedin.com",
    ):
        assert normalize_channel(raw) == ("linkedin", "LinkedIn")

    assert (
        derive_opportunity_channel(
            signals_meta=[
                _meta(
                    signal_source_name="marketplace_imap",
                    source_url="https://www.linkedin.com/jobs/view/4012345678",
                )
            ],
            canonical_domain="acme.io",
            tech_stack=None,
            state=OpportunityState.ACTIVE_SEEKER,
            fit_score=70.0,
            tech_score=20.0,
            channel_code="MARKETPLACE",
        )
        == ("linkedin", "LinkedIn")
    )
    assert (
        derive_opportunity_channel(
            signals_meta=[
                _meta(
                    signal_source_name="marketplace_imap",
                    structured_data={"sender_domain": "linkedin.com"},
                )
            ],
            canonical_domain="unverified:linkedin-lead-1",
            tech_stack=None,
            state=OpportunityState.ACTIVE_SEEKER,
            fit_score=70.0,
            tech_score=20.0,
            channel_code="MARKETPLACE",
        )
        == ("linkedin", "LinkedIn")
    )
    assert is_aggregator_domain("linkedin.com") is True


def test_linkedin_multipart_and_plain_job_alert_emails_parse_cleanly() -> None:
    """Verify LinkedIn multipart and plain digests split jobs, titles, and companies."""
    now = datetime(2026, 12, 5, 9, 30, 0, tzinfo=UTC)

    # 1) Multipart digest from jobalerts-noreply@linkedin.com with boilerplate links
    multipart_msg = EmailMessage()
    multipart_msg["Subject"] = "Daily job alert: DevSecOps Engineer"
    multipart_msg["From"] = "LinkedIn Job Alerts <jobalerts-noreply@linkedin.com>"
    multipart_msg["Date"] = "Sat, 05 Dec 2026 09:20:00 +0000"
    multipart_msg["Message-ID"] = "<li-multipart-1@linkedin.com>"
    multipart_msg.set_content(
        "Your job alert for DevSecOps Engineer\n"
        "2 new jobs match your preferences.\n\n"
        "Senior DevSecOps Engineer\n"
        "Acme Cloud\n"
        "San Francisco, CA (Remote)\n"
        "View job: https://www.linkedin.com/comm/jobs/view/4012345678/?trackingId=abc123&midToken=tok1&trk=eml\n\n"
        "Cloud Security Architect\n"
        "Bastion Systems · New York, NY (Hybrid)\n"
        "View job: https://www.linkedin.com/comm/jobs/view/4098765432/?trackingId=def456&refId=ref2\n\n"
        "See all jobs: https://www.linkedin.com/comm/jobs/search?keywords=DevSecOps\n"
    )
    multipart_msg.add_alternative(
        """
        <html><body>
          <h2>Your job alert for DevSecOps Engineer</h2>
          <table>
            <tr>
              <td>
                <a href="https://www.linkedin.com/comm/jobs/view/4012345678/?trackingId=abc123&amp;midToken=tok1&amp;trk=eml">
                  Senior DevSecOps Engineer
                </a>
                <div>Acme Cloud</div>
                <div>San Francisco, CA (Remote)</div>
                <a href="https://www.linkedin.com/comm/jobs/view/4012345678/?trackingId=abc123&amp;midToken=tok1&amp;trk=eml">
                  Apply
                </a>
              </td>
            </tr>
            <tr>
              <td>
                <a href="https://www.linkedin.com/comm/jobs/view/4098765432/?trackingId=def456&amp;refId=ref2">
                  Cloud Security Architect
                </a>
                <div>Bastion Systems · New York, NY (Hybrid)</div>
                <div>Actively recruiting</div>
              </td>
            </tr>
          </table>
          <a href="https://www.linkedin.com/company/acme-cloud">Acme Cloud on LinkedIn</a>
          <a href="https://www.linkedin.com/comm/jobs/search?keywords=DevSecOps">See all jobs</a>
          <a href="https://www.linkedin.com/comm/psettings/email-frequency">Manage alerts</a>
        </body></html>
        """,
        subtype="html",
    )

    multi_payloads = parse_marketplace_email(multipart_msg.as_bytes(), default_captured_at=now)
    assert len(multi_payloads) == 2
    by_url = {str(p.source_url): p for p in multi_payloads}
    assert set(by_url.keys()) == {
        "https://www.linkedin.com/jobs/view/4012345678",
        "https://www.linkedin.com/jobs/view/4098765432",
    }

    p1 = by_url["https://www.linkedin.com/jobs/view/4012345678"]
    assert p1.source_name == "marketplace_imap"
    assert p1.company_name == "Acme Cloud"
    assert p1.structured_data["platform"] == "linkedin"
    assert p1.structured_data["channel"] == "linkedin"
    assert p1.structured_data["board_name"] == "LinkedIn"
    assert p1.structured_data["job_title"] == "Senior DevSecOps Engineer"
    assert p1.structured_data["company_name"] == "Acme Cloud"
    assert p1.signal_category == SignalCategory.ACTIVE_SEEKER

    p2 = by_url["https://www.linkedin.com/jobs/view/4098765432"]
    assert p2.company_name == "Bastion Systems"
    assert p2.structured_data["platform"] == "linkedin"
    assert p2.structured_data["job_title"] == "Cloud Security Architect"
    assert p2.structured_data["company_name"] == "Bastion Systems"

    # 2) Plain-text digest from jobs-listings@linkedin.com
    plain_msg = EmailMessage()
    plain_msg["Subject"] = "2 new jobs for Platform Security"
    plain_msg["From"] = "LinkedIn <jobs-listings@linkedin.com>"
    plain_msg["Date"] = "Sat, 05 Dec 2026 09:25:00 +0000"
    plain_msg["Message-ID"] = "<li-plain-2@linkedin.com>"
    plain_msg.set_content(
        "Your job alert for Platform Security\n\n"
        "1. Staff AWS Security Engineer at ShieldOps\n"
        "United States (Remote)\n"
        "https://www.linkedin.com/jobs/view/5011122233?trk=eml-digest\n\n"
        "2. GitHub Actions Hardening Lead\n"
        "Vanguard Labs\n"
        "Austin, TX (Hybrid)\n"
        "View job: https://www.linkedin.com/jobs/view/5044455566\n"
    )

    plain_payloads = parse_marketplace_email(plain_msg.as_bytes(), default_captured_at=now)
    assert len(plain_payloads) == 2
    plain_by_url = {str(p.source_url): p for p in plain_payloads}
    assert set(plain_by_url.keys()) == {
        "https://www.linkedin.com/jobs/view/5011122233",
        "https://www.linkedin.com/jobs/view/5044455566",
    }
    assert plain_by_url["https://www.linkedin.com/jobs/view/5011122233"].company_name == "ShieldOps"
    assert (
        plain_by_url["https://www.linkedin.com/jobs/view/5011122233"].structured_data["job_title"]
        == "Staff AWS Security Engineer"
    )
    assert (
        plain_by_url["https://www.linkedin.com/jobs/view/5044455566"].company_name
        == "Vanguard Labs"
    )
    assert (
        plain_by_url["https://www.linkedin.com/jobs/view/5044455566"].structured_data["job_title"]
        == "GitHub Actions Hardening Lead"
    )

    # 3) HTML-only digest with CTA-only anchor ("View job") and multiline card anchor
    html_only_msg = EmailMessage()
    html_only_msg["Subject"] = "New jobs matching Terraform Security"
    html_only_msg["From"] = "LinkedIn Job Alerts <jobalerts-noreply@linkedin.com>"
    html_only_msg["Date"] = "Sat, 05 Dec 2026 09:28:00 +0000"
    html_only_msg["Message-ID"] = "<li-html-3@linkedin.com>"
    html_only_msg.add_alternative(
        """
        <html><body>
          <table>
            <tr><td>
              <a href="https://www.linkedin.com/comm/jobs/view/6011111111?lipi=urn%3Ali">
                <div>Principal Terraform Security Engineer</div>
                <div>Nimbus Corp · Remote</div>
              </a>
            </td></tr>
            <tr><td>
              <h3>Cloud IAM Specialist</h3>
              <p>Aegis Cyber · London, England, United Kingdom</p>
              <a href="https://www.linkedin.com/comm/jobs/view/6022222222">View job</a>
            </td></tr>
          </table>
        </body></html>
        """,
        subtype="html",
    )

    html_payloads = parse_marketplace_email(html_only_msg.as_bytes(), default_captured_at=now)
    assert len(html_payloads) == 2
    html_by_url = {str(p.source_url): p for p in html_payloads}
    assert (
        html_by_url["https://www.linkedin.com/jobs/view/6011111111"].company_name
        == "Nimbus Corp"
    )
    assert (
        html_by_url["https://www.linkedin.com/jobs/view/6011111111"].structured_data["job_title"]
        == "Principal Terraform Security Engineer"
    )
    assert (
        html_by_url["https://www.linkedin.com/jobs/view/6022222222"].company_name
        == "Aegis Cyber"
    )
    assert (
        html_by_url["https://www.linkedin.com/jobs/view/6022222222"].structured_data["job_title"]
        == "Cloud IAM Specialist"
    )


@pytest.mark.asyncio
async def test_opportunities_endpoint_filters_linkedin_channel() -> None:
    """Verify /opportunities & /channels expose and filter the LinkedIn channel."""
    now = datetime(2026, 12, 5, 10, 0, tzinfo=UTC)
    comp_id = uuid.uuid4()
    opp_id = uuid.uuid4()
    sig_id = uuid.uuid4()
    comp = Company(
        id=comp_id,
        canonical_domain="unverified:acme-cloud",
        name="Acme Cloud",
        tech_stack={},
        is_disqualified=False,
    )
    opp = Opportunity(
        id=opp_id,
        company_id=comp_id,
        state=OpportunityState.ACTIVE_SEEKER,
        priority_tier=PriorityTier.A,
        total_score=86.0,
        status=OpportunityStatus.SCORED,
        created_at=now,
        updated_at=now,
    )
    sig = Signal(
        id=sig_id,
        opportunity_id=opp_id,
        company_id=comp_id,
        signal_type="marketplace_job_post",
        signal_category=SignalCategory.ACTIVE_SEEKER,
        detected_at=now,
    )
    ev: _EvRow = (
        sig_id,
        comp_id,
        "https://www.linkedin.com/jobs/view/4012345678",
        {"platform": "linkedin", "channel": "linkedin"},
        "marketplace_imap",
    )
    fake_db = _FakeAsyncSession([(opp, comp, "MARKETPLACE")], [(sig, "marketplace_imap")], [ev])

    async def _override_get_db() -> AsyncGenerator[_FakeAsyncSession, None]:
        yield fake_db

    app.dependency_overrides[get_db] = _override_get_db
    headers = {"X-Operator-Token": settings.OPERATOR_SECRET_KEY}
    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            ch_res = await client.get("/api/v1/opportunities/channels", headers=headers)
            assert ch_res.status_code == 200
            assert ch_res.json()["channel_counts"]["linkedin"] == 1

            res = await client.get("/api/v1/opportunities?channel=linkedin", headers=headers)
            assert res.status_code == 200
            body = res.json()
            assert body["total"] == 1
            assert body["items"][0]["channel"] == "linkedin"
            assert body["items"][0]["channel_label"] == "LinkedIn"
    finally:
        app.dependency_overrides.clear()

