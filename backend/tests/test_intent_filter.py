"""Unit and API tests for 3-track intent classification, noise gate, filtering, and pruning."""

from __future__ import annotations

import uuid
from collections.abc import AsyncGenerator
from datetime import UTC, datetime
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient

from app.config import settings
from app.connectors.base import RawSignalPayload
from app.db.models import (
    Company,
    EvidenceScope,
    Opportunity,
    OpportunityState,
    OpportunityStatus,
    PriorityTier,
    Signal,
    SignalCategory,
)
from app.db.session import get_db
from app.main import app
from app.pipeline.ingestion_service import ingest_payload
from app.services.intent_filter import (
    NOISE_REJECT,
    classify_intent,
    classify_payload,
)


@pytest.mark.parametrize(
    ("source_name", "title", "excerpt", "platform"),
    [
        (
            "f5bot",
            "AWS re:Invent 2026: The 10 Biggest Announcements",
            "[F5BOT] AWS re:Invent 2026: The 10 Biggest Announcements",
            "f5bot_hn",
        ),
        (
            "reddit",
            "How to set up GitHub Actions OIDC with AWS IAM",
            "Tutorial: step-by-step guide to OIDC federation",
            "reddit",
        ),
        (
            "hackernews",
            "Terraform 1.12 Released with New State Features",
            "HashiCorp announces Terraform 1.12 — read more on our blog",
            "hacker_news",
        ),
        (
            "lobsters",
            "Keynote Recap: Kubernetes & eBPF Summit",
            "Full keynote recap and engineering blog post",
            "lobsters",
        ),
        (
            "rss",
            "Complete Guide to SOC 2 Compliance",
            "Read more in our newsletter; upvote if helpful",
            "blogtrottr",
        ),
    ],
)
def test_editorial_recap_tutorial_noise_is_hard_rejected(
    source_name: str,
    title: str,
    excerpt: str,
    platform: str,
) -> None:
    """Block 100% of blog recaps, keynote articles, tutorials, and launch announcements."""
    res = classify_intent(
        source_name=source_name,
        title=title,
        excerpt=excerpt,
        platform=platform,
    )
    assert res.track == NOISE_REJECT
    assert res.is_rejected is True
    assert res.reject_reason == "editorial_or_tutorial_noise"


@pytest.mark.parametrize(
    ("source_name", "title", "excerpt"),
    [
        (
            "reddit",
            "[For Hire] Senior AWS DevOps & Terraform Engineer",
            "Looking for work or contract gigs. Hire me!",
        ),
        (
            "reddit",
            "Looking for an internship in Cloud Security / Kubernetes",
            "CS student seeking internship for Summer 2027",
        ),
        (
            "linkedin",
            "AWS / Linux / Python Fresher — Open to Work",
            "Fresher looking for job in SRE or Backend",
        ),
        (
            "github_intel",
            "Student looking for work in DevSecOps",
            "Available for hire immediately",
        ),
    ],
)
def test_applicant_for_hire_spam_is_hard_rejected(
    source_name: str,
    title: str,
    excerpt: str,
) -> None:
    """Block all candidate/applicant self-promotion posts regardless of stack match."""
    res = classify_intent(
        source_name=source_name,
        title=title,
        excerpt=excerpt,
    )
    assert res.track == NOISE_REJECT
    assert res.is_rejected is True
    assert res.reject_reason == "applicant_for_hire_spam"


def test_bot_and_non_engineering_spam_and_missing_buyer_signal_rejected() -> None:
    """Reject GitHub bots, non-engineering roles, and social posts lacking buyer intent."""
    bot_res = classify_intent(
        source_name="github_intel",
        title="chore(deps): bump aws-actions/configure-aws-credentials from 3 to 4",
        excerpt="dependabot bump",
        author="dependabot[bot]",
        author_type="Bot",
    )
    assert bot_res.track == NOISE_REJECT

    sales_res = classify_intent(
        source_name="greenhouse",
        title="Account Executive — Enterprise Cloud",
        excerpt="Sales representative role selling AWS SaaS",
    )
    assert sales_res.track == NOISE_REJECT

    no_buyer_res = classify_intent(
        source_name="reddit",
        title="We switched our PostgreSQL RDS backups to cross-region",
        excerpt="Just sharing our AWS architecture thoughts",
        platform="reddit",
    )
    assert no_buyer_res.track == NOISE_REJECT
    assert no_buyer_res.reject_reason == "missing_buyer_or_hiring_intent"

    no_stack_res = classify_intent(
        source_name="upwork",
        title="Hiring Shopify Logo & Graphic Designer",
        excerpt="Need a graphic designer for e-commerce store, budget $500",
        platform="upwork",
    )
    assert no_stack_res.track == NOISE_REJECT


@pytest.mark.parametrize(
    ("kwargs", "expected_track"),
    [
        (
            {
                "source_name": "marketplace_imap",
                "platform": "upwork",
                "title": "AWS IAM & Terraform OIDC Migration",
                "excerpt": "[UPWORK] Need AWS Terraform contractor, budget $2,000 fixed price",
            },
            "freelance",
        ),
        (
            {
                "source_name": "reddit",
                "platform": "reddit",
                "title": "[Hiring] Freelance DevSecOps Consultant for SOC 2 & GitHub Actions audit",
                "excerpt": "Looking for a contractor with budget for AWS IAM remediation",
            },
            "freelance",
        ),
        (
            {
                "source_name": "github_intel",
                "signal_type": "github_remediation_oidc_pain",
                "title": "Migrate AWS_ACCESS_KEY_ID to GitHub Actions OIDC for SOC 2",
                "excerpt": "[GitHub OIDC/IAM Pain] Migrate AWS_ACCESS_KEY_ID to OIDC",
                "structured_data": {
                    "signal_track": "track_b_remediation",
                    "signal_reason": "GitHub OIDC/IAM Pain",
                },
            },
            "freelance",
        ),
        (
            {
                "source_name": "greenhouse",
                "platform": "greenhouse",
                "title": "Senior Platform & Kubernetes SRE",
                "excerpt": "[GREENHOUSE] Senior Platform & Kubernetes SRE at Acme (AWS, Go, Linux)",
                "evidence_scope": "JOB_POST",
            },
            "job",
        ),
        (
            {
                "source_name": "hackernews",
                "platform": "hacker_news",
                "title": "[Hiring] Backend Systems Engineer (Go, PostgreSQL, AWS)",
                "excerpt": "We are hiring a Backend Systems Engineer. Apply here.",
            },
            "job",
        ),
        (
            {
                "source_name": "ashby",
                "platform": "ashby",
                "title": "Cloud Security & Infrastructure Intern (Summer 2027)",
                "excerpt": "[ASHBY] Summer 2027 Infrastructure / Kubernetes Intern at Vercel",
                "evidence_scope": "JOB_POST",
            },
            "internship",
        ),
        (
            {
                "source_name": "greenhouse",
                "platform": "greenhouse",
                "title": "DevOps & eBPF Systems Co-op",
                "excerpt": "Student Engineer co-op working on Linux, Docker, and CI/CD",
                "evidence_scope": "JOB_POST",
            },
            "internship",
        ),
    ],
)
def test_three_track_classifier_assigns_accurate_tracks(
    kwargs: dict[str, Any],
    expected_track: str,
) -> None:
    """Verify freelance, job, and internship tracks assign cleanly across channels."""
    res = classify_intent(**kwargs)
    assert res.is_rejected is False
    assert res.track == expected_track


@pytest.mark.asyncio
async def test_ingest_payload_drops_noise_before_persistence() -> None:
    """Verify ingest_payload rejects editorial recap noise before touching DB."""

    class _NoWriteSession:
        async def scalar(self, *_args: Any, **_kwargs: Any) -> Any:
            raise AssertionError("DB should not be queried for NOISE_REJECT payloads")

        def add(self, *_args: Any, **_kwargs: Any) -> None:
            raise AssertionError("DB should not be written for NOISE_REJECT payloads")

    noise_payload = RawSignalPayload(
        source_name="marketplace_imap",
        external_id="f5bot-noise-1",
        source_url="https://news.ycombinator.com/item?id=999999",
        company_name="AWS re:Invent 2026: The 10 Biggest Announcements",
        signal_type="marketplace_job_post",
        signal_category=SignalCategory.ACTIVE_SEEKER,
        evidence_scope=EvidenceScope.PUBLIC_FORUM_POST,
        raw_excerpt="[F5BOT] AWS re:Invent 2026: The 10 Biggest Announcements",
        structured_data={"platform": "f5bot_hn"},
        captured_at=datetime(2026, 12, 6, 12, 0, tzinfo=UTC),
    )
    assert classify_payload(noise_payload).track == NOISE_REJECT

    result = await ingest_payload(_NoWriteSession(), noise_payload)  # type: ignore[arg-type]
    assert result.rejected is True
    assert result.reject_reason == "editorial_or_tutorial_noise"
    assert result.opportunity_id is None
    assert result.evidence_id is None


class _FakeResult:
    def __init__(self, rows: list[Any], scalar_val: Any = None) -> None:
        self._rows = rows
        self._scalar_val = scalar_val

    def all(self) -> list[Any]:
        return self._rows

    def first(self) -> Any:
        return self._rows[0] if self._rows else None

    def scalar(self) -> Any:
        return self._scalar_val


class _FakePruningSession:
    """In-memory AsyncSession stub supporting track filtering and POST /prune-noise."""

    def __init__(
        self,
        opp_rows: list[tuple[Opportunity, Company, str | None]],
        sig_rows: list[tuple[Signal, str | None]],
        ev_rows: list[
            tuple[
                uuid.UUID | None,
                uuid.UUID | None,
                EvidenceScope,
                str,
                dict[str, Any] | None,
                str | None,
            ]
        ],
    ) -> None:
        self.opp_rows = list(opp_rows)
        self.sig_rows = list(sig_rows)
        self.ev_rows = list(ev_rows)
        self.deleted: list[Any] = []
        self.committed = False

    async def execute(self, stmt: Any) -> _FakeResult:
        sql = str(stmt)
        if "FROM outreach_messages" in sql:
            return _FakeResult([])
        if "count(evidence.id)" in sql.lower():
            counts: dict[uuid.UUID, int] = {}
            for _sig_id, comp_id, _scope, _exc, _sd, _src in self.ev_rows:
                if comp_id is not None:
                    counts[comp_id] = counts.get(comp_id, 0) + 1
            return _FakeResult(list(counts.items()))
        if "FROM evidence" in sql:
            if "evidence.evidence_scope" in sql:
                return _FakeResult(self.ev_rows)
            return _FakeResult(
                [
                    (sig_id, comp_id, "https://example.com/ev", sd, src)
                    for sig_id, comp_id, _scope, _exc, sd, src in self.ev_rows
                ]
            )
        if "FROM signals" in sql:
            return _FakeResult(self.sig_rows)
        if "FROM opportunities" in sql:
            params = stmt.compile().params
            filtered = list(self.opp_rows)
            for key, val in params.items():
                if "name" in key or "canonical_domain" in key:
                    needle = str(val).strip("%").lower()
                    filtered = [
                        r
                        for r in filtered
                        if needle in r[1].name.lower()
                        or needle in r[1].canonical_domain.lower()
                    ]
                elif "status" in key:
                    filtered = [r for r in filtered if r[0].status == val]
            return _FakeResult(filtered)
        return _FakeResult([])

    async def scalar(self, stmt: Any) -> Any:
        sql = str(stmt)
        if "count(opportunities.id)" in sql.lower():
            comp_ids = {comp.id for _o, comp, _c in self.opp_rows}
            params = stmt.compile().params
            target_id = next(iter(params.values()), None)
            return 1 if target_id in comp_ids else 0
        return 0

    async def delete(self, obj: Any) -> None:
        self.deleted.append(obj)
        if isinstance(obj, Opportunity):
            self.opp_rows = [r for r in self.opp_rows if r[0].id != obj.id]

    async def flush(self) -> None:
        return None

    async def commit(self) -> None:
        self.committed = True


@pytest.mark.asyncio
async def test_opportunities_track_filtering_combined_and_prune_noise() -> None:
    """Verify combined track+channel+company filtering and POST /opportunities/prune-noise."""
    now = datetime(2026, 12, 7, 10, 0, tzinfo=UTC)

    def _build_item(
        *,
        name: str,
        domain: str,
        opp_type: str,
        signal_reason: str | None,
        source_name: str,
        platform: str,
        excerpt: str,
        ev_scope: EvidenceScope = EvidenceScope.JOB_POST,
        sig_type: str = "open_devops_role",
        sig_cat: SignalCategory = SignalCategory.HIRING,
        sdata: dict[str, Any] | None = None,
    ) -> tuple[
        tuple[Opportunity, Company, str | None],
        tuple[Signal, str | None],
        tuple[
            uuid.UUID | None,
            uuid.UUID | None,
            EvidenceScope,
            str,
            dict[str, Any] | None,
            str | None,
        ],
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
            state=OpportunityState.ACTIVE_SEEKER,
            priority_tier=PriorityTier.A,
            total_score=90.0,
            status=OpportunityStatus.SCORED,
            opportunity_type=opp_type,
            signal_reason=signal_reason,
            created_at=now,
            updated_at=now,
        )
        sig = Signal(
            id=sig_id,
            opportunity_id=opp_id,
            company_id=comp_id,
            signal_type=sig_type,
            signal_category=sig_cat,
            detected_at=now,
        )
        merged_sdata = {"platform": platform, **(sdata or {})}
        ev = (sig_id, comp_id, ev_scope, excerpt, merged_sdata, source_name)
        return (opp, comp, None), (sig, source_name), ev

    records = [
        _build_item(
            name="Google",
            domain="google.com",
            opp_type="job",
            signal_reason="Employer Job Posting",
            source_name="greenhouse",
            platform="greenhouse",
            excerpt="[GREENHOUSE] Senior Cloud Security Engineer at Google (Kubernetes, IAM)",
        ),
        _build_item(
            name="Google",
            domain="google-intern.com",
            opp_type="internship",
            signal_reason="Employer Internship",
            source_name="greenhouse",
            platform="greenhouse",
            excerpt="[GREENHOUSE] Summer 2027 Security & Infrastructure Intern at Google (AWS, Go)",
        ),
        _build_item(
            name="Acme SaaS",
            domain="acmesaas.io",
            opp_type="freelance",
            signal_reason="Direct Contract",
            source_name="marketplace_imap",
            platform="upwork",
            excerpt="[UPWORK] Freelance AWS OIDC & Terraform consultant, budget $3000",
            sig_type="marketplace_job_post",
            sig_cat=SignalCategory.ACTIVE_DEMAND,
            ev_scope=EvidenceScope.MARKETPLACE_LISTING,
        ),
        _build_item(
            name="AWS re:Invent 2026: The 10 Biggest Announcements",
            domain="unverified:f5bot-noise-1",
            opp_type="job",
            signal_reason=None,
            source_name="marketplace_imap",
            platform="f5bot_hn",
            excerpt="[F5BOT] AWS re:Invent 2026: The 10 Biggest Announcements",
            sig_type="marketplace_job_post",
            sig_cat=SignalCategory.ACTIVE_DEMAND,
            ev_scope=EvidenceScope.PUBLIC_FORUM_POST,
        ),
        _build_item(
            name="For Hire Applicant",
            domain="unverified:reddit-forhire-1",
            opp_type="job",
            signal_reason=None,
            source_name="marketplace_imap",
            platform="f5bot_reddit",
            excerpt="[For Hire] AWS DevOps Engineer looking for work",
            sig_type="marketplace_job_post",
            sig_cat=SignalCategory.ACTIVE_DEMAND,
            ev_scope=EvidenceScope.PUBLIC_FORUM_POST,
        ),
    ]

    fake_db = _FakePruningSession(
        [r[0] for r in records],
        [r[1] for r in records],
        [r[2] for r in records],
    )

    async def _override_get_db() -> AsyncGenerator[_FakePruningSession, None]:
        yield fake_db

    app.dependency_overrides[get_db] = _override_get_db
    headers = {"X-Operator-Token": settings.OPERATOR_SECRET_KEY}
    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            # 1) Prune noise retroactively
            prune_res = await client.post("/api/v1/opportunities/prune-noise", headers=headers)
            assert prune_res.status_code == 200
            prune_body = prune_res.json()
            assert prune_body["scanned"] == 5
            assert prune_body["deleted_noise"] == 2
            assert prune_body["remaining"] == 3
            assert prune_body["track_counts"] == {
                "all": 3,
                "freelance": 1,
                "job": 1,
                "internship": 1,
            }

            # 2) Combined filter: opportunity_type=freelance + channel=upwork
            fl_res = await client.get(
                "/api/v1/opportunities?opportunity_type=freelance&channel=upwork",
                headers=headers,
            )
            assert fl_res.status_code == 200
            fl_body = fl_res.json()
            assert fl_body["total"] == 1
            assert fl_body["items"][0]["opportunity_type"] == "freelance"
            assert fl_body["items"][0]["channel"] == "upwork"
            assert fl_body["track_counts"] == {
                "all": 1,
                "freelance": 1,
                "job": 0,
                "internship": 0,
            }

            # 3) Combined filter: company=Google + channel=greenhouse + opportunity_type=internship
            intern_res = await client.get(
                "/api/v1/opportunities?company=Google&channel=greenhouse&opportunity_type=internship",
                headers=headers,
            )
            assert intern_res.status_code == 200
            intern_body = intern_res.json()
            assert intern_body["total"] == 1
            assert intern_body["items"][0]["opportunity_type"] == "internship"
            assert intern_body["items"][0]["company"]["name"] == "Google"
            # Track counts reflect Company=Google + Channel=greenhouse (1 job + 1 internship)
            assert intern_body["track_counts"] == {
                "all": 2,
                "freelance": 0,
                "job": 1,
                "internship": 1,
            }

            # 4) Invalid opportunity_type rejected with 422
            bad_res = await client.get(
                "/api/v1/opportunities?opportunity_type=invalid_track",
                headers=headers,
            )
            assert bad_res.status_code == 422
    finally:
        app.dependency_overrides.clear()
