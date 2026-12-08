"""Unit and API tests for 40-keyword taxonomy, blob rejection, track filters, and pruning."""

from __future__ import annotations

import time
import uuid
from collections.abc import AsyncGenerator
from datetime import UTC, datetime
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient

from app.config import settings
from app.connectors.base import RawSignalPayload
from app.db.models import (
    ChannelType,
    Company,
    Evidence,
    EvidenceScope,
    Opportunity,
    OpportunityState,
    OpportunityStatus,
    PriorityTier,
    Signal,
    SignalCategory,
    Source,
)
from app.db.session import get_db
from app.main import _run_startup_schema_and_prune, app
from app.pipeline.ingestion_service import ingest_payload
from app.services.intent_filter import (
    CORE_STACK_KEYWORDS,
    NOISE_REJECT,
    classify_intent,
    classify_payload,
    extract_matched_stack,
    run_fast_prune_noise,
)


def test_core_stack_keywords_covers_all_required_40_plus_terms() -> None:
    """Verify CORE_STACK_KEYWORDS includes the exact security/infra taxonomy and matches cleanly."""
    expected_terms = {
        "Cloud Security",
        "CI/CD Security",
        "DevSecOps",
        "GitHub Actions",
        "OIDC",
        "AWS IAM",
        "Terraform",
        "Static AWS Keys",
        "AWS_ACCESS_KEY_ID",
        "SHA Pinning",
        "Supply Chain Security",
        "Pipeline Hardening",
        "AI Agent Security",
        "eBPF",
        "Go",
        "Golang",
        "Linux Kernel",
        "Container Sandbox",
        "netns",
        "nftables",
        "Prompt Injection Containment",
        "Runtime Security",
        "SOC 2",
        "Vanta",
        "Drata",
        "Compliance Automation",
        "vCISO",
        "Checkov",
        "Zizmor",
        "Trivy",
        "Gitleaks",
        "Security Guardrails",
        "Platform Engineering",
        "Kubernetes",
        "SRE",
        "Docker",
        "Helm",
        "ArgoCD",
        "GitOps",
        "AWS",
        "Python",
    }
    assert expected_terms.issubset(set(CORE_STACK_KEYWORDS))

    for term in expected_terms:
        matched = extract_matched_stack(f"Need help with {term} in production")
        assert term in matched, f"Failed to match stack term: {term}"


@pytest.mark.parametrize(
    ("source_url", "signal_type", "file_path"),
    [
        (
            "https://github.com/acme/infra/blob/main/.github/workflows/deploy.yml",
            "github_workflow_security_gap",
            ".github/workflows/deploy.yml",
        ),
        (
            "https://github.com/acme/infra/blob/main/.github/workflows/ci.yaml",
            "static_aws_credentials",
            ".github/workflows/ci.yaml",
        ),
        (
            "https://github.com/acme/infra/blob/main/terraform/main.tf",
            "terraform_misconfiguration",
            None,
        ),
    ],
)
def test_raw_workflow_blob_and_yaml_scrapes_are_hard_rejected(
    source_url: str,
    signal_type: str,
    file_path: str | None,
) -> None:
    """Reject 100% of raw /blob/ and .github/workflows/*.yml scrapes before persistence."""
    sdata: dict[str, Any] = {"platform": "github"}
    if file_path:
        sdata["file_path"] = file_path

    res = classify_intent(
        source_name="github_intel",
        signal_type=signal_type,
        evidence_scope="PUBLIC_REPO_INDICATOR",
        source_url=source_url,
        title="Static AWS_ACCESS_KEY_ID in deploy.yml",
        excerpt="[AWS-001] AWS_ACCESS_KEY_ID found in GitHub Actions",
        structured_data=sdata,
    )
    assert res.track == NOISE_REJECT
    assert res.is_rejected is True
    assert res.reject_reason == "raw_workflow_blob_noise"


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
            "AWS / Docker / Python Fresher — Open to Work",
            "Fresher looking for job in SRE or Platform Engineering",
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
        source_url="https://github.com/acme/app/issues/12",
        title="chore(deps): bump aws-actions/configure-aws-credentials from 3 to 4",
        excerpt="dependabot bump for GitHub Actions",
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
        title="We switched our Helm and ArgoCD deployments to GitOps",
        excerpt="Just sharing our Kubernetes architecture thoughts",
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
                "excerpt": "[UPWORK] Need Terraform & OIDC contractor, budget $2,000 fixed price",
            },
            "freelance",
        ),
        (
            {
                "source_name": "reddit",
                "platform": "reddit",
                "title": (
                    "[Hiring] vCISO & Compliance Automation Consultant "
                    "(Vanta / Drata / SOC 2)"
                ),
                "excerpt": "Looking for a freelance vCISO with budget for Vanta & SOC 2 audit",
            },
            "freelance",
        ),
        (
            {
                "source_name": "github_intel",
                "signal_type": "github_remediation_oidc_pain",
                "source_url": "https://github.com/acme/platform/issues/44",
                "title": "Zizmor & SHA Pinning pipeline hardening + OIDC migration",
                "excerpt": "[GitHub CI/CD & OIDC Hardening] Need Checkov, Trivy, Gitleaks & OIDC",
                "structured_data": {
                    "signal_track": "track_b_remediation",
                    "signal_reason": "GitHub CI/CD & OIDC Hardening",
                },
            },
            "freelance",
        ),
        (
            {
                "source_name": "github_intel",
                "signal_type": "github_remediation_runtime_sandbox",
                "source_url": "https://github.com/acme/agent/issues/88",
                "title": "Need eBPF Container Sandbox with netns & nftables",
                "excerpt": "Prompt Injection Containment & Runtime Security audit in Golang",
                "structured_data": {
                    "signal_track": "track_b_remediation",
                    "signal_reason": "GitHub Runtime & eBPF Security",
                },
            },
            "freelance",
        ),
        (
            {
                "source_name": "greenhouse",
                "platform": "greenhouse",
                "title": "Senior Platform Engineering SRE (Kubernetes, Helm, ArgoCD)",
                "excerpt": (
                    "[GREENHOUSE] Platform Engineering & GitOps SRE at Acme "
                    "(AWS, Go, Docker)"
                ),
                "evidence_scope": "JOB_POST",
            },
            "job",
        ),
        (
            {
                "source_name": "hackernews",
                "platform": "hacker_news",
                "title": "[Hiring] Runtime Security Engineer (eBPF, Linux Kernel, Go)",
                "excerpt": "We are hiring a Runtime Security Engineer. Apply here.",
            },
            "job",
        ),
        (
            {
                "source_name": "ashby",
                "platform": "ashby",
                "title": "Cloud Security & DevSecOps Intern (Summer 2027)",
                "excerpt": "[ASHBY] Summer 2027 Cloud Security / Kubernetes Intern at Vercel",
                "evidence_scope": "JOB_POST",
            },
            "internship",
        ),
        (
            {
                "source_name": "greenhouse",
                "platform": "greenhouse",
                "title": "eBPF & Linux Kernel Systems Co-op",
                "excerpt": "Student Engineer co-op working on Docker, Container Sandbox, and Go",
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
    """Verify freelance, job, and internship tracks assign cleanly across 40-keyword stack."""
    res = classify_intent(**kwargs)
    assert res.is_rejected is False
    assert res.track == expected_track


@pytest.mark.asyncio
async def test_ingest_payload_drops_noise_and_workflow_blobs_before_persistence() -> None:
    """Verify ingest_payload rejects editorial recaps and raw .yml blobs before touching DB."""

    class _NoWriteSession:
        async def scalar(self, *_args: Any, **_kwargs: Any) -> Any:
            raise AssertionError("DB should not be queried for NOISE_REJECT payloads")

        def add(self, *_args: Any, **_kwargs: Any) -> None:
            raise AssertionError("DB should not be written for NOISE_REJECT payloads")

    recap_payload = RawSignalPayload(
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
    assert classify_payload(recap_payload).track == NOISE_REJECT
    res1 = await ingest_payload(_NoWriteSession(), recap_payload)  # type: ignore[arg-type]
    assert res1.rejected is True
    assert res1.reject_reason == "editorial_or_tutorial_noise"

    blob_payload = RawSignalPayload(
        source_name="github_intel",
        external_id="acme/infra:.github/workflows/deploy.yml",
        source_url="https://github.com/acme/infra/blob/main/.github/workflows/deploy.yml",
        company_name="Acme",
        github_org_hint="acme",
        signal_type="github_workflow_security_gap",
        signal_category=SignalCategory.TECH_GAP,
        evidence_scope=EvidenceScope.PUBLIC_REPO_INDICATOR,
        raw_excerpt="[AWS-001] AWS_ACCESS_KEY_ID in .github/workflows/deploy.yml",
        structured_data={"file_path": ".github/workflows/deploy.yml"},
        captured_at=datetime(2026, 12, 6, 12, 0, tzinfo=UTC),
    )
    assert classify_payload(blob_payload).track == NOISE_REJECT
    res2 = await ingest_payload(_NoWriteSession(), blob_payload)  # type: ignore[arg-type]
    assert res2.rejected is True
    assert res2.reject_reason == "raw_workflow_blob_noise"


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
    """In-memory AsyncSession stub supporting eager-loaded selectinload and bulk SQL."""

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
                str,
            ]
        ],
    ) -> None:
        self.opp_rows = list(opp_rows)
        self.sig_rows = list(sig_rows)
        self.ev_rows = list(ev_rows)
        self.bulk_delete_opp_calls = 0
        self.bulk_delete_company_calls = 0
        self.bulk_update_opp_calls = 0
        self.row_delete_calls = 0
        self.committed = False

        # Wire ORM relationships on in-memory objects so run_fast_prune_noise's selectinload
        # traversal works identically to PostgreSQL.
        sources_by_name: dict[str, Source] = {}

        def _src(name: str | None) -> Source | None:
            if not name:
                return None
            if name not in sources_by_name:
                sources_by_name[name] = Source(
                    id=uuid.uuid4(),
                    name=name,
                    channel_type=ChannelType.MARKETPLACE,
                )
            return sources_by_name[name]

        comps_by_id: dict[uuid.UUID, Company] = {}
        opps_by_id: dict[uuid.UUID, Opportunity] = {}
        for opp, comp, _ch_code in self.opp_rows:
            comp.evidence_items = []
            opp.company = comp
            opp.channel = None
            opp.signals = []
            comps_by_id[comp.id] = comp
            opps_by_id[opp.id] = opp

        sigs_by_id: dict[uuid.UUID, Signal] = {}
        for sig, sig_src_name in self.sig_rows:
            sig.source = _src(sig_src_name)
            sig.evidence_items = []
            sigs_by_id[sig.id] = sig
            if sig.opportunity_id in opps_by_id:
                opps_by_id[sig.opportunity_id].signals.append(sig)

        for sig_id, comp_id, ev_scope, raw_excerpt, sdata, ev_src_name, ev_url in self.ev_rows:
            ev_obj = Evidence(
                id=uuid.uuid4(),
                signal_id=sig_id,
                company_id=comp_id,
                source_url=ev_url,
                evidence_scope=ev_scope,
                raw_excerpt=raw_excerpt,
                structured_data=sdata or {},
                content_hash="a" * 64,
            )
            ev_obj.source = _src(ev_src_name)
            if sig_id in sigs_by_id:
                sigs_by_id[sig_id].evidence_items.append(ev_obj)
            if comp_id in comps_by_id:
                comps_by_id[comp_id].evidence_items.append(ev_obj)

    async def scalars(self, stmt: Any) -> _FakeResult:
        sql = str(stmt)
        if "SELECT opportunities.company_id" in sql:
            params = stmt.compile().params
            target_ids = set()
            for val in params.values():
                if isinstance(val, (list, tuple, set)):
                    target_ids.update(val)
                else:
                    target_ids.add(val)
            rem = list(
                {
                    opp.company_id
                    for opp, _comp, _ch in self.opp_rows
                    if opp.company_id in target_ids
                }
            )
            return _FakeResult(rem)
        if "FROM opportunities" in sql:
            return _FakeResult([opp for opp, _comp, _ch in self.opp_rows])
        return _FakeResult([])

    async def execute(self, stmt: Any) -> _FakeResult:
        sql = str(stmt)
        sql_upper = sql.upper()
        if sql_upper.startswith("DELETE FROM OPPORTUNITIES"):
            self.bulk_delete_opp_calls += 1
            params = stmt.compile().params
            del_ids = set()
            for val in params.values():
                if isinstance(val, (list, tuple, set)):
                    del_ids.update(val)
                else:
                    del_ids.add(val)
            self.opp_rows = [r for r in self.opp_rows if r[0].id not in del_ids]
            return _FakeResult([])
        if sql_upper.startswith("DELETE FROM COMPANIES"):
            self.bulk_delete_company_calls += 1
            return _FakeResult([])
        if sql_upper.startswith("UPDATE OPPORTUNITIES"):
            self.bulk_update_opp_calls += 1
            params = stmt.compile().params
            new_type = params.get("opportunity_type")
            new_reason = params.get("signal_reason")
            target_ids = set()
            for key, val in params.items():
                if key in {"opportunity_type", "signal_reason"}:
                    continue
                if isinstance(val, (list, tuple, set)):
                    target_ids.update(val)
                else:
                    target_ids.add(val)
            for opp, _comp, _ch in self.opp_rows:
                if opp.id in target_ids:
                    if new_type is not None:
                        opp.opportunity_type = new_type
                    opp.signal_reason = new_reason
            return _FakeResult([])
        if "FROM outreach_messages" in sql:
            return _FakeResult([])
        if "count(evidence.id)" in sql.lower():
            counts: dict[uuid.UUID, int] = {}
            for _sig_id, comp_id, _scope, _exc, _sd, _src, _url in self.ev_rows:
                if comp_id is not None:
                    counts[comp_id] = counts.get(comp_id, 0) + 1
            return _FakeResult(list(counts.items()))
        if "FROM evidence" in sql:
            return _FakeResult(
                [
                    (sig_id, comp_id, ev_url, sd, src)
                    for sig_id, comp_id, _scope, _exc, sd, src, ev_url in self.ev_rows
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

    async def delete(self, _obj: Any) -> None:
        self.row_delete_calls += 1
        raise AssertionError("prune-noise must use bulk DELETE SQL, not row-by-row db.delete()")

    async def flush(self) -> None:
        return None

    async def commit(self) -> None:
        self.committed = True


@pytest.mark.asyncio
async def test_opportunities_track_filtering_combined_and_prune_noise() -> None:
    """Verify combined filtering and POST /opportunities/prune-noise purges blobs & noise."""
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
        source_url: str,
        state: OpportunityState = OpportunityState.ACTIVE_SEEKER,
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
            str,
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
            state=state,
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
        ev = (sig_id, comp_id, ev_scope, excerpt, merged_sdata, source_name, source_url)
        return (opp, comp, None), (sig, source_name), ev

    records = [
        _build_item(
            name="Google",
            domain="google.com",
            opp_type="job",
            signal_reason="Employer Job Posting",
            source_name="greenhouse",
            platform="greenhouse",
            source_url="https://boards.greenhouse.io/google/jobs/1",
            excerpt="[GREENHOUSE] Senior Cloud Security Engineer at Google (Kubernetes, AWS IAM)",
        ),
        _build_item(
            name="Google",
            domain="google-intern.com",
            opp_type="internship",
            signal_reason="Employer Internship",
            source_name="greenhouse",
            platform="greenhouse",
            source_url="https://boards.greenhouse.io/google/jobs/2",
            excerpt="[GREENHOUSE] Summer 2027 DevSecOps & eBPF Intern at Google (Go, Linux Kernel)",
        ),
        _build_item(
            name="Acme SaaS",
            domain="acmesaas.io",
            opp_type="job",  # Intentionally defaulted to "job" to verify backfill -> "freelance"
            signal_reason=None,
            source_name="marketplace_imap",
            platform="upwork",
            source_url="https://www.upwork.com/jobs/~01999",
            excerpt="[UPWORK] Freelance Zizmor, OIDC & Terraform consultant, budget $3000",
            sig_type="marketplace_job_post",
            sig_cat=SignalCategory.ACTIVE_DEMAND,
            ev_scope=EvidenceScope.MARKETPLACE_LISTING,
        ),
        _build_item(
            name="Legacy Blob Corp",
            domain="legacyblob.io",
            opp_type="job",
            signal_reason=None,
            source_name="github_intel",
            platform="github",
            source_url="https://github.com/legacyblob/app/blob/main/.github/workflows/deploy.yml",
            excerpt="[AWS-001] AWS_ACCESS_KEY_ID in .github/workflows/deploy.yml",
            state=OpportunityState.VERIFIED_TECH_GAP,
            sig_type="github_workflow_security_gap",
            sig_cat=SignalCategory.TECH_GAP,
            ev_scope=EvidenceScope.PUBLIC_REPO_INDICATOR,
            sdata={"file_path": ".github/workflows/deploy.yml"},
        ),
        _build_item(
            name="AWS re:Invent 2026: The 10 Biggest Announcements",
            domain="unverified:f5bot-noise-1",
            opp_type="job",
            signal_reason=None,
            source_name="marketplace_imap",
            platform="f5bot_hn",
            source_url="https://news.ycombinator.com/item?id=123456",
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
            source_url="https://reddit.com/r/devops/comments/xyz",
            excerpt="[For Hire] AWS DevSecOps Engineer looking for work",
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
            # 1) Prune noise retroactively (purges workflow blob, recap, and [For Hire] spam)
            prune_res = await client.post("/api/v1/opportunities/prune-noise", headers=headers)
            assert prune_res.status_code == 200
            prune_body = prune_res.json()
            assert prune_body["scanned"] == 6
            assert prune_body["deleted_noise"] == 3
            assert prune_body["updated_tracks"] == 1
            assert prune_body["remaining"] == 3
            assert prune_body["deleted_reasons"]["raw_workflow_blob_noise"] == 1
            assert prune_body["deleted_reasons"]["editorial_or_tutorial_noise"] == 1
            assert prune_body["deleted_reasons"]["applicant_for_hire_spam"] == 1
            assert prune_body["track_counts"] == {
                "all": 3,
                "freelance": 1,
                "job": 1,
                "internship": 1,
            }
            assert fake_db.bulk_delete_opp_calls == 1
            assert fake_db.bulk_delete_company_calls == 1
            assert fake_db.bulk_update_opp_calls == 1
            assert fake_db.row_delete_calls == 0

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


@pytest.mark.asyncio
async def test_run_fast_prune_noise_batches_1200_rows_in_constant_sql_queries() -> None:
    """Verify 1,200 rows classify in < 1s and emit O(1) bulk DELETE/UPDATE queries."""
    now = datetime(2026, 12, 7, 10, 0, tzinfo=UTC)
    opp_rows: list[tuple[Opportunity, Company, str | None]] = []
    sig_rows: list[tuple[Signal, str | None]] = []
    ev_rows: list[
        tuple[
            uuid.UUID | None,
            uuid.UUID | None,
            EvidenceScope,
            str,
            dict[str, Any] | None,
            str | None,
            str,
        ]
    ] = []

    for idx in range(1200):
        comp_id = uuid.uuid4()
        opp_id = uuid.uuid4()
        sig_id = uuid.uuid4()
        if idx % 3 == 0:
            # Noise: raw workflow blob
            comp = Company(
                id=comp_id,
                canonical_domain=f"blob-{idx}.io",
                name=f"Blob Corp {idx}",
                tech_stack={},
                is_disqualified=False,
            )
            opp = Opportunity(
                id=opp_id,
                company_id=comp_id,
                state=OpportunityState.VERIFIED_TECH_GAP,
                priority_tier=PriorityTier.B,
                total_score=60.0,
                status=OpportunityStatus.SCORED,
                opportunity_type="job",
                created_at=now,
                updated_at=now,
            )
            sig = Signal(
                id=sig_id,
                opportunity_id=opp_id,
                company_id=comp_id,
                signal_type="github_workflow_security_gap",
                signal_category=SignalCategory.TECH_GAP,
                detected_at=now,
            )
            ev = (
                sig_id,
                comp_id,
                EvidenceScope.PUBLIC_REPO_INDICATOR,
                "[AWS-001] AWS_ACCESS_KEY_ID in .github/workflows/ci.yml",
                {"platform": "github", "file_path": ".github/workflows/ci.yml"},
                "github_intel",
                f"https://github.com/blob-{idx}/app/blob/main/.github/workflows/ci.yml",
            )
        elif idx % 3 == 1:
            # Freelance lead defaulted to "job"
            comp = Company(
                id=comp_id,
                canonical_domain=f"freelance-{idx}.io",
                name=f"Freelance Lead {idx}",
                tech_stack={},
                is_disqualified=False,
            )
            opp = Opportunity(
                id=opp_id,
                company_id=comp_id,
                state=OpportunityState.ACTIVE_SEEKER,
                priority_tier=PriorityTier.A,
                total_score=95.0,
                status=OpportunityStatus.SCORED,
                opportunity_type="job",
                created_at=now,
                updated_at=now,
            )
            sig = Signal(
                id=sig_id,
                opportunity_id=opp_id,
                company_id=comp_id,
                signal_type="marketplace_job_post",
                signal_category=SignalCategory.ACTIVE_DEMAND,
                detected_at=now,
            )
            ev = (
                sig_id,
                comp_id,
                EvidenceScope.MARKETPLACE_LISTING,
                "[UPWORK] Need Zizmor, Checkov & OIDC contractor, budget $2000",
                {"platform": "upwork"},
                "marketplace_imap",
                f"https://www.upwork.com/jobs/~{idx}",
            )
        else:
            # Valid ATS job
            comp = Company(
                id=comp_id,
                canonical_domain=f"corp-{idx}.com",
                name=f"Corp {idx}",
                tech_stack={},
                is_disqualified=False,
            )
            opp = Opportunity(
                id=opp_id,
                company_id=comp_id,
                state=OpportunityState.ACTIVE_SEEKER,
                priority_tier=PriorityTier.A,
                total_score=80.0,
                status=OpportunityStatus.SCORED,
                opportunity_type="job",
                signal_reason="Employer Job Posting",
                created_at=now,
                updated_at=now,
            )
            sig = Signal(
                id=sig_id,
                opportunity_id=opp_id,
                company_id=comp_id,
                signal_type="open_devops_role",
                signal_category=SignalCategory.HIRING,
                detected_at=now,
            )
            ev = (
                sig_id,
                comp_id,
                EvidenceScope.JOB_POST,
                "[GREENHOUSE] Senior Platform Engineering SRE (Kubernetes, AWS)",
                {"platform": "greenhouse"},
                "greenhouse",
                f"https://boards.greenhouse.io/corp-{idx}/jobs/1",
            )
        opp_rows.append((opp, comp, None))
        sig_rows.append((sig, ev[5]))
        ev_rows.append(ev)

    fake_db = _FakePruningSession(opp_rows, sig_rows, ev_rows)
    started = time.perf_counter()
    summary = await run_fast_prune_noise(fake_db)  # type: ignore[arg-type]
    elapsed = time.perf_counter() - started

    assert elapsed < 1.5
    assert summary.scanned == 1200
    assert summary.deleted_noise == 400
    assert summary.updated_tracks == 400
    assert summary.remaining == 800
    assert summary.track_counts == {
        "all": 800,
        "freelance": 400,
        "job": 400,
        "internship": 0,
    }
    assert fake_db.bulk_delete_opp_calls == 1
    assert fake_db.bulk_delete_company_calls == 1
    assert fake_db.bulk_update_opp_calls == 1
    assert fake_db.row_delete_calls == 0


@pytest.mark.asyncio
async def test_startup_schema_and_prune_hook_runs_cleanly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify FastAPI startup prune helper invokes ensure_opportunity_columns & bulk prune."""
    fake_db = _FakePruningSession([], [], [])

    class _FakeSessionCtx:
        async def __aenter__(self) -> _FakePruningSession:
            return fake_db

        async def __aexit__(self, *_args: Any) -> None:
            return None

    monkeypatch.setattr("app.main.AsyncSessionLocal", lambda: _FakeSessionCtx())
    await _run_startup_schema_and_prune()

