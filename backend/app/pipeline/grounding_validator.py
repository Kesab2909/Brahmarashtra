"""Deterministic zero-LLM grounding gate for generated outreach drafts."""

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from app.db.models import Company, Evidence, TechnicalFinding

MAX_OUTREACH_WORDS = 95

_BANNED_PHRASES: tuple[str, ...] = (
    "guaranteed soc 2",
    "guarantee soc 2",
    "guaranteed soc2",
    "guarantee soc2",
    "pass soc 2",
    "pass your soc 2",
    "guaranteed audit",
    "10x",
    "revolutionary",
    "100% secure",
    "100% compliant",
    "zero risk",
)

_FABRICATED_CASE_STUDY_RE = re.compile(
    r"\b(?:\d+\s*\+?\s*(?:clients|companies|startups|customers)\s+"
    r"(?:helped|hardened|secured|trusted)|case\s+study)\b",
    re.IGNORECASE,
)

_FUNDING_CLAIM_RE = re.compile(
    r"\b(?:series\s+[a-f]|seed\s+round|pre-seed\s+round)\b",
    re.IGNORECASE,
)

_WORKFLOW_FILE_RE = re.compile(
    r"(?:\.github/workflows/[a-z0-9_.\-]+\.ya?ml\b|\b[a-z0-9_.\-]+\.(?:ya?ml|tfvars?)\b)",
    re.IGNORECASE,
)

_GITHUB_URL_REPO_RE = re.compile(
    r"github\.com/([a-z0-9_.\-]+/[a-z0-9_.\-]+)",
    re.IGNORECASE,
)

_TRUST_SUBDOMAIN_RE = re.compile(
    r"\b(?:trust|security|status)\.[a-z0-9.\-]+\.[a-z]{2,}\b",
    re.IGNORECASE,
)

_ADVISORY_ID_RE = re.compile(
    r"\b(?:GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|CVE-\d{4}-\d{4,})\b",
    re.IGNORECASE,
)


class OutreachDraftLike(Protocol):
    """Minimal protocol satisfied by outreach draft DTOs and ORM rows."""

    subject_line: str | None
    body_text: str
    grounded_evidence_ids: list[str]


@dataclass(frozen=True, slots=True)
class GroundingResult:
    """Result of deterministic outreach verification."""

    passed: bool
    failure_reasons: list[str]


def _build_evidence_corpus(
    company: Company,
    evidence_rows: Sequence[Evidence],
    technical_findings: Sequence[TechnicalFinding],
) -> str:
    """Assemble lowercased ground-truth corpus from persisted DB records."""
    chunks: list[str] = [
        company.name or "",
        company.canonical_domain or "",
        company.github_org or "",
        company.linkedin_slug or "",
        company.funding_stage or "",
        json.dumps(company.tech_stack or {}),
    ]
    for ev in evidence_rows:
        if ev.company_id != company.id:
            continue
        chunks.append(ev.source_url or "")
        chunks.append(ev.raw_excerpt or "")
        chunks.append(json.dumps(ev.structured_data or {}))

    for finding in technical_findings:
        if finding.company_id != company.id:
            continue
        chunks.append(finding.repo_name or "")
        chunks.append(finding.file_path or "")
        chunks.append(finding.remediation_summary or "")

    return "\n".join(chunks).lower()


def validate_outreach_draft(
    draft: OutreachDraftLike,
    company: Company,
    evidence_rows: Sequence[Evidence],
    technical_findings: Sequence[TechnicalFinding],
) -> GroundingResult:
    """Deterministically verify word count, banned hype, evidence IDs, and citations."""
    reasons: list[str] = []
    body = (draft.body_text or "").strip()
    subject = (draft.subject_line or "").strip()
    full_text = f"{subject}\n{body}".strip()
    lowered_full = full_text.lower()

    if not body:
        reasons.append("empty_body_text")

    word_count = len(body.split())
    if word_count > MAX_OUTREACH_WORDS:
        reasons.append(f"word_count_exceeded:{word_count}>{MAX_OUTREACH_WORDS}")

    for phrase in _BANNED_PHRASES:
        if phrase in lowered_full:
            reasons.append(f"banned_phrase:{phrase}")

    if _FABRICATED_CASE_STUDY_RE.search(full_text):
        reasons.append("banned_fabricated_case_study_or_client_count")

    valid_ids = {str(ev.id) for ev in evidence_rows if ev.company_id == company.id}
    cited_ids = [str(eid).strip() for eid in (draft.grounded_evidence_ids or [])]
    if not cited_ids:
        reasons.append("missing_grounded_evidence_ids")
    else:
        for eid in cited_ids:
            if eid not in valid_ids:
                reasons.append(f"unverified_evidence_id:{eid}")

    corpus = _build_evidence_corpus(company, evidence_rows, technical_findings)

    for funding_match in _FUNDING_CLAIM_RE.finditer(full_text):
        claim = funding_match.group(0).lower()
        if claim not in corpus:
            reasons.append(f"unverified_funding_claim:{funding_match.group(0)}")

    for wf_match in _WORKFLOW_FILE_RE.finditer(full_text):
        filename = wf_match.group(0).lower()
        if filename not in corpus:
            reasons.append(f"unverified_workflow_or_file:{wf_match.group(0)}")

    for repo_match in _GITHUB_URL_REPO_RE.finditer(full_text):
        repo_slug = repo_match.group(1).rstrip(".,);:").lower()
        if repo_slug not in corpus:
            reasons.append(f"unverified_repo:{repo_slug}")

    if company.github_org:
        org_repo_re = re.compile(
            rf"\b({re.escape(company.github_org)}/[a-z0-9_.\-]+)\b",
            re.IGNORECASE,
        )
        for org_repo_match in org_repo_re.finditer(full_text):
            repo_slug = org_repo_match.group(1).rstrip(".,);:").lower()
            if repo_slug not in corpus:
                reasons.append(f"unverified_repo:{repo_slug}")

    for trust_match in _TRUST_SUBDOMAIN_RE.finditer(full_text):
        subdomain = trust_match.group(0).lower()
        if subdomain not in corpus:
            reasons.append(f"unverified_trust_subdomain:{subdomain}")

    for adv_match in _ADVISORY_ID_RE.finditer(full_text):
        adv_id = adv_match.group(0).lower()
        if adv_id not in corpus:
            reasons.append(f"unverified_advisory_id:{adv_match.group(0)}")

    return GroundingResult(passed=len(reasons) == 0, failure_reasons=reasons)
