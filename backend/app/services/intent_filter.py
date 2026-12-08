"""Strict 40-keyword stack taxonomy, noise-cancellation gate, and 3-track classifier."""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterable, Sequence
from contextlib import suppress
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

    from app.connectors.base import RawSignalPayload

NOISE_REJECT = "NOISE_REJECT"
VALID_OPPORTUNITY_TRACKS: tuple[str, ...] = ("freelance", "job", "internship")

CORE_STACK_KEYWORDS: tuple[str, ...] = (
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
)

FREELANCE_PLATFORMS: frozenset[str] = frozenset(
    {
        "upwork",
        "fiverr",
        "contra",
        "codeur",
        "freelance_de",
        "freelance_nl",
        "addlance",
        "peopleperhour",
        "bark",
        "kolabtree",
        "freelancer",
    }
)

ATS_AND_JOB_BOARD_PLATFORMS: frozenset[str] = frozenset(
    {
        "greenhouse",
        "ashby",
        "lever",
        "linkedin",
        "wellfound",
        "remotive",
        "weworkremotely",
        "workatastartup",
        "infojobs",
        "foorilla",
        "remoterocketship",
        "himalayas",
        "remoteok",
        "workingnomads",
        "devo_zone",
        "startup_jobs",
        "jobsforge",
        "hiring_ats",
        "hn_algolia",
    }
)

VERIFIED_BOARD_PLATFORMS: frozenset[str] = (
    FREELANCE_PLATFORMS | ATS_AND_JOB_BOARD_PLATFORMS
)

LEGACY_WORKFLOW_SCRAPE_SIGNAL_TYPES: frozenset[str] = frozenset(
    {
        "github_workflow_security_gap",
        "static_aws_credentials",
        "unpinned_action",
        "pull_request_target_exposure",
        "permissions_write_all",
        "oidc_misconfiguration",
        "missing_iac_scanner",
        "terraform_misconfiguration",
        "credential_persistence",
    }
)

TRACK_B_REMEDIATION_SIGNAL_TYPES: frozenset[str] = frozenset(
    {
        "github_remediation_oidc_pain",
        "github_remediation_cicd_hardening",
        "github_remediation_compliance_pain",
        "github_remediation_runtime_sandbox",
        "github_remediation_pitr_pain",
        "github_remediation_k8s_tf_pain",
    }
)

INTENT_COMMUNITY_SIGNAL_TYPES: frozenset[str] = frozenset(
    {
        "qa_error_pain",
        "cloud_qa_troubleshooting",
        "security_review_intent",
        "producthunt_b2b_launch",
        "trust_center_soc2_in_progress",
        "recent_funding_cloud_trigger",
        "vciso_contractor_role",
    }
)

_RAW_WORKFLOW_BLOB_RE = re.compile(
    r"(?:/blob/|\.github/workflows/[^/\s]+\.ya?ml(?:\b|$|\?)|\.github/workflows/)",
    re.IGNORECASE,
)

_GITHUB_ISSUE_OR_DISC_URL_RE = re.compile(
    r"github\.com/[^/]+/[^/]+/(?:issues|discussions)/\d+",
    re.IGNORECASE,
)

_BOT_AUTHORS: frozenset[str] = frozenset(
    {
        "dependabot",
        "dependabot[bot]",
        "renovate",
        "renovate[bot]",
        "github-actions",
        "github-actions[bot]",
        "pre-commit-ci",
        "pre-commit-ci[bot]",
        "release-please",
        "release-please[bot]",
        "allcontributors",
        "allcontributors[bot]",
        "codecov",
        "codecov[bot]",
        "stale",
        "stale[bot]",
    }
)

_BOT_TEXT_RE = re.compile(
    r"(?:\b(?:dependabot|renovate)\[bot\]|\bautomated\s+release\b|"
    r"^(?:chore|build)\(deps(?:-dev)?\)\s*:|\bbump\s+\S+\s+from\s+v?\d|"
    r"\brelease\s+notes\s+for\s+v?\d)",
    re.IGNORECASE,
)

_EDITORIAL_TITLE_NOISE_RE = re.compile(
    r"(?:\bbiggest\s+announcements?\b|\bkeynote\b|\brecap\b|\bhow\s+to\b|"
    r"\bguide\b|\btutorial\b|\breleased\b|\bannounces\b|\bupvote\b|\bdownvote\b|"
    r"\bread\s+more\b|\bblog\b|\bnewsletter\b|\bwebinar\b|\bpodcast\b|"
    r"\bre:invent\b.*\bannouncements?\b)",
    re.IGNORECASE,
)

_EDITORIAL_BODY_STRICT_RE = re.compile(
    r"(?:\bbiggest\s+announcements?\b|\bkeynote\b|\brecap\b|\bhow\s+to\b|"
    r"\btutorial\b|\bupvote\b|\bdownvote\b|\bread\s+more\b|\bblog\b|"
    r"\bstep-by-step\s+guide\b|\bcomplete\s+guide\b|\bguide\s+to\b|\bnewsletter\b)",
    re.IGNORECASE,
)

_APPLICANT_SPAM_RE = re.compile(
    r"(?:\[\s*for\s+hire\s*\]|\bfor\s+hire\b|\blooking\s+for\s+(?:an?\s+)?internship\b|"
    r"\blooking\s+for\s+(?:a\s+)?job\b|\blooking\s+for\s+work\b|"
    r"\bseeking\s+(?:an?\s+)?internship\b|\bseeking\s+(?:a\s+)?(?:job|work|role|position)\b|"
    r"\bfresher\b|\bopen\s+to\s+work\b|\bhire\s+me\b|\bavailable\s+for\s+hire\b)",
    re.IGNORECASE,
)

_NON_ENGINEERING_SPAM_RE = re.compile(
    r"\b(?:account\s+executive|sales\s+representative|sales\s+development|"
    r"business\s+development|sdr|bdr|human\s+resources|hr\s+manager|"
    r"technical\s+recruiter|talent\s+acquisition|people\s+operations|"
    r"marketing\s+manager|growth\s+marketer|digital\s+marketing|seo\s+specialist|"
    r"content\s+writer|copywriter|social\s+media\s+manager|"
    r"customer\s+support|customer\s+service|helpdesk|accountant|bookkeeper|"
    r"payroll\s+specialist|graphic\s+designer|video\s+editor|virtual\s+assistant|"
    r"data\s+entry)\b",
    re.IGNORECASE,
)


def _compile_stack_pattern(keyword: str) -> re.Pattern[str]:
    """Compile case-insensitive boundary/phrase regex for a CORE_STACK_KEYWORDS entry."""
    if keyword == "SOC 2":
        return re.compile(r"\bsoc\s*2\b", re.IGNORECASE)
    if keyword == "GitHub Actions":
        return re.compile(r"\bgithub\s+actions?\b", re.IGNORECASE)
    if keyword == "CI/CD Security":
        return re.compile(r"\bci/?cd\s+security\b", re.IGNORECASE)
    if keyword == "SHA Pinning":
        return re.compile(r"\bsha[- ]pinning\b", re.IGNORECASE)
    if keyword == "ArgoCD":
        return re.compile(r"\bargo\s*cd\b", re.IGNORECASE)
    if keyword == "Container Sandbox":
        return re.compile(r"\bcontainer\s+sandbox(?:ing|es)?\b", re.IGNORECASE)
    return re.compile(rf"\b{re.escape(keyword)}\b", re.IGNORECASE)


_CORE_STACK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (kw, _compile_stack_pattern(kw)) for kw in CORE_STACK_KEYWORDS
)

_BUYER_HIRING_RE = re.compile(
    r"(?:\[\s*hiring\s*\]|\bhiring\b|\blooking\s+for\s+an?\b|\bseeking\s+an?\b|"
    r"\bneed\s+an?\b|\bwe\s+are\s+hiring\b|\bwe're\s+hiring\b|\bjoin\s+our\s+team\b|"
    r"\bapply\b|\brfp\b|\bbudget\b|\baudit\b|\bfreelance[r]?\b|\bcontractor\b|"
    r"\bintern\b|\binternship\b|\bbounty\b|\bpaid\b|\bconsultant\b|\bvciso\b)",
    re.IGNORECASE,
)

_TRACK_B_REMEDIATION_INTENT_RE = re.compile(
    r"(?:\bremediation\b|\bhardening\b|\bmigrat\w*\b|\brotate\b|\bcontain\w*\b|"
    r"\bsandbox\w*\b|\bneed\b|\baudit\b|\bbounty\b|\bpaid\b|\bvciso\b)",
    re.IGNORECASE,
)

_INTERNSHIP_RE = re.compile(
    r"\b(?:intern|internship|co-?op|summer\s+202[6-9]|winter\s+202[6-9]|"
    r"trainee|apprentice|student\s+engineer)\b",
    re.IGNORECASE,
)

_FREELANCE_CONTRACT_RE = re.compile(
    r"\b(?:freelance[r]?|contractor|contract|consultant|consulting|fractional|"
    r"hourly|fixed[- ]price|budget|rfp|audit|remediation|b2b|bounty|"
    r"paid\s+(?:issue|task|bounty|help|audit)|vciso)\b",
    re.IGNORECASE,
)

_FREELANCE_DOMAIN_FOCUS_RE = re.compile(
    r"\b(?:vanta|drata|compliance\s+automation|zizmor|checkov|trivy|gitleaks|"
    r"sha[- ]pinning|oidc|static\s+aws\s+keys|aws_access_key_id|"
    r"prompt\s+injection\s+containment|container\s+sandbox\w*|pipeline\s+hardening)\b",
    re.IGNORECASE,
)

_JOB_ROLE_RE = re.compile(
    r"\b(?:engineer|developer|sre|devops|devsecops|security\s+engineer|"
    r"cloud\s+security|architect|platform\s+engineering?|systems|lead)\b",
    re.IGNORECASE,
)

_HIRING_THREAD_RE = re.compile(
    r"(?:\[\s*hiring\s*\]|\bwe\s+are\s+hiring\b|\bwe're\s+hiring\b|"
    r"\bjoin\s+our\s+team\b|\bhiring\b)",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class IntentClassification:
    """Result of noise-cancellation and 3-track intent classification."""

    track: str
    is_rejected: bool
    reject_reason: str | None = None
    signal_reason: str | None = None
    matched_stack: tuple[str, ...] = ()
    proof_angle: str | None = None


def extract_matched_stack(text: str) -> tuple[str, ...]:
    """Return all CORE_STACK_KEYWORDS matched in text."""
    if not text:
        return ()
    return tuple(label for label, pattern in _CORE_STACK_PATTERNS if pattern.search(text))


def _is_bot_actor(author: str | None, author_type: str | None, text: str) -> bool:
    if author_type and author_type.strip().lower() == "bot":
        return True
    if author:
        lowered = author.strip().lower()
        if lowered in _BOT_AUTHORS or lowered.endswith(("[bot]", "-bot", "_bot")):
            return True
    return bool(_BOT_TEXT_RE.search(text))


def _normalize_src(value: str | None) -> str:
    return (value or "").strip().lower().replace("-", "_")


def _is_raw_workflow_blob_signal(
    *,
    source_url: str | None,
    sig_type: str,
    sdata: dict[str, Any],
    excerpt: str,
) -> bool:
    """Return True if item points to a raw /blob/ or .github/workflows/*.yml file scrape."""
    url = (source_url or "").strip()
    if url and _RAW_WORKFLOW_BLOB_RE.search(url):
        return True

    file_path = str(sdata.get("file_path") or sdata.get("file") or "").strip()
    if file_path and (
        ".github/workflows" in file_path.lower()
        or file_path.lower().endswith((".yml", ".yaml"))
    ):
        return True

    is_issue_or_disc = bool(url and _GITHUB_ISSUE_OR_DISC_URL_RE.search(url))
    if sig_type in LEGACY_WORKFLOW_SCRAPE_SIGNAL_TYPES and not is_issue_or_disc:
        return True

    if (
        not is_issue_or_disc
        and _RAW_WORKFLOW_BLOB_RE.search(excerpt)
        and sig_type in LEGACY_WORKFLOW_SCRAPE_SIGNAL_TYPES
    ):
        return True

    return False


def classify_intent(
    *,
    source_name: str | None = None,
    signal_type: str | None = None,
    evidence_scope: str | None = None,
    source_url: str | None = None,
    title: str = "",
    excerpt: str = "",
    body: str = "",
    platform: str | None = None,
    channel: str | None = None,
    author: str | None = None,
    author_type: str | None = None,
    labels: Sequence[str] = (),
    structured_data: dict[str, Any] | None = None,
) -> IntentClassification:
    """Classify an incoming or persisted opportunity signal into track or NOISE_REJECT."""
    sdata = structured_data or {}
    src = _normalize_src(source_name)
    plat = _normalize_src(platform or str(sdata.get("platform") or ""))
    chan = _normalize_src(channel or str(sdata.get("channel") or ""))
    sig_type = _normalize_src(signal_type)
    scope = (evidence_scope or "").strip().upper()
    eff_url = (source_url or str(sdata.get("job_url") or sdata.get("issue_url") or "")).strip()

    eff_title = (
        title
        or str(sdata.get("job_title") or sdata.get("issue_title") or sdata.get("title") or "")
    ).strip()
    eff_body = (
        body
        or str(sdata.get("description") or sdata.get("issue_body") or sdata.get("body") or "")
    ).strip()
    eff_excerpt = excerpt.strip()
    labels_text = " ".join(str(lbl) for lbl in labels if lbl)
    full_text = "\n".join(
        part for part in (eff_title, eff_excerpt, eff_body, labels_text) if part
    )
    headline_text = "\n".join(part for part in (eff_title, eff_excerpt) if part)

    # 1. Hard-reject raw /blob/ or .github/workflows/*.yml scrapes & legacy workflow findings.
    if _is_raw_workflow_blob_signal(
        source_url=eff_url,
        sig_type=sig_type,
        sdata=sdata,
        excerpt=eff_excerpt,
    ):
        return IntentClassification(
            track=NOISE_REJECT,
            is_rejected=True,
            reject_reason="raw_workflow_blob_noise",
        )

    # 2. Hard-reject GitHub bot noise & automated release notes.
    eff_author = author or str(sdata.get("author") or sdata.get("issue_author") or "")
    eff_author_type = author_type or str(sdata.get("author_type") or "")
    if _is_bot_actor(eff_author, eff_author_type, headline_text):
        return IntentClassification(
            track=NOISE_REJECT,
            is_rejected=True,
            reject_reason="bot_or_automated_release_noise",
        )

    # 3. Hard-reject candidate/applicant self-promotion posts.
    if _APPLICANT_SPAM_RE.search(full_text):
        return IntentClassification(
            track=NOISE_REJECT,
            is_rejected=True,
            reject_reason="applicant_for_hire_spam",
        )

    # 4. Hard-reject editorial articles, keynote recaps, tutorials, newsletters, launches.
    is_verified_board = (
        src in VERIFIED_BOARD_PLATFORMS
        or plat in VERIFIED_BOARD_PLATFORMS
        or chan in VERIFIED_BOARD_PLATFORMS
    )
    if _EDITORIAL_TITLE_NOISE_RE.search(eff_title):
        return IntentClassification(
            track=NOISE_REJECT,
            is_rejected=True,
            reject_reason="editorial_or_tutorial_noise",
        )
    if not is_verified_board and _EDITORIAL_TITLE_NOISE_RE.search(eff_excerpt):
        return IntentClassification(
            track=NOISE_REJECT,
            is_rejected=True,
            reject_reason="editorial_or_tutorial_noise",
        )
    if _EDITORIAL_BODY_STRICT_RE.search(eff_excerpt):
        return IntentClassification(
            track=NOISE_REJECT,
            is_rejected=True,
            reject_reason="editorial_or_tutorial_noise",
        )

    # 5. Hard-reject non-engineering/non-security spam roles.
    role_check_text = eff_title or eff_excerpt
    if _NON_ENGINEERING_SPAM_RE.search(role_check_text) and not _JOB_ROLE_RE.search(
        role_check_text
    ):
        return IntentClassification(
            track=NOISE_REJECT,
            is_rejected=True,
            reject_reason="non_engineering_spam",
        )

    # 6. Require at least one exact match from CORE_STACK_KEYWORDS.
    matched_stack = extract_matched_stack(full_text)
    if not matched_stack:
        return IntentClassification(
            track=NOISE_REJECT,
            is_rejected=True,
            reject_reason="missing_core_stack_match",
        )

    # 7. Require verified ATS/job/freelance board OR explicit buyer/employer hiring intent.
    is_github_issue_or_disc = bool(eff_url and _GITHUB_ISSUE_OR_DISC_URL_RE.search(eff_url)) or (
        src.startswith("github")
        and (
            sdata.get("signal_track") in {"track_a_hiring", "track_b_remediation"}
            or sig_type in TRACK_B_REMEDIATION_SIGNAL_TYPES
        )
    )
    is_track_b_issue = is_github_issue_or_disc and (
        sig_type in TRACK_B_REMEDIATION_SIGNAL_TYPES
        or sdata.get("signal_track") == "track_b_remediation"
    )

    has_buyer_intent = bool(_BUYER_HIRING_RE.search(full_text))
    is_intent_community = sig_type in INTENT_COMMUNITY_SIGNAL_TYPES
    if not is_verified_board and not is_intent_community:
        if is_track_b_issue:
            if not (has_buyer_intent or _TRACK_B_REMEDIATION_INTENT_RE.search(full_text)):
                return IntentClassification(
                    track=NOISE_REJECT,
                    is_rejected=True,
                    reject_reason="missing_buyer_or_hiring_intent",
                    matched_stack=matched_stack,
                )
        elif not has_buyer_intent:
            return IntentClassification(
                track=NOISE_REJECT,
                is_rejected=True,
                reject_reason="missing_buyer_or_hiring_intent",
                matched_stack=matched_stack,
            )

    # 8. Accurate 3-Track Classification: internship -> freelance -> job.
    explicit_reason = str(sdata.get("signal_reason") or "").strip() or None
    proof_angle = str(sdata.get("proof_of_work_angle") or "").strip() or None
    is_github_source = src.startswith("github") or plat == "github" or chan == "github"

    if _INTERNSHIP_RE.search(full_text):
        default_reason = "GitHub Internship Issue" if is_github_source else "Employer Internship"
        return IntentClassification(
            track="internship",
            is_rejected=False,
            signal_reason=explicit_reason or default_reason,
            matched_stack=matched_stack,
            proof_angle=proof_angle,
        )

    is_freelance_platform = (
        src in FREELANCE_PLATFORMS
        or plat in FREELANCE_PLATFORMS
        or chan in FREELANCE_PLATFORMS
    )
    is_ats_or_job_board = (
        src in ATS_AND_JOB_BOARD_PLATFORMS
        or plat in ATS_AND_JOB_BOARD_PLATFORMS
        or chan in ATS_AND_JOB_BOARD_PLATFORMS
        or scope in {"JOB_POST", "PUBLIC_JOB_BOARD"}
    )

    is_freelance_lead = (
        is_freelance_platform
        or bool(_FREELANCE_CONTRACT_RE.search(full_text))
        or is_track_b_issue
        or is_intent_community
        or (
            not is_ats_or_job_board
            and bool(_FREELANCE_DOMAIN_FOCUS_RE.search(full_text))
        )
    )
    if is_freelance_lead:
        if explicit_reason:
            reason = explicit_reason
        elif is_github_source:
            reason = "GitHub Remediation / Bounty Issue"
        elif is_freelance_platform:
            reason = "Direct Contract"
        elif _FREELANCE_DOMAIN_FOCUS_RE.search(full_text):
            reason = "Compliance / CI/CD Hardening Lead"
        else:
            reason = "B2B Consulting Lead"
        return IntentClassification(
            track="freelance",
            is_rejected=False,
            signal_reason=reason,
            matched_stack=matched_stack,
            proof_angle=proof_angle,
        )

    if is_ats_or_job_board or _HIRING_THREAD_RE.search(full_text) or _JOB_ROLE_RE.search(
        full_text
    ):
        if explicit_reason:
            reason = explicit_reason
        elif is_github_source:
            reason = "GitHub Hiring Issue"
        elif is_ats_or_job_board:
            reason = "Employer Job Posting"
        else:
            reason = "Hiring Thread"
        return IntentClassification(
            track="job",
            is_rejected=False,
            signal_reason=reason,
            matched_stack=matched_stack,
            proof_angle=proof_angle,
        )

    return IntentClassification(
        track=NOISE_REJECT,
        is_rejected=True,
        reject_reason="unclassified_non_lead",
        matched_stack=matched_stack,
    )


def classify_payload(payload: RawSignalPayload) -> IntentClassification:
    """Classify a `RawSignalPayload` before database persistence."""
    sdata = payload.structured_data or {}
    labels_raw = sdata.get("labels") or ()
    labels = [
        str(lbl.get("name") if isinstance(lbl, dict) else lbl)
        for lbl in labels_raw
        if lbl
    ]
    return classify_intent(
        source_name=payload.source_name,
        signal_type=payload.signal_type,
        evidence_scope=payload.evidence_scope.value,
        source_url=str(payload.source_url),
        title=str(sdata.get("job_title") or sdata.get("issue_title") or sdata.get("title") or ""),
        excerpt=payload.raw_excerpt,
        body=str(sdata.get("description") or sdata.get("issue_body") or sdata.get("body") or ""),
        platform=str(sdata.get("platform") or "") or None,
        channel=str(sdata.get("channel") or sdata.get("ats_provider") or "") or None,
        author=str(sdata.get("author") or sdata.get("issue_author") or "") or None,
        author_type=str(sdata.get("author_type") or "") or None,
        labels=labels,
        structured_data=sdata,
    )


def classify_existing_opportunity(
    *,
    company_name: str,
    opportunity_state: str | None = None,
    signals: Iterable[tuple[str, str, str | None]],
    evidences: Iterable[tuple[str, str, dict[str, Any] | None, str | None, str | None]],
    channel_slug: str | None = None,
) -> IntentClassification:
    """Re-classify an existing database Opportunity from its persisted Signals & Evidence.

    Args:
        company_name: Display name of the associated Company.
        opportunity_state: OpportunityState string (e.g. ``VERIFIED_TECH_GAP``).
        signals: Iterable of `(signal_type, signal_category, signal_source_name)`.
        evidences: Iterable of
            `(evidence_scope, raw_excerpt, structured_data, ev_source_name, source_url)`.
        channel_slug: Normalized channel slug if already resolved.
    """
    sig_list = list(signals)
    ev_list = list(evidences)

    classifications: list[IntentClassification] = []

    if ev_list:
        for ev_scope, raw_excerpt, sdata_raw, ev_source_name, ev_url in ev_list:
            sdata = sdata_raw or {}
            sig_type = sig_list[0][0] if sig_list else None
            src_name = ev_source_name or (sig_list[0][2] if sig_list else None) or channel_slug
            labels_raw = sdata.get("labels") or ()
            labels = [
                str(lbl.get("name") if isinstance(lbl, dict) else lbl)
                for lbl in labels_raw
                if lbl
            ]
            title = str(
                sdata.get("job_title")
                or sdata.get("issue_title")
                or sdata.get("title")
                or ""
            )
            res = classify_intent(
                source_name=src_name,
                signal_type=sig_type,
                evidence_scope=ev_scope,
                source_url=ev_url,
                title=title,
                excerpt=raw_excerpt or company_name,
                body=str(sdata.get("description") or sdata.get("issue_body") or ""),
                platform=str(sdata.get("platform") or channel_slug or "") or None,
                channel=str(
                    sdata.get("channel") or sdata.get("ats_provider") or channel_slug or ""
                )
                or None,
                author=str(sdata.get("author") or sdata.get("issue_author") or "") or None,
                author_type=str(sdata.get("author_type") or "") or None,
                labels=labels,
                structured_data=sdata,
            )
            classifications.append(res)
    elif sig_list:
        for sig_type, sig_cat, sig_src in sig_list:
            res = classify_intent(
                source_name=sig_src or channel_slug,
                signal_type=sig_type,
                evidence_scope=None,
                title="",
                excerpt=f"{company_name} {sig_type} {sig_cat}",
                platform=channel_slug,
                channel=channel_slug,
            )
            classifications.append(res)
    else:
        return IntentClassification(
            track=NOISE_REJECT,
            is_rejected=True,
            reject_reason="empty_opportunity_without_evidence",
        )

    valid = [c for c in classifications if not c.is_rejected]
    if not valid:
        return classifications[0]

    # Legacy VERIFIED_TECH_GAP rows with no valid non-blob signals are also purged.
    if opportunity_state == "VERIFIED_TECH_GAP" and not any(
        "/issues/" in (ev[4] or "").lower() or "/discussions/" in (ev[4] or "").lower()
        for ev in ev_list
    ) and not any(
        _normalize_src(sig[2] or channel_slug) in VERIFIED_BOARD_PLATFORMS
        for sig in sig_list
    ):
        return IntentClassification(
            track=NOISE_REJECT,
            is_rejected=True,
            reject_reason="legacy_verified_tech_gap_noise",
        )

    # Prefer freelance (B2B/remediation/contract) > internship > job when multiple signals exist.
    for track_pref in ("freelance", "internship", "job"):
        for c in valid:
            if c.track == track_pref:
                return c
    return valid[0]


_BULK_CHUNK_SIZE = 5000


@dataclass(frozen=True, slots=True)
class PruneNoiseSummary:
    """Result summary from fast batched SQL noise pruning and track backfill."""

    scanned: int
    deleted_noise: int
    updated_tracks: int
    remaining: int
    track_counts: dict[str, int]
    deleted_reasons: dict[str, int]


def _chunks(items: Sequence[uuid.UUID], size: int = _BULK_CHUNK_SIZE) -> Iterable[list[uuid.UUID]]:
    for start in range(0, len(items), size):
        yield list(items[start : start + size])


async def ensure_opportunity_columns(db: AsyncSession) -> None:
    """Safely ensure opportunity_type and signal_reason columns exist on PostgreSQL."""
    from sqlalchemy import text

    bind = getattr(db, "bind", None)
    if bind is None and hasattr(db, "get_bind"):
        with suppress(Exception):
            bind = db.get_bind()
    dialect_name = getattr(getattr(bind, "dialect", None), "name", None)
    if dialect_name != "postgresql":
        return

    existing_cols = set(
        (
            await db.scalars(
                text(
                    "SELECT column_name FROM information_schema.columns "
                    "WHERE table_schema = 'public' AND table_name = 'opportunities' "
                    "AND column_name IN ('opportunity_type', 'signal_reason')"
                )
            )
        ).all()
    )
    if {"opportunity_type", "signal_reason"}.issubset(existing_cols):
        return

    await db.execute(
        text(
            "ALTER TABLE opportunities "
            "ADD COLUMN IF NOT EXISTS opportunity_type VARCHAR(32) NOT NULL DEFAULT 'job'"
        )
    )
    await db.execute(
        text(
            "ALTER TABLE opportunities "
            "ADD COLUMN IF NOT EXISTS signal_reason VARCHAR(128)"
        )
    )
    await db.execute(
        text(
            "CREATE INDEX IF NOT EXISTS ix_opportunities_opportunity_type "
            "ON opportunities (opportunity_type)"
        )
    )
    await db.commit()


async def run_fast_prune_noise(db: AsyncSession) -> PruneNoiseSummary:
    """Eager-load opportunities, classify in memory, and apply bulk DELETE/UPDATE SQL."""
    from sqlalchemy import delete, select, update
    from sqlalchemy.orm import selectinload

    from app.db.models import Company, Evidence, Opportunity, Signal
    from app.services.channel_resolver import SignalEvidenceMeta, derive_opportunity_channel

    await ensure_opportunity_columns(db)

    opps = list(
        (
            await db.scalars(
                select(Opportunity).options(
                    selectinload(Opportunity.company)
                    .selectinload(Company.evidence_items)
                    .selectinload(Evidence.source),
                    selectinload(Opportunity.channel),
                    selectinload(Opportunity.signals).selectinload(Signal.source),
                    selectinload(Opportunity.signals)
                    .selectinload(Signal.evidence_items)
                    .selectinload(Evidence.source),
                )
            )
        ).all()
    )

    delete_opp_ids: list[uuid.UUID] = []
    deleted_reasons: dict[str, int] = {}
    affected_company_ids: set[uuid.UUID] = set()
    surviving_company_ids: set[uuid.UUID] = set()
    updates_by_key: dict[tuple[str, str | None], list[uuid.UUID]] = {}
    updated_tracks = 0
    track_counts: dict[str, int] = {
        "all": 0,
        "freelance": 0,
        "job": 0,
        "internship": 0,
    }

    for opp in opps:
        company = opp.company
        if company is None:
            delete_opp_ids.append(opp.id)
            deleted_reasons["missing_company"] = deleted_reasons.get("missing_company", 0) + 1
            continue

        opp_signals = list(opp.signals or [])
        sig_ids_seen: set[uuid.UUID] = set()
        sig_meta: list[SignalEvidenceMeta] = []
        opp_sigs_tuples: list[tuple[str, str, str | None]] = []
        opp_evs_tuples: list[tuple[str, str, dict[str, Any] | None, str | None, str | None]] = []

        for sig in opp_signals:
            sig_ids_seen.add(sig.id)
            sig_src = sig.source.name if sig.source is not None else None
            sig_cat_val = (
                sig.signal_category.value
                if hasattr(sig.signal_category, "value")
                else str(sig.signal_category)
            )
            opp_sigs_tuples.append((sig.signal_type, sig_cat_val, sig_src))

            linked_evs = list(sig.evidence_items or [])
            if linked_evs:
                for ev in linked_evs:
                    ev_src = ev.source.name if ev.source is not None else None
                    scope_val = (
                        ev.evidence_scope.value
                        if hasattr(ev.evidence_scope, "value")
                        else str(ev.evidence_scope)
                    )
                    opp_evs_tuples.append(
                        (scope_val, ev.raw_excerpt or "", ev.structured_data, ev_src, ev.source_url)
                    )
                    sig_meta.append(
                        SignalEvidenceMeta(
                            signal_type=sig.signal_type,
                            detected_at=sig.detected_at,
                            signal_source_name=sig_src,
                            evidence_source_name=ev_src,
                            source_url=ev.source_url,
                            structured_data=ev.structured_data,
                        )
                    )
            else:
                sig_meta.append(
                    SignalEvidenceMeta(
                        signal_type=sig.signal_type,
                        detected_at=sig.detected_at,
                        signal_source_name=sig_src,
                        evidence_source_name=None,
                        source_url=None,
                        structured_data=None,
                    )
                )

        extra_meta: list[SignalEvidenceMeta] = []
        company_evs = list(company.evidence_items or [])
        for ev in company_evs:
            if ev.signal_id in sig_ids_seen:
                continue
            ev_src = ev.source.name if ev.source is not None else None
            extra_meta.append(
                SignalEvidenceMeta(
                    signal_type=None,
                    detected_at=None,
                    signal_source_name=None,
                    evidence_source_name=ev_src,
                    source_url=ev.source_url,
                    structured_data=ev.structured_data,
                )
            )
            if not opp_evs_tuples:
                scope_val = (
                    ev.evidence_scope.value
                    if hasattr(ev.evidence_scope, "value")
                    else str(ev.evidence_scope)
                )
                opp_evs_tuples.append(
                    (scope_val, ev.raw_excerpt or "", ev.structured_data, ev_src, ev.source_url)
                )

        channel_code = opp.channel.code if opp.channel is not None else None
        ch_slug, _ch_label = derive_opportunity_channel(
            signals_meta=sig_meta,
            extra_evidence_meta=extra_meta,
            canonical_domain=company.canonical_domain,
            tech_stack=company.tech_stack,
            state=opp.state,
            fit_score=opp.fit_score,
            tech_score=opp.tech_score,
            channel_code=channel_code,
        )
        opp_state_val = opp.state.value if hasattr(opp.state, "value") else str(opp.state)
        intent = classify_existing_opportunity(
            company_name=company.name,
            opportunity_state=opp_state_val,
            signals=opp_sigs_tuples,
            evidences=opp_evs_tuples,
            channel_slug=ch_slug,
        )

        if intent.is_rejected:
            reason = intent.reject_reason or "noise_reject"
            deleted_reasons[reason] = deleted_reasons.get(reason, 0) + 1
            delete_opp_ids.append(opp.id)
            affected_company_ids.add(company.id)
        else:
            surviving_company_ids.add(company.id)
            track_counts["all"] += 1
            track_counts[intent.track] = track_counts.get(intent.track, 0) + 1

            curr_track = getattr(opp, "opportunity_type", None)
            curr_reason = getattr(opp, "signal_reason", None)
            target_reason = intent.signal_reason or curr_reason
            if curr_track != intent.track or curr_reason != target_reason:
                updated_tracks += 1
                updates_by_key.setdefault((intent.track, target_reason), []).append(opp.id)

    if delete_opp_ids:
        for chunk in _chunks(delete_opp_ids):
            await db.execute(delete(Opportunity).where(Opportunity.id.in_(chunk)))

        orphan_candidates = list(affected_company_ids - surviving_company_ids)
        if orphan_candidates:
            remaining_cids: set[uuid.UUID] = set()
            for chunk in _chunks(orphan_candidates):
                rem = (
                    await db.scalars(
                        select(Opportunity.company_id)
                        .where(Opportunity.company_id.in_(chunk))
                        .distinct()
                    )
                ).all()
                remaining_cids.update(rem)
            to_delete_cids = [cid for cid in orphan_candidates if cid not in remaining_cids]
            for chunk in _chunks(to_delete_cids):
                await db.execute(delete(Company).where(Company.id.in_(chunk)))

    for (track, reason), opp_id_list in updates_by_key.items():
        for chunk in _chunks(opp_id_list):
            await db.execute(
                update(Opportunity)
                .where(Opportunity.id.in_(chunk))
                .values(opportunity_type=track, signal_reason=reason)
            )

    if delete_opp_ids or updates_by_key:
        await db.commit()

    return PruneNoiseSummary(
        scanned=len(opps),
        deleted_noise=len(delete_opp_ids),
        updated_tracks=updated_tracks,
        remaining=track_counts["all"],
        track_counts=track_counts,
        deleted_reasons=deleted_reasons,
    )
