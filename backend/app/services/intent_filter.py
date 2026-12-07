"""Strict noise-cancellation gate and 3-track (freelance/job/internship) intent classifier."""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from app.connectors.base import RawSignalPayload

NOISE_REJECT = "NOISE_REJECT"
VALID_OPPORTUNITY_TRACKS: tuple[str, ...] = ("freelance", "job", "internship")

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

SOCIAL_RSS_ALERT_SOURCES: frozenset[str] = frozenset(
    {
        "reddit",
        "f5bot",
        "f5bot_reddit",
        "f5bot_hn",
        "f5bot_lobsters",
        "hackernews",
        "hacker_news",
        "lobsters",
        "rss",
        "blogtrottr",
        "github_intel",
        "github_issues",
        "funding_intel",
        "launch_radar",
    }
)

VERIFIED_TECH_GAP_SIGNAL_TYPES: frozenset[str] = frozenset(
    {
        "github_workflow_security_gap",
        "github_actions_advisory",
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
        "github_remediation_pitr_pain",
        "github_remediation_k8s_tf_pain",
    }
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

# Editorial articles, keynote/event recaps, tutorials, newsletters, and launch announcements.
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

# Candidate/applicant self-promotion posts — checked before buyer/employer checks.
_APPLICANT_SPAM_RE = re.compile(
    r"(?:\[\s*for\s+hire\s*\]|\bfor\s+hire\b|\blooking\s+for\s+(?:an?\s+)?internship\b|"
    r"\blooking\s+for\s+(?:a\s+)?job\b|\blooking\s+for\s+work\b|"
    r"\bseeking\s+(?:an?\s+)?internship\b|\bseeking\s+(?:a\s+)?(?:job|work|role|position)\b|"
    r"\bfresher\b|\bopen\s+to\s+work\b|\bhire\s+me\b|\bavailable\s+for\s+hire\b)",
    re.IGNORECASE,
)

# Non-engineering / non-security spam roles.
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

_CORE_STACK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "AWS",
        re.compile(r"\baws\b|\bamazon\s+web\s+services\b|\baws_access_key_id\b", re.IGNORECASE),
    ),
    ("IAM", re.compile(r"\biam\b|\bassume[-_ ]?role\b|\bsts:assumerole", re.IGNORECASE)),
    ("OIDC", re.compile(r"\boidc\b|\bopenid\s+connect\b|\bid-token\b", re.IGNORECASE)),
    ("DevSecOps", re.compile(r"\bdevsecops\b|\bdevops\b|\bsecops\b|\bappsec\b", re.IGNORECASE)),
    ("Kubernetes", re.compile(r"\bkubernetes\b|\bk8s\b|\beks\b", re.IGNORECASE)),
    ("Terraform", re.compile(r"\bterraform\b|\biac\b", re.IGNORECASE)),
    ("GitHub Actions", re.compile(r"\bgithub\s+actions?\b|\b\.github/workflows\b", re.IGNORECASE)),
    ("CI/CD", re.compile(r"\bci/?cd\b|\bci-cd\b", re.IGNORECASE)),
    ("Docker", re.compile(r"\bdocker\b|\bcontainer(?:s|ization)?\b", re.IGNORECASE)),
    ("Cloud Security", re.compile(r"\bcloud\s+security\b", re.IGNORECASE)),
    ("SOC 2", re.compile(r"\bsoc\s*2\b", re.IGNORECASE)),
    ("ISO 27001", re.compile(r"\biso\s*27001\b", re.IGNORECASE)),
    ("PostgreSQL", re.compile(r"\bpostgre(?:sql|s)\b", re.IGNORECASE)),
    ("RDS", re.compile(r"\brds\b", re.IGNORECASE)),
    (
        "Disaster Recovery",
        re.compile(
            r"\bdisaster\s+recovery\b|\bpitr\b|\bpoint-in-time\s+recovery\b|\brpo/rto\b",
            re.IGNORECASE,
        ),
    ),
    ("SRE", re.compile(r"\bsre\b|\bsite\s+reliability\b", re.IGNORECASE)),
    ("Platform", re.compile(r"\bplatform\b", re.IGNORECASE)),
    ("Infrastructure", re.compile(r"\binfrastructure\b|\binfra\b", re.IGNORECASE)),
    ("Linux", re.compile(r"\blinux\b", re.IGNORECASE)),
    ("eBPF", re.compile(r"\bebpf\b", re.IGNORECASE)),
    ("Go", re.compile(r"\b(?:go|golang)\b", re.IGNORECASE)),
    ("Python", re.compile(r"\bpython\b", re.IGNORECASE)),
    ("Backend", re.compile(r"\bbackend\b|\bback-end\b", re.IGNORECASE)),
    ("Systems", re.compile(r"\bsystems\b", re.IGNORECASE)),
    ("Security", re.compile(r"\bsecurity\b|\binfosec\b", re.IGNORECASE)),
)

_BUYER_HIRING_RE = re.compile(
    r"(?:\[\s*hiring\s*\]|\bhiring\b|\blooking\s+for\s+an?\b|\bseeking\s+an?\b|"
    r"\bneed\s+an?\b|\bwe\s+are\s+hiring\b|\bwe're\s+hiring\b|\bjoin\s+our\s+team\b|"
    r"\bapply\b|\brfp\b|\bbudget\b|\baudit\b|\bfreelance[r]?\b|\bcontractor\b|"
    r"\bintern\b|\binternship\b|\bbounty\b|\bpaid\b|\bconsultant\b)",
    re.IGNORECASE,
)

_INTERNSHIP_RE = re.compile(
    r"\b(?:intern|internship|co-?op|summer\s+202[6-9]|winter\s+202[6-9]|"
    r"trainee|apprentice|student\s+engineer)\b",
    re.IGNORECASE,
)

_FREELANCE_RE = re.compile(
    r"\b(?:freelance[r]?|contractor|contract|consultant|consulting|fractional|"
    r"hourly|fixed[- ]price|budget|rfp|audit|remediation|b2b|bounty|"
    r"paid\s+(?:issue|task|bounty|help|audit))\b",
    re.IGNORECASE,
)

_JOB_ROLE_RE = re.compile(
    r"\b(?:engineer|developer|sre|devops|devsecops|security\s+engineer|"
    r"cloud\s+security|architect|platform|infrastructure|systems|lead)\b",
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
    """Return all core stack tokens matched in text."""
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


def classify_intent(
    *,
    source_name: str | None = None,
    signal_type: str | None = None,
    evidence_scope: str | None = None,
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
    full_text = "\n".join(part for part in (eff_title, eff_excerpt, eff_body, labels_text) if part)
    headline_text = "\n".join(part for part in (eff_title, eff_excerpt) if part)

    is_verified_workflow_gap = sig_type in VERIFIED_TECH_GAP_SIGNAL_TYPES or bool(
        sdata.get("findings")
    )
    is_track_b_remediation = (
        sig_type in TRACK_B_REMEDIATION_SIGNAL_TYPES
        or sdata.get("signal_track") == "track_b_remediation"
    )
    is_compliance_or_partner = src in {"crt_trust", "partner_dir"} or scope in {
        "PUBLIC_CT_LOG",
        "TRUST_CERT",
        "PARTNER_DIRECTORY",
    }

    # 1. Hard-reject GitHub bot noise & automated release notes.
    eff_author = author or str(sdata.get("author") or sdata.get("issue_author") or "")
    eff_author_type = author_type or str(sdata.get("author_type") or "")
    if _is_bot_actor(eff_author, eff_author_type, headline_text):
        return IntentClassification(
            track=NOISE_REJECT,
            is_rejected=True,
            reject_reason="bot_or_automated_release_noise",
        )

    # 2. Hard-reject candidate/applicant self-promotion posts.
    if _APPLICANT_SPAM_RE.search(full_text):
        return IntentClassification(
            track=NOISE_REJECT,
            is_rejected=True,
            reject_reason="applicant_for_hire_spam",
        )

    # 3. Hard-reject editorial articles, keynote/event recaps, tutorials, newsletters, launches.
    if not is_verified_workflow_gap and not is_compliance_or_partner:
        if _EDITORIAL_TITLE_NOISE_RE.search(eff_title):
            return IntentClassification(
                track=NOISE_REJECT,
                is_rejected=True,
                reject_reason="editorial_or_tutorial_noise",
            )
        is_social_like = (
            src in SOCIAL_RSS_ALERT_SOURCES
            or plat in SOCIAL_RSS_ALERT_SOURCES
            or chan in SOCIAL_RSS_ALERT_SOURCES
        )
        if is_social_like and _EDITORIAL_TITLE_NOISE_RE.search(eff_excerpt):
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

    # 4. Compliance & Boutique Partner fast-path (non-editorial verified triggers).
    if src == "crt_trust" or scope in {"PUBLIC_CT_LOG", "TRUST_CERT"}:
        return IntentClassification(
            track="freelance",
            is_rejected=False,
            signal_reason=str(sdata.get("signal_reason") or "Compliance Trust Center"),
            matched_stack=("SOC 2", "Cloud Security"),
            proof_angle="AWS-CICD-Security-Baseline",
        )
    if src == "partner_dir" or scope == "PARTNER_DIRECTORY":
        return IntentClassification(
            track="freelance",
            is_rejected=False,
            signal_reason=str(sdata.get("signal_reason") or "Boutique Partner"),
            matched_stack=("SOC 2", "Security"),
            proof_angle="AWS-CICD-Security-Baseline",
        )

    # 5. Verified GitHub workflow YAML findings & Track B B2B Security/Infra Remediation leads.
    matched_stack = extract_matched_stack(full_text)
    if is_verified_workflow_gap or is_track_b_remediation:
        sig_reason = str(sdata.get("signal_reason") or "").strip() or None
        proof_angle = str(sdata.get("proof_of_work_angle") or "").strip() or None
        if sig_reason is None:
            if sig_type == "github_remediation_pitr_pain" or any(
                k in full_text.lower() for k in ("pitr", "rds", "postgres", "disaster recovery")
            ):
                sig_reason = "GitHub PITR/DR Pain"
                proof_angle = proof_angle or "VaultSweep DR"
            elif sig_type == "github_remediation_k8s_tf_pain":
                sig_reason = "GitHub K8s/Terraform Hardening"
                proof_angle = proof_angle or "AWS-CICD-Security-Baseline"
            elif sig_type in {"github_remediation_oidc_pain", "static_aws_credentials"}:
                sig_reason = "GitHub OIDC/IAM Pain"
                proof_angle = proof_angle or "AWS-CICD-Security-Baseline"
            elif sig_type == "github_actions_advisory":
                sig_reason = "GitHub Actions Advisory"
                proof_angle = proof_angle or "AWS-CICD-Security-Baseline"
            else:
                sig_reason = "GitHub Workflow Security Gap"
                proof_angle = proof_angle or "AWS-CICD-Security-Baseline"

        return IntentClassification(
            track="freelance",
            is_rejected=False,
            signal_reason=sig_reason,
            matched_stack=matched_stack or ("GitHub Actions", "Security"),
            proof_angle=proof_angle,
        )

    # 6. Hard-reject non-engineering/non-security spam roles.
    role_check_text = eff_title or eff_excerpt
    if _NON_ENGINEERING_SPAM_RE.search(role_check_text) and not _JOB_ROLE_RE.search(
        role_check_text
    ):
        return IntentClassification(
            track=NOISE_REJECT,
            is_rejected=True,
            reject_reason="non_engineering_spam",
        )

    # 7. Require at least one match in our core stack.
    if not matched_stack:
        return IntentClassification(
            track=NOISE_REJECT,
            is_rejected=True,
            reject_reason="missing_core_stack_match",
        )

    # 8. For social/RSS/alert/GitHub-issue/funding sources, require explicit buyer/hiring signal.
    is_social_or_alert = (
        src in SOCIAL_RSS_ALERT_SOURCES
        or plat in SOCIAL_RSS_ALERT_SOURCES
        or chan in SOCIAL_RSS_ALERT_SOURCES
    )
    if is_social_or_alert and not _BUYER_HIRING_RE.search(full_text):
        return IntentClassification(
            track=NOISE_REJECT,
            is_rejected=True,
            reject_reason="missing_buyer_or_hiring_intent",
            matched_stack=matched_stack,
        )

    # 9. Track Assignment: internship -> freelance -> job.
    explicit_reason = str(sdata.get("signal_reason") or "").strip() or None
    is_github_source = src.startswith("github") or plat == "github" or chan == "github"

    if _INTERNSHIP_RE.search(full_text):
        default_reason = "GitHub Internship Issue" if is_github_source else "Employer Internship"
        return IntentClassification(
            track="internship",
            is_rejected=False,
            signal_reason=explicit_reason or default_reason,
            matched_stack=matched_stack,
        )

    is_freelance_platform = (
        src in FREELANCE_PLATFORMS
        or plat in FREELANCE_PLATFORMS
        or chan in FREELANCE_PLATFORMS
    )
    if is_freelance_platform or _FREELANCE_RE.search(full_text):
        if explicit_reason:
            reason = explicit_reason
        elif is_github_source:
            reason = "GitHub Bounty/Consulting Issue"
        elif is_freelance_platform:
            reason = "Direct Contract"
        else:
            reason = "B2B Consulting Lead"
        return IntentClassification(
            track="freelance",
            is_rejected=False,
            signal_reason=reason,
            matched_stack=matched_stack,
        )

    is_ats_or_board = (
        src in ATS_AND_JOB_BOARD_PLATFORMS
        or plat in ATS_AND_JOB_BOARD_PLATFORMS
        or chan in ATS_AND_JOB_BOARD_PLATFORMS
        or scope in {"JOB_POST", "PUBLIC_JOB_BOARD"}
    )
    if is_ats_or_board or _HIRING_THREAD_RE.search(full_text) or _JOB_ROLE_RE.search(full_text):
        if explicit_reason:
            reason = explicit_reason
        elif is_github_source:
            reason = "GitHub Hiring Issue"
        elif is_ats_or_board:
            reason = "Employer Job Posting"
        else:
            reason = "Hiring Thread"
        return IntentClassification(
            track="job",
            is_rejected=False,
            signal_reason=reason,
            matched_stack=matched_stack,
        )

    return IntentClassification(
        track=NOISE_REJECT,
        is_rejected=True,
        reject_reason="unclassified_non_lead",
        matched_stack=matched_stack,
    )


def classify_payload(payload: RawSignalPayload) -> IntentClassification:
    """Classify a `RawSignalPayload` before persistence."""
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
    signals: Iterable[tuple[str, str, str | None]],
    evidences: Iterable[tuple[str, str, dict[str, Any] | None, str | None]],
    channel_slug: str | None = None,
) -> IntentClassification:
    """Re-classify an existing database Opportunity from its persisted Signals & Evidence.

    Args:
        company_name: Display name of the associated Company.
        signals: Iterable of `(signal_type, signal_category, signal_source_name)`.
        evidences: Iterable of `(evidence_scope, raw_excerpt, structured_data, ev_source_name)`.
        channel_slug: Normalized channel slug if already resolved.
    """
    sig_list = list(signals)
    ev_list = list(evidences)

    # First check if ANY evidence is editorial/applicant/bot noise when there are no
    # verified workflow/partner/compliance signals keeping it valid.
    classifications: list[IntentClassification] = []

    if ev_list:
        for ev_scope, raw_excerpt, sdata_raw, ev_source_name in ev_list:
            sdata = sdata_raw or {}
            # Pair with matching/first signal type & source name if available.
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
                title=title,
                excerpt=raw_excerpt or company_name,
                body=str(sdata.get("description") or sdata.get("issue_body") or ""),
                platform=str(sdata.get("platform") or channel_slug or "") or None,
                channel=str(sdata.get("channel") or sdata.get("ats_provider") or channel_slug or "")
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
                title=company_name,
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
        # Return the first rejection reason.
        return classifications[0]

    # Prefer freelance (B2B/remediation/contract) > internship > job when multiple signals exist.
    for track_pref in ("freelance", "internship", "job"):
        for c in valid:
            if c.track == track_pref:
                return c
    return valid[0]
