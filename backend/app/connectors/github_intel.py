"""GitHub Technical Intelligence connector for public workflow gaps and advisories."""

import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from app.config import settings
from app.connectors.base import BaseConnector, RawSignalPayload
from app.connectors.github_advisories import (
    correlate_advisories_with_workflow as _correlate_advisories_with_workflow,
)
from app.connectors.github_advisories import (
    extract_workflow_action_refs,
    fetch_actions_advisories,
)
from app.db.models import EvidenceScope, SignalCategory
from app.pipeline.normalizer import (
    is_aggregator_domain,
    normalize_domain,
    normalize_github_org,
)
from app.pipeline.yaml_analyzer import analyze_workflow_yaml
from app.services.intent_filter import classify_intent, classify_payload

GITHUB_API_BASE = "https://api.github.com"
_USER_AGENT = "ProjectBrahmastra-EngineA/0.1 (passive-github-intel)"

DEFAULT_WORKFLOW_QUERIES: tuple[str, ...] = (
    'path:.github/workflows "aws-actions/configure-aws-credentials" "aws-access-key-id"',
    'path:.github/workflows "pull_request_target" "actions/checkout"',
    'path:.github/workflows "permissions: write-all"',
    'path:.github/workflows "terraform apply"',
)

DEFAULT_TRACK_A_ISSUE_QUERIES: tuple[tuple[str, str], ...] = (
    (
        "hiring_freelance",
        'is:issue is:open ("hiring" OR "freelance" OR "contractor" OR "consultant" '
        'OR "bounty" OR "paid" OR "audit" OR "vCISO") '
        '("GitHub Actions" OR "OIDC" OR "Terraform" OR "Kubernetes" OR "eBPF" '
        'OR "DevSecOps" OR "Zizmor" OR "Checkov" OR "Trivy" OR "SOC 2")',
    ),
    (
        "internship",
        'is:issue is:open ("internship" OR "intern" OR "summer 2027" OR "co-op") '
        '("Cloud Security" OR "Kubernetes" OR "eBPF" OR "DevSecOps" '
        'OR "Platform Engineering" OR "Linux Kernel")',
    ),
)

DEFAULT_TRACK_B_REMEDIATION_QUERIES: tuple[tuple[str, str, str, str, str], ...] = (
    (
        "cicd_hardening",
        'is:open ("Zizmor" OR "Checkov" OR "Trivy" OR "Gitleaks" OR "SHA Pinning" '
        'OR "OIDC" OR "AWS_ACCESS_KEY_ID" OR "Static AWS Keys") '
        '("GitHub Actions" OR "AWS IAM" OR "CI/CD Security" OR "Pipeline Hardening")',
        "github_remediation_oidc_pain",
        "GitHub CI/CD & OIDC Hardening",
        "AWS-CICD-Security-Baseline",
    ),
    (
        "compliance_vciso",
        'is:open ("SOC 2" OR "Vanta" OR "Drata" OR "Compliance Automation" OR "vCISO") '
        '("AWS" OR "Cloud Security" OR "Terraform" OR "GitHub Actions" OR "audit")',
        "github_remediation_compliance_pain",
        "GitHub Compliance / SOC 2 Pain",
        "AWS-CICD-Security-Baseline",
    ),
    (
        "runtime_ebpf",
        'is:open ("eBPF" OR "Linux Kernel" OR "Container Sandbox" OR "netns" '
        'OR "nftables" OR "Prompt Injection Containment" OR "AI Agent Security" '
        'OR "Runtime Security") ("Go" OR "Golang" OR "Kubernetes" OR "Docker" OR "Security")',
        "github_remediation_runtime_sandbox",
        "GitHub Runtime & eBPF Security",
        "AgentSandbox Runtime",
    ),
    (
        "k8s_gitops_tf",
        'is:open ("Kubernetes" OR "Helm" OR "ArgoCD" OR "GitOps" OR "Terraform" '
        'OR "Platform Engineering") ("hardening" OR "remediation" OR "audit" '
        'OR "least privilege" OR "drift")',
        "github_remediation_k8s_tf_pain",
        "GitHub K8s/GitOps Hardening",
        "AWS-CICD-Security-Baseline",
    ),
)

DEFAULT_GRAPHQL_ISSUE_BATCHES: tuple[tuple[str, str], ...] = (
    (
        "cicd_supply_chain",
        'is:issue is:open ("hiring" OR "freelance" OR "bounty" OR "audit" '
        'OR "remediation" OR "hardening") ("OIDC" OR "GitHub Actions" OR "Zizmor" '
        'OR "Checkov" OR "Trivy" OR "Gitleaks" OR "SHA Pinning")',
    ),
    (
        "compliance_automation",
        'is:issue is:open ("hiring" OR "freelance" OR "consultant" OR "vCISO" '
        'OR "audit" OR "remediation") ("SOC 2" OR "Vanta" OR "Drata" OR "Sprinto")',
    ),
    (
        "runtime_ebpf_sandbox",
        'is:issue is:open ("hiring" OR "bounty" OR "freelance" OR "remediation" '
        'OR "hardening" OR "intern") ("eBPF" OR "Linux Kernel" OR "Container Sandbox" '
        'OR "netns" OR "nftables" OR "Prompt Injection Containment")',
    ),
    (
        "cloud_infra_lang",
        'is:issue is:open ("hiring" OR "freelance" OR "contractor" OR "bounty" '
        'OR "audit" OR "internship") ("Kubernetes" OR "Terraform" OR "AWS IAM") '
        '("Go" OR "Python")',
    ),
)

_TRACK_B_PAIN_PATTERNS: dict[str, tuple[tuple[str, re.Pattern[str]], ...]] = {
    "cicd_hardening": (
        (
            "AWS_ACCESS_KEY_ID",
            re.compile(r"\bAWS_ACCESS_KEY_ID\b|static\s+aws\s+keys?", re.IGNORECASE),
        ),
        ("OIDC", re.compile(r"\boidc\b|\bopenid\s+connect\b", re.IGNORECASE)),
        ("Zizmor", re.compile(r"\bzizmor\b", re.IGNORECASE)),
        ("Checkov", re.compile(r"\bcheckov\b", re.IGNORECASE)),
        ("Trivy", re.compile(r"\btrivy\b", re.IGNORECASE)),
        ("Gitleaks", re.compile(r"\bgitleaks\b", re.IGNORECASE)),
        ("SHA Pinning", re.compile(r"\bsha[- ]pinning\b", re.IGNORECASE)),
        (
            "Pipeline Hardening",
            re.compile(
                r"\bpipeline\s+hardening\b|\bci/?cd\s+security\b|\bsupply\s+chain\s+security\b",
                re.IGNORECASE,
            ),
        ),
        ("GitHub Actions", re.compile(r"\bgithub\s+actions?\b", re.IGNORECASE)),
        ("AWS IAM", re.compile(r"\baws\s+iam\b|\biam\b", re.IGNORECASE)),
    ),
    "compliance_vciso": (
        ("SOC 2", re.compile(r"\bsoc\s*2\b", re.IGNORECASE)),
        ("Vanta", re.compile(r"\bvanta\b", re.IGNORECASE)),
        ("Drata", re.compile(r"\bdrata\b", re.IGNORECASE)),
        ("Compliance Automation", re.compile(r"\bcompliance\s+automation\b", re.IGNORECASE)),
        ("vCISO", re.compile(r"\bvciso\b", re.IGNORECASE)),
        ("Security Guardrails", re.compile(r"\bsecurity\s+guardrails\b", re.IGNORECASE)),
    ),
    "runtime_ebpf": (
        ("eBPF", re.compile(r"\bebpf\b", re.IGNORECASE)),
        ("Linux Kernel", re.compile(r"\blinux\s+kernel\b", re.IGNORECASE)),
        ("Container Sandbox", re.compile(r"\bcontainer\s+sandbox(?:ing|es)?\b", re.IGNORECASE)),
        ("netns", re.compile(r"\bnetns\b", re.IGNORECASE)),
        ("nftables", re.compile(r"\bnftables\b", re.IGNORECASE)),
        (
            "Prompt Injection Containment",
            re.compile(r"\bprompt\s+injection\s+containment\b", re.IGNORECASE),
        ),
        ("AI Agent Security", re.compile(r"\bai\s+agent\s+security\b", re.IGNORECASE)),
        ("Runtime Security", re.compile(r"\bruntime\s+security\b", re.IGNORECASE)),
    ),
    "k8s_gitops_tf": (
        ("Kubernetes", re.compile(r"\bkubernetes\b", re.IGNORECASE)),
        ("Helm", re.compile(r"\bhelm\b", re.IGNORECASE)),
        ("ArgoCD", re.compile(r"\bargo\s*cd\b", re.IGNORECASE)),
        ("GitOps", re.compile(r"\bgitops\b", re.IGNORECASE)),
        ("Terraform", re.compile(r"\bterraform\b", re.IGNORECASE)),
        ("Platform Engineering", re.compile(r"\bplatform\s+engineering\b", re.IGNORECASE)),
    ),
}

_TRACK_B_MIN_STARS = 15
_TRACK_B_RECENT_ORG_COMMIT_DAYS = 14
_GENERIC_FEATURE_REQ_RE = re.compile(
    r"^(?:feat(?:ure)?|docs?|chore|style|refactor)\s*:",
    re.IGNORECASE,
)

_LOCATION_PATTERNS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "CA",
        (
            r"\bcanada\b",
            r"\btoronto\b",
            r"\bvancouver\b",
            r"\bmontreal\b",
            r"\bottawa\b",
            r"\bcalgary\b",
            r"\bwaterloo\b",
        ),
    ),
    (
        "AU",
        (
            r"\baustralia\b",
            r"\bsydney\b",
            r"\bmelbourne\b",
            r"\bbrisbane\b",
            r"\bperth\b",
        ),
    ),
    (
        "GB",
        (
            r"\bunited kingdom\b",
            r"\bgreat britain\b",
            r"\bengland\b",
            r"\bscotland\b",
            r"\blondon\b",
            r"\bmanchester\b",
            r"\bedinburgh\b",
            r"\buk\b",
            r"\bgb\b",
        ),
    ),
    ("DE", (r"\bgermany\b", r"\bdeutschland\b", r"\bberlin\b", r"\bmunich\b", r"\bhamburg\b")),
    ("FR", (r"\bfrance\b", r"\bparis\b", r"\blyon\b")),
    ("NL", (r"\bnetherlands\b", r"\bamsterdam\b", r"\brotterdam\b")),
    ("SE", (r"\bsweden\b", r"\bstockholm\b", r"\bgothenburg\b")),
    ("IE", (r"\bireland\b", r"\bdublin\b", r"\bcork\b")),
    ("EU", (r"\beurope\b", r"\beu\b")),
    (
        "US",
        (
            r"\bunited states\b",
            r"\busa\b",
            r"\bu\.s\.a?\b",
            r"\bsan francisco\b",
            r"\bnew york\b",
            r"\bnyc\b",
            r"\baustin\b",
            r"\bseattle\b",
            r"\bboston\b",
            r"\bchicago\b",
            r"\blos angeles\b",
            r"\bdenver\b",
            r"\bcalifornia\b",
            r"\btexas\b",
            r",\s*(?:ca|ny|tx|wa|ma|il|co|fl|ga|us)\b",
            r"\bus\b",
        ),
    ),
)


def infer_country_code(location: Any) -> str | None:
    """Infer 2-letter target ICP country code from a free-text GitHub location."""
    if not isinstance(location, str) or not location.strip():
        return None
    normalized = location.strip().lower()
    for code, patterns in _LOCATION_PATTERNS:
        for pattern in patterns:
            if re.search(pattern, normalized):
                return code
    return None


def _parse_gh_timestamp(raw: Any) -> datetime | None:
    """Parse GitHub ISO-8601 timestamp into timezone-aware UTC datetime."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _is_active_commercial_repo(repo_meta: dict[str, Any], now: datetime) -> bool:
    """Filter out forks, archived repos, and stale repos (>180 days without commits)."""
    if repo_meta.get("fork") is True:
        return False
    if repo_meta.get("archived") is True:
        return False
    pushed_at = _parse_gh_timestamp(repo_meta.get("pushed_at"))
    if pushed_at is None:
        return False
    return pushed_at >= (now - timedelta(days=180))


_EXCLUDED_DOC_OR_HOBBY_HOSTS: tuple[str, ...] = (
    "github.io",
    "readthedocs.io",
)


def _is_excluded_doc_or_hobby_host(host_or_domain: str) -> bool:
    """Return True if host/domain is a documentation or static pages hobby host."""
    cleaned = host_or_domain.strip().lower().strip(".")
    return any(
        cleaned == suffix or cleaned.endswith(f".{suffix}")
        for suffix in _EXCLUDED_DOC_OR_HOBBY_HOSTS
    )


def _is_workflow_yaml_path(file_path: str) -> bool:
    """Return True only for YAML workflow files inside a .github/workflows/ directory."""
    normalized = file_path.strip().replace("\\", "/").lower()
    return (
        (normalized.startswith(".github/workflows/") or "/.github/workflows/" in normalized)
        and normalized.endswith((".yml", ".yaml"))
    )


def _normalize_commercial_domain(raw_url: Any) -> str | None:
    """Normalize blog/homepage URL into a root domain, discarding aggregator & doc hosts."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        return None
    raw_stripped = raw_url.strip().lower()
    raw_host = raw_stripped.split("://")[-1].split("/", 1)[0].split(":", 1)[0]
    if raw_host and _is_excluded_doc_or_hobby_host(raw_host):
        return None
    domain = normalize_domain(raw_url)
    if (
        domain is None
        or is_aggregator_domain(domain)
        or _is_excluded_doc_or_hobby_host(domain)
    ):
        return None
    return domain


_MAX_ICP_PUBLIC_REPOS = 120
_NON_ICP_KEYWORD_RE = re.compile(
    r"(?:\b(?:coach\w*|tutorial\w*|course\w*|bootcamp\w*|universit\w*|institute\w*|"
    r"foundation\w*|academ\w*|govt)\b|\.gov(?:/|$|\b)|\.edu(?:/|$|\b)|\.ac\.)",
    re.IGNORECASE,
)


def _is_non_icp_profile(owner_profile: dict[str, Any]) -> bool:
    """Return True if enterprise scale (>120 public repos) or edu/non-profit/gov."""
    public_repos = owner_profile.get("public_repos")
    if isinstance(public_repos, int) and public_repos > _MAX_ICP_PUBLIC_REPOS:
        return True

    text_parts = [
        str(owner_profile.get("name") or ""),
        str(owner_profile.get("bio") or ""),
        str(owner_profile.get("description") or ""),
        str(owner_profile.get("blog") or ""),
    ]
    combined = " ".join(part for part in text_parts if part.strip())
    return bool(combined and _NON_ICP_KEYWORD_RE.search(combined))


def _is_commercial_owner(owner_profile: dict[str, Any] | None, repo_meta: dict[str, Any]) -> bool:
    """Reject personal/student Users, >120-repo enterprises, and edu/non-profit/gov orgs."""
    if owner_profile is None:
        repo_owner_type = (repo_meta.get("owner") or {}).get("type")
        if repo_owner_type == "User":
            return _normalize_commercial_domain(repo_meta.get("homepage")) is not None
        return True

    if _is_non_icp_profile(owner_profile):
        return False

    owner_type = owner_profile.get("type")
    if owner_type == "Organization":
        return True
    if owner_type == "User":
        has_org = bool(str(owner_profile.get("company") or "").strip())
        has_commercial_blog = _normalize_commercial_domain(owner_profile.get("blog")) is not None
        return has_org or has_commercial_blog
    return True


def _infer_member_role(bio: Any, company_field: Any) -> tuple[str, str]:
    """Infer structured (role_title, persona_type) from a GitHub user bio."""
    text = f"{bio or ''} {company_field or ''}".lower()
    if "cto" in text or "chief technology" in text:
        return "CTO", "CTO"
    if "co-founder" in text or "cofounder" in text or "founder" in text or "ceo" in text:
        return "Founder", "FOUNDER"
    if "vp eng" in text or "vice president" in text or "head of eng" in text:
        return "VP Engineering", "VP_ENG"
    if any(kw in text for kw in ("devops", "platform", "sre", "infra", "security")):
        return "Infrastructure Lead", "INFRA_LEAD"
    return "Engineering / Founder", "FOUNDER"


def _extract_contact_from_user_profile(user_data: dict[str, Any]) -> dict[str, Any] | None:
    """Build an ingestion contact dict when public email, twitter, or blog/LinkedIn exist."""
    login = str(user_data.get("login") or "").strip()
    if not login:
        return None

    email_raw = user_data.get("email")
    email = str(email_raw).strip() if isinstance(email_raw, str) and "@" in email_raw else None

    twitter_raw = user_data.get("twitter_username")
    twitter = (
        str(twitter_raw).strip().lstrip("@")
        if isinstance(twitter_raw, str) and twitter_raw.strip()
        else None
    )

    blog_raw = str(user_data.get("blog") or "").strip() or None
    linkedin_url: str | None = None
    if blog_raw and "linkedin.com/" in blog_raw.lower():
        linkedin_url = (
            blog_raw if blog_raw.startswith(("http://", "https://")) else f"https://{blog_raw}"
        )

    if email is None and twitter is None and blog_raw is None:
        return None

    role_title, persona_type = _infer_member_role(user_data.get("bio"), user_data.get("company"))
    full_name = str(user_data.get("name") or "").strip() or login
    return {
        "full_name": full_name,
        "role_title": role_title,
        "persona_type": persona_type,
        "github_username": login,
        "email": email,
        "linkedin_url": linkedin_url,
        "blog_url": blog_raw,
        "twitter_username": twitter,
    }


def _is_qualified_track_b_repo(
    repo_meta: dict[str, Any],
    owner_profile: dict[str, Any] | None,
    now: datetime,
) -> bool:
    """Require non-fork, non-archived commercial repo with >=15 stars or org commit <14d."""
    if repo_meta.get("fork") is True or repo_meta.get("archived") is True:
        return False
    if not _is_commercial_owner(owner_profile, repo_meta):
        return False

    stars = int(repo_meta.get("stargazers_count") or 0)
    owner_type = (
        (owner_profile or {}).get("type")
        or (repo_meta.get("owner") or {}).get("type")
        or ""
    )
    pushed_at = _parse_gh_timestamp(repo_meta.get("pushed_at"))
    recent_org_commits = (
        owner_type == "Organization"
        and pushed_at is not None
        and pushed_at >= (now - timedelta(days=_TRACK_B_RECENT_ORG_COMMIT_DAYS))
    )
    return stars >= _TRACK_B_MIN_STARS or recent_org_commits


def _extract_track_b_pain_signals(text: str, category: str) -> list[str]:
    """Return exact matched remediation pain keywords for a Track B category."""
    patterns = _TRACK_B_PAIN_PATTERNS.get(category, ())
    return [label for label, pat in patterns if pat.search(text)]


def _extract_repo_full_name_from_issue(item: dict[str, Any]) -> str:
    """Extract `owner/repo` from GitHub search/issues payload."""
    repo_obj = item.get("repository")
    if isinstance(repo_obj, dict) and repo_obj.get("full_name"):
        return str(repo_obj["full_name"]).strip()
    repo_url = str(item.get("repository_url") or "").strip()
    if "/repos/" in repo_url:
        return repo_url.split("/repos/", 1)[-1].strip("/")
    html_url = str(item.get("html_url") or "").strip()
    match = re.search(r"github\.com/([^/]+/[^/]+)/", html_url)
    return match.group(1) if match else ""


@dataclass
class _TokenBucket:
    """Rate-limit state for a single GitHub PAT."""

    token: str
    core_remaining: int | None = 5000
    core_reset_at: float = 0.0
    search_remaining: int | None = 30
    search_reset_at: float = 0.0
    has_explicit_reset: bool = False
    disabled: bool = False

    def is_available(self, now: float, *, is_search: bool = False) -> bool:
        if self.disabled:
            return False
        remaining = self.search_remaining if is_search else self.core_remaining
        reset_at = self.search_reset_at if is_search else self.core_reset_at
        if remaining is not None and remaining <= 0 and now < reset_at:
            return False
        return True


class GitHubTokenPool:
    """Round-robin GitHub PAT pool tracking x-ratelimit-remaining and x-ratelimit-reset."""

    def __init__(self, tokens: Sequence[str] | None = None) -> None:
        cleaned: list[str] = []
        seen: set[str] = set()
        for raw in tokens or ():
            tok = (raw or "").strip()
            if tok and tok not in seen:
                seen.add(tok)
                cleaned.append(tok)
        self._buckets: list[_TokenBucket] = [_TokenBucket(token=t) for t in cleaned]
        self._cursor: int = 0

    @classmethod
    def from_config(
        cls,
        *,
        token: str | None = None,
        tokens: Sequence[str] | str | None = None,
    ) -> "GitHubTokenPool":
        if tokens is not None:
            raw_list = tokens.split(",") if isinstance(tokens, str) else list(tokens)
            return cls(raw_list)
        if token is not None:
            return cls(token.split(","))
        env_tokens = (getattr(settings, "GITHUB_TOKENS", "") or "").strip()
        if env_tokens:
            return cls(env_tokens.split(","))
        env_single = (getattr(settings, "GITHUB_TOKEN", "") or "").strip()
        return cls([env_single] if env_single else [])

    @property
    def tokens(self) -> list[str]:
        return [b.token for b in self._buckets]

    @property
    def has_tokens(self) -> bool:
        return bool(self._buckets)

    @property
    def primary_token(self) -> str:
        return self._buckets[0].token if self._buckets else ""

    def has_available(self, *, is_search: bool = False, now: float | None = None) -> bool:
        ts = time.time() if now is None else now
        return any(b.is_available(ts, is_search=is_search) for b in self._buckets)

    def refresh_transient_limits(self) -> None:
        """Reset tokens that hit a 403/429 without an explicit x-ratelimit-reset header."""
        for bucket in self._buckets:
            if not bucket.has_explicit_reset and not bucket.disabled:
                bucket.core_remaining = 5000
                bucket.search_remaining = 30

    def next_token(self, *, is_search: bool = False, now: float | None = None) -> str | None:
        if not self._buckets:
            return None
        ts = time.time() if now is None else now
        total = len(self._buckets)
        for offset in range(total):
            idx = (self._cursor + offset) % total
            bucket = self._buckets[idx]
            if bucket.is_available(ts, is_search=is_search):
                self._cursor = (idx + 1) % total
                return bucket.token
        return None

    def record_response(
        self,
        token: str | None,
        headers: Mapping[str, str],
        status_code: int,
        *,
        is_search: bool = False,
        now: float | None = None,
    ) -> None:
        if not token:
            return
        bucket = next((b for b in self._buckets if b.token == token), None)
        if bucket is None:
            return
        ts = time.time() if now is None else now
        if status_code == 401:
            bucket.disabled = True
            return

        lower_headers = {str(k).lower(): str(v) for k, v in headers.items()}
        rem_raw = lower_headers.get("x-ratelimit-remaining")
        reset_raw = lower_headers.get("x-ratelimit-reset")
        remaining: int | None = None
        if rem_raw is not None:
            try:
                remaining = int(rem_raw)
            except ValueError:
                remaining = None
        reset_at = ts + 60.0
        has_explicit_reset = False
        if reset_raw is not None:
            try:
                reset_at = float(reset_raw)
                has_explicit_reset = True
            except ValueError:
                pass

        if status_code in {403, 429} and remaining is None:
            remaining = 0

        if is_search:
            if remaining is not None:
                bucket.search_remaining = remaining
                bucket.search_reset_at = reset_at
                bucket.has_explicit_reset = has_explicit_reset
        else:
            if remaining is not None:
                bucket.core_remaining = remaining
                bucket.core_reset_at = reset_at
                bucket.has_explicit_reset = has_explicit_reset


class GitHubIntelConnector(BaseConnector):
    """Multi-signal GitHub Discovery Engine (Workflows, Hiring/Bounty Issues, B2B Pain)."""

    source_name = "github_intel"
    _run_rotation: int = 0

    def __init__(
        self,
        token: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 20.0,
        max_results_per_query: int = 10,
        include_advisories: bool = True,
        queries: tuple[str, ...] | None = None,
        enable_lead_intel: bool = True,
        tokens: Sequence[str] | str | None = None,
        proxy_url: str | None = None,
    ) -> None:
        self._token_pool = GitHubTokenPool.from_config(token=token, tokens=tokens)
        self._proxy_url = (
            (getattr(settings, "MARKETPLACE_PROXY_URL", "") or "").strip()
            if proxy_url is None
            else proxy_url.strip()
        )
        self._transport = transport
        self._timeout = timeout
        self._max_results_per_query = max_results_per_query
        self._include_advisories = include_advisories
        self._queries = queries
        self._enable_lead_intel = enable_lead_intel
        self._etag_cache: dict[str, tuple[str, Any]] = {}
        self._last_cursor_at: datetime | None = None

    @property
    def _token(self) -> str:
        return self._token_pool.primary_token

    @_token.setter
    def _token(self, value: str) -> None:
        self._token_pool = GitHubTokenPool([value] if value else [])

    def _build_headers(
        self,
        etag: str | None = None,
        token: str | None = None,
    ) -> dict[str, str]:
        headers = {
            "User-Agent": _USER_AGENT,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        chosen_token = self._token_pool.primary_token if token is None else token
        if chosen_token:
            headers["Authorization"] = f"Bearer {chosen_token}"
        if etag:
            headers["If-None-Match"] = etag
        return headers

    async def _request_with_rotation(
        self,
        client: httpx.AsyncClient,
        method: str,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        etag: str | None = None,
        is_search: bool = False,
    ) -> tuple[httpx.Response | None, bool]:
        """Execute an HTTP request rotating across available PATs on 403/429."""
        attempts = max(1, len(self._token_pool.tokens))
        last_resp: httpx.Response | None = None
        for _ in range(attempts):
            token = self._token_pool.next_token(is_search=is_search)
            if token is None and self._token_pool.has_tokens:
                return last_resp, True
            headers = self._build_headers(etag=etag, token=token or "")
            if method == "POST":
                resp = await client.post(url, json=json_body, headers=headers)
            else:
                resp = await client.get(url, params=params, headers=headers)
            last_resp = resp
            self._token_pool.record_response(
                token, resp.headers, resp.status_code, is_search=is_search
            )
            if resp.status_code in {401, 403, 429} and self._token_pool.has_available(
                is_search=is_search
            ):
                continue
            rate_limited = resp.status_code in {401, 403, 429} or (
                resp.headers.get("X-RateLimit-Remaining") == "0"
                and not self._token_pool.has_available(is_search=is_search)
            )
            return resp, rate_limited
        return last_resp, True

    async def _search_github_get(
        self,
        client: httpx.AsyncClient,
        url: str,
        params: dict[str, Any],
    ) -> tuple[dict[str, Any] | None, bool]:
        """Execute a GET request with ETag caching, token rotation, and rate-limit signaling."""
        cache_key = f"{url}?{sorted(params.items())}"
        cached_entry = self._etag_cache.get(cache_key)
        resp, rate_limited = await self._request_with_rotation(
            client,
            "GET",
            url,
            params=params,
            etag=cached_entry[0] if cached_entry else None,
            is_search=True,
        )
        if resp is None:
            return None, rate_limited
        if resp.status_code == 304 and cached_entry is not None:
            return cached_entry[1], False
        if resp.status_code in {401, 403, 429}:
            return None, True
        if resp.status_code != 200:
            return None, False

        data = resp.json()
        if isinstance(data, dict):
            etag = resp.headers.get("ETag")
            if etag:
                self._etag_cache[cache_key] = (etag, data)
            return data, rate_limited
        return None, False

    async def _fetch_repo_metadata(
        self,
        client: httpx.AsyncClient,
        full_name: str,
        cache: dict[str, dict[str, Any]],
    ) -> dict[str, Any] | None:
        if full_name in cache:
            return cache[full_name]
        resp, _ = await self._request_with_rotation(
            client, "GET", f"{GITHUB_API_BASE}/repos/{full_name}"
        )
        if resp is None or resp.status_code != 200:
            return None
        data = resp.json()
        if isinstance(data, dict):
            cache[full_name] = data
            return data
        return None

    async def _fetch_user_profile(
        self,
        client: httpx.AsyncClient,
        login: str,
        cache: dict[str, dict[str, Any] | None],
    ) -> dict[str, Any] | None:
        if not login:
            return None
        if login in cache:
            return cache[login]
        resp, _ = await self._request_with_rotation(
            client, "GET", f"{GITHUB_API_BASE}/users/{login}"
        )
        if resp is None or resp.status_code != 200:
            cache[login] = None
            return None
        data = resp.json()
        profile = data if isinstance(data, dict) else None
        cache[login] = profile
        return profile

    @staticmethod
    def _is_bot_login(user_stub: dict[str, Any], login: str) -> bool:
        if user_stub.get("type") == "Bot":
            return True
        lower = login.lower()
        return (
            lower.endswith("[bot]")
            or lower.endswith("-bot")
            or lower in {"dependabot", "renovate", "github-actions", "pre-commit-ci"}
        )

    async def _resolve_logins_to_contacts(
        self,
        client: httpx.AsyncClient,
        user_stubs: list[Any],
        user_cache: dict[str, dict[str, Any] | None],
    ) -> list[dict[str, Any]]:
        contacts: list[dict[str, Any]] = []
        seen_logins: set[str] = set()
        for stub in user_stubs[:5]:
            if not isinstance(stub, dict):
                continue
            login = str(stub.get("login") or "").strip()
            if not login or login in seen_logins or self._is_bot_login(stub, login):
                continue
            seen_logins.add(login)
            profile = await self._fetch_user_profile(client, login, user_cache)
            if profile is None or profile.get("type") == "Bot":
                continue
            contact = _extract_contact_from_user_profile(profile)
            if contact is not None:
                contacts.append(contact)
        return contacts

    async def _fetch_org_contacts(
        self,
        client: httpx.AsyncClient,
        owner_login: str,
        full_name: str,
        owner_profile: dict[str, Any] | None,
        user_cache: dict[str, dict[str, Any] | None],
        contacts_cache: dict[str, list[dict[str, Any]]],
    ) -> list[dict[str, Any]]:
        cache_key = f"{owner_login}|{full_name}"
        if cache_key in contacts_cache:
            return contacts_cache[cache_key]

        contacts: list[dict[str, Any]] = []
        if owner_profile is not None and owner_profile.get("type") == "Organization":
            if owner_login in contacts_cache:
                contacts = contacts_cache[owner_login]
            else:
                resp = await client.get(
                    f"{GITHUB_API_BASE}/orgs/{owner_login}/public_members",
                    params={"per_page": 5},
                )
                members = resp.json() if resp.status_code == 200 else []
                if isinstance(members, list) and len(members) > 0:
                    contacts = await self._resolve_logins_to_contacts(
                        client, members, user_cache
                    )
                    if contacts:
                        contacts_cache[owner_login] = contacts

            if not contacts:
                contrib_resp = await client.get(
                    f"{GITHUB_API_BASE}/repos/{full_name}/contributors",
                    params={"per_page": 5},
                )
                contributors = contrib_resp.json() if contrib_resp.status_code == 200 else []
                if isinstance(contributors, list) and len(contributors) > 0:
                    contacts = await self._resolve_logins_to_contacts(
                        client, contributors, user_cache
                    )
        elif owner_profile is not None:
            contact = _extract_contact_from_user_profile(owner_profile)
            if contact is not None:
                contacts.append(contact)

        contacts_cache[cache_key] = contacts
        return contacts

    async def _fetch_raw_workflow(
        self,
        client: httpx.AsyncClient,
        full_name: str,
        default_branch: str,
        file_path: str,
    ) -> str | None:
        raw_url = f"https://raw.githubusercontent.com/{full_name}/{default_branch}/{file_path}"
        resp = await client.get(raw_url, headers={"User-Agent": _USER_AGENT})
        if resp.status_code == 200:
            return resp.text
        return None

    async def _fetch_advisories(
        self,
        client: httpx.AsyncClient,
        since_utc: datetime,
    ) -> list[RawSignalPayload]:
        return await fetch_actions_advisories(
            client,
            headers=self._build_headers(),
            since_utc=since_utc,
            per_page=30,
            source_name=self.source_name,
        )

    @staticmethod
    def _extract_uses_actions(yaml_text: str) -> set[str]:
        return {slug for slug, _ in extract_workflow_action_refs(yaml_text)}

    @classmethod
    def correlate_advisories_with_workflow(
        cls,
        yaml_text: str,
        candidates: list[Any],
        advisories: list[RawSignalPayload],
        file_path: str | None = None,
    ) -> list[dict[str, Any]]:
        """Correlate disclosed GHSA advisories with workflow actions and pull_request_target."""
        return _correlate_advisories_with_workflow(
            yaml_text,
            candidates,
            advisories,
            file_path=file_path,
        )

    def _build_effective_queries(
        self, advisory_payloads: list[RawSignalPayload]
    ) -> list[str]:
        if not self._queries:
            return []
        if self._queries != DEFAULT_WORKFLOW_QUERIES:
            return list(self._queries)

        dynamic_queries: list[str] = []
        seen_actions: set[str] = set()
        for adv in advisory_payloads:
            for slug in (adv.structured_data or {}).get("affected_actions") or []:
                norm = str(slug).strip().lower()
                if norm and "/" in norm and norm not in seen_actions:
                    seen_actions.add(norm)
                    dynamic_queries.append(f'path:.github/workflows "{norm}"')
                    if len(dynamic_queries) >= 4:
                        break
            if len(dynamic_queries) >= 4:
                break

        combined = [
            *dynamic_queries,
            'path:.github/workflows "pull_request_target" "actions/checkout"',
            'path:.github/workflows "pull_request_target" "aws-actions/configure-aws-credentials"',
            *DEFAULT_WORKFLOW_QUERIES,
        ]
        deduped: list[str] = []
        for q in combined:
            if q not in deduped:
                deduped.append(q)
        return deduped

    async def _build_org_context(
        self,
        client: httpx.AsyncClient,
        *,
        full_name: str,
        repo_meta: dict[str, Any] | None,
        owner_login: str,
        owner_profile: dict[str, Any] | None,
        user_cache: dict[str, dict[str, Any] | None],
        contacts_cache: dict[str, list[dict[str, Any]]],
        extra_user_stubs: list[dict[str, Any]] | None = None,
        tech_flags: dict[str, bool] | None = None,
    ) -> tuple[str, str | None, str, str | None, dict[str, Any], list[dict[str, Any]]]:
        """Extract normalized domain, country, org_profile, and non-bot contacts."""
        github_org = normalize_github_org(owner_login or full_name)
        homepage_raw = (repo_meta or {}).get("homepage")
        blog_raw = owner_profile.get("blog") if owner_profile is not None else None
        homepage_domain = _normalize_commercial_domain(homepage_raw)
        blog_domain = _normalize_commercial_domain(blog_raw)
        domain_hint = homepage_domain or blog_domain

        country_code = (
            infer_country_code(owner_profile.get("location"))
            if owner_profile is not None
            else None
        )
        company_display = (
            str(owner_profile.get("name") or "").strip()
            if owner_profile is not None
            else ""
        ) or (owner_login or full_name.split("/", 1)[0])
        owner_bio = (
            owner_profile.get("bio") or owner_profile.get("description")
            if owner_profile is not None
            else None
        )
        public_repos = (
            owner_profile.get("public_repos")
            if owner_profile is not None
            else None
        )

        contacts = await _fetch_safe_contacts(
            self,
            client,
            owner_login,
            full_name,
            owner_profile,
            user_cache,
            contacts_cache,
        )
        if extra_user_stubs:
            seen_gh = {c.get("github_username") for c in contacts if c.get("github_username")}
            extra_contacts = await self._resolve_logins_to_contacts(
                client, extra_user_stubs, user_cache
            )
            for ec in extra_contacts:
                if ec.get("github_username") not in seen_gh:
                    contacts.append(ec)
                    seen_gh.add(ec.get("github_username"))

        website = str(homepage_raw or blog_raw or "").strip() or (
            f"https://{domain_hint}" if domain_hint else None
        )
        stack: dict[str, Any] = {
            "is_b2b_saas": True,
            "github": True,
            **(tech_flags or {}),
        }
        org_profile: dict[str, Any] = {
            "company_name": company_display,
            "domain_hint": domain_hint,
            "website": website,
            "country_code": country_code,
            "bio": owner_bio,
            "public_repos": public_repos,
            "owner_type": (
                owner_profile.get("type") if owner_profile is not None else None
            ),
            "is_b2b_saas": True,
            "employee_count_est": 25,
            "tech_stack": stack,
        }
        return github_org, domain_hint, company_display, country_code, org_profile, contacts

    async def _fetch_track_a_discussions(
        self,
        client: httpx.AsyncClient,
        *,
        now: datetime,
        cap: int,
        seen_urls: set[str],
        repo_cache: dict[str, dict[str, Any]],
        user_cache: dict[str, dict[str, Any] | None],
        contacts_cache: dict[str, list[dict[str, Any]]],
    ) -> list[RawSignalPayload]:
        """Query GitHub GraphQL Discussions for hiring/freelance/bounty/internship threads."""
        if not self._token or cap <= 0:
            return []

        gql_query = """
        query($searchQuery: String!, $first: Int!) {
          search(query: $searchQuery, type: DISCUSSION, first: $first) {
            nodes {
              ... on Discussion {
                id
                title
                url
                bodyText
                createdAt
                author { login }
                labels(first: 5) { nodes { name } }
                repository { nameWithOwner isArchived isFork }
              }
            }
          }
        }
        """
        search_str = (
            '("hiring" OR "freelance" OR "contractor" OR "bounty" OR "internship") '
            '("AWS" OR "Terraform" OR "Kubernetes" OR "Security" OR "DevOps")'
        )
        try:
            resp, _ = await self._request_with_rotation(
                client,
                "POST",
                f"{GITHUB_API_BASE}/graphql",
                json_body={
                    "query": gql_query,
                    "variables": {"searchQuery": search_str, "first": min(cap, 15)},
                },
                is_search=True,
            )
            if resp is None or resp.status_code != 200:
                return []
            body = resp.json()
            nodes = (((body or {}).get("data") or {}).get("search") or {}).get("nodes") or []
        except (httpx.HTTPError, ValueError, TypeError):
            return []

        results: list[RawSignalPayload] = []
        for node in nodes:
            if len(results) >= cap or not isinstance(node, dict):
                break
            html_url = str(node.get("url") or "").strip()
            title = str(node.get("title") or "").strip()
            repo_obj = node.get("repository") or {}
            full_name = str(repo_obj.get("nameWithOwner") or "").strip()
            if not html_url or not title or not full_name or html_url in seen_urls:
                continue
            if repo_obj.get("isArchived") is True or repo_obj.get("isFork") is True:
                continue

            author_stub = node.get("author") or {}
            author_login = str(author_stub.get("login") or "").strip()
            if author_login and self._is_bot_login(author_stub, author_login):
                continue

            label_nodes = ((node.get("labels") or {}).get("nodes")) or []
            label_names = [
                str(lbl.get("name") or "") for lbl in label_nodes if isinstance(lbl, dict)
            ]
            body_text = str(node.get("bodyText") or "").strip()

            classification = classify_intent(
                source_name=self.source_name,
                signal_type="github_hiring_discussion",
                evidence_scope=EvidenceScope.PUBLIC_FORUM_POST.value,
                source_url=html_url,
                title=title,
                excerpt=f"[GITHUB DISCUSSION] {title} ({full_name})",
                body=body_text[:1200],
                platform="github",
                channel="github",
                author=author_login,
                labels=label_names,
            )
            if classification.is_rejected:
                continue

            seen_urls.add(html_url)
            repo_meta = await self._fetch_repo_metadata(client, full_name, repo_cache)
            owner_login = full_name.split("/", 1)[0]
            owner_profile = await self._fetch_user_profile(client, owner_login, user_cache)
            if owner_profile is not None and _is_non_icp_profile(owner_profile):
                continue

            github_org, domain_hint, company_display, country_code, org_profile, contacts = (
                await self._build_org_context(
                    client,
                    full_name=full_name,
                    repo_meta=repo_meta,
                    owner_login=owner_login,
                    owner_profile=owner_profile,
                    user_cache=user_cache,
                    contacts_cache=contacts_cache,
                    extra_user_stubs=[{"login": author_login}] if author_login else None,
                )
            )
            captured_at = _parse_gh_timestamp(node.get("createdAt")) or now
            sig_cat = (
                SignalCategory.HIRING
                if classification.track in {"job", "internship"}
                else SignalCategory.ACTIVE_DEMAND
            )
            ev_scope = (
                EvidenceScope.JOB_POST
                if classification.track in {"job", "internship"}
                else EvidenceScope.PUBLIC_FORUM_POST
            )
            results.append(
                RawSignalPayload(
                    source_name=self.source_name,
                    external_id=f"gh_disc:{node.get('id') or html_url}",
                    source_url=html_url,
                    company_name=company_display,
                    domain_hint=domain_hint,
                    github_org_hint=github_org,
                    signal_type="github_hiring_discussion",
                    signal_category=sig_cat,
                    evidence_scope=ev_scope,
                    raw_excerpt=f"[GITHUB DISCUSSION] {title} — {body_text[:240]}".strip(" —"),
                    structured_data={
                        "platform": "github",
                        "channel": "github",
                        "signal_track": "track_a_hiring",
                        "opportunity_type": classification.track,
                        "signal_reason": classification.signal_reason or "GitHub Hiring Discussion",
                        "repo_name": full_name,
                        "issue_title": title,
                        "labels": label_names,
                        "author": author_login,
                        "has_github_issue_channel": True,
                        "org_profile": org_profile,
                        "contacts": contacts,
                        **({"country_code": country_code} if country_code else {}),
                    },
                    captured_at=captured_at,
                )
            )
        return results

    async def _fetch_track_a_leads(
        self,
        client: httpx.AsyncClient,
        *,
        now: datetime,
        cap: int,
        seen_urls: set[str],
        repo_cache: dict[str, dict[str, Any]],
        user_cache: dict[str, dict[str, Any] | None],
        contacts_cache: dict[str, list[dict[str, Any]]],
    ) -> list[RawSignalPayload]:
        """Signal Track A: Direct hiring, freelance, bounty, and internship issues."""
        if cap <= 0:
            return []
        payloads: list[RawSignalPayload] = []
        per_page = min(max(cap, 10), 30)

        for bucket, query in DEFAULT_TRACK_A_ISSUE_QUERIES:
            if len(payloads) >= cap:
                break
            data, rate_limited = await self._search_github_get(
                client,
                f"{GITHUB_API_BASE}/search/issues",
                {"q": query, "sort": "updated", "order": "desc", "per_page": per_page},
            )
            items = data.get("items", []) if isinstance(data, dict) else []
            for item in items:
                if len(payloads) >= cap:
                    break
                if not isinstance(item, dict) or "pull_request" in item:
                    continue
                html_url = str(item.get("html_url") or "").strip()
                title = str(item.get("title") or "").strip()
                full_name = _extract_repo_full_name_from_issue(item)
                if not html_url or not title or not full_name or html_url in seen_urls:
                    continue

                user_stub = item.get("user") or {}
                author_login = str(user_stub.get("login") or "").strip()
                author_type = str(user_stub.get("type") or "").strip()
                if author_login and self._is_bot_login(user_stub, author_login):
                    continue

                label_names = [
                    str(lbl.get("name") if isinstance(lbl, dict) else lbl).strip()
                    for lbl in (item.get("labels") or [])
                    if lbl
                ]
                body = str(item.get("body") or "").strip()
                if _GENERIC_FEATURE_REQ_RE.match(title) and not any(
                    k in f"{title} {' '.join(label_names)}".lower()
                    for k in ("hiring", "bounty", "freelance", "contractor", "paid", "intern")
                ):
                    continue

                classification = classify_intent(
                    source_name=self.source_name,
                    signal_type="github_hiring_issue",
                    evidence_scope=EvidenceScope.PUBLIC_REPO_INDICATOR.value,
                    source_url=html_url,
                    title=title,
                    excerpt=f"[GITHUB ISSUE] {title} ({full_name})",
                    body=body[:1200],
                    platform="github",
                    channel="github",
                    author=author_login,
                    author_type=author_type,
                    labels=label_names,
                )
                if classification.is_rejected:
                    continue

                repo_meta = await self._fetch_repo_metadata(client, full_name, repo_cache)
                if repo_meta is not None and (
                    repo_meta.get("fork") is True or repo_meta.get("archived") is True
                ):
                    continue
                owner_login = (
                    str((repo_meta or {}).get("owner", {}).get("login") or "").strip()
                    or full_name.split("/", 1)[0]
                )
                owner_profile = await self._fetch_user_profile(client, owner_login, user_cache)
                if owner_profile is not None and _is_non_icp_profile(owner_profile):
                    continue

                seen_urls.add(html_url)
                github_org, domain_hint, company_display, country_code, org_profile, contacts = (
                    await self._build_org_context(
                        client,
                        full_name=full_name,
                        repo_meta=repo_meta,
                        owner_login=owner_login,
                        owner_profile=owner_profile,
                        user_cache=user_cache,
                        contacts_cache=contacts_cache,
                        extra_user_stubs=[user_stub] if author_login else None,
                    )
                )
                captured_at = _parse_gh_timestamp(item.get("created_at")) or now
                sig_cat = (
                    SignalCategory.HIRING
                    if classification.track in {"job", "internship"}
                    else SignalCategory.ACTIVE_DEMAND
                )
                ev_scope = (
                    EvidenceScope.JOB_POST
                    if classification.track in {"job", "internship"}
                    else EvidenceScope.PUBLIC_REPO_INDICATOR
                )
                default_reason = (
                    "GitHub Internship Issue"
                    if classification.track == "internship"
                    else (
                        "GitHub Bounty/Consulting Issue"
                        if classification.track == "freelance"
                        else "GitHub Hiring Issue"
                    )
                )
                payloads.append(
                    RawSignalPayload(
                        source_name=self.source_name,
                        external_id=f"gh_issue_a:{full_name}#{item.get('number') or html_url}",
                        source_url=html_url,
                        company_name=company_display,
                        domain_hint=domain_hint,
                        github_org_hint=github_org,
                        signal_type="github_hiring_issue",
                        signal_category=sig_cat,
                        evidence_scope=ev_scope,
                        raw_excerpt=f"[GITHUB ISSUE] {title} — {body[:240]}".strip(" —"),
                        structured_data={
                            "platform": "github",
                            "channel": "github",
                            "signal_track": "track_a_hiring",
                            "track_a_bucket": bucket,
                            "opportunity_type": classification.track,
                            "signal_reason": classification.signal_reason or default_reason,
                            "repo_name": full_name,
                            "issue_number": item.get("number"),
                            "issue_title": title,
                            "labels": label_names,
                            "author": author_login,
                            "has_github_issue_channel": True,
                            "org_profile": org_profile,
                            "contacts": contacts,
                            **({"country_code": country_code} if country_code else {}),
                        },
                        captured_at=captured_at,
                    )
                )
            if rate_limited:
                break

        if len(payloads) < cap:
            disc_payloads = await self._fetch_track_a_discussions(
                client,
                now=now,
                cap=cap - len(payloads),
                seen_urls=seen_urls,
                repo_cache=repo_cache,
                user_cache=user_cache,
                contacts_cache=contacts_cache,
            )
            payloads.extend(disc_payloads)

        return payloads

    async def _fetch_track_b_leads(
        self,
        client: httpx.AsyncClient,
        *,
        now: datetime,
        cap: int,
        seen_urls: set[str],
        repo_cache: dict[str, dict[str, Any]],
        user_cache: dict[str, dict[str, Any] | None],
        contacts_cache: dict[str, list[dict[str, Any]]],
    ) -> list[RawSignalPayload]:
        """Signal Track B: High-intent B2B security & infra remediation triggers."""
        if cap <= 0:
            return []
        payloads: list[RawSignalPayload] = []
        per_page = min(max(cap, 10), 30)

        for (
            category,
            query,
            signal_type,
            signal_reason,
            proof_angle,
        ) in DEFAULT_TRACK_B_REMEDIATION_QUERIES:
            if len(payloads) >= cap:
                break
            data, rate_limited = await self._search_github_get(
                client,
                f"{GITHUB_API_BASE}/search/issues",
                {"q": query, "sort": "updated", "order": "desc", "per_page": per_page},
            )
            items = data.get("items", []) if isinstance(data, dict) else []
            for item in items:
                if len(payloads) >= cap:
                    break
                if not isinstance(item, dict) or "pull_request" in item:
                    continue
                html_url = str(item.get("html_url") or "").strip()
                title = str(item.get("title") or "").strip()
                full_name = _extract_repo_full_name_from_issue(item)
                if not html_url or not title or not full_name or html_url in seen_urls:
                    continue

                user_stub = item.get("user") or {}
                author_login = str(user_stub.get("login") or "").strip()
                author_type = str(user_stub.get("type") or "").strip()
                if author_login and self._is_bot_login(user_stub, author_login):
                    continue

                body = str(item.get("body") or "").strip()
                combined_text = f"{title}\n{body}"
                pain_signals = _extract_track_b_pain_signals(combined_text, category)
                if not pain_signals:
                    continue

                label_names = [
                    str(lbl.get("name") if isinstance(lbl, dict) else lbl).strip()
                    for lbl in (item.get("labels") or [])
                    if lbl
                ]
                classification = classify_intent(
                    source_name=self.source_name,
                    signal_type=signal_type,
                    evidence_scope=EvidenceScope.PUBLIC_REPO_INDICATOR.value,
                    source_url=html_url,
                    title=title,
                    excerpt=f"[GITHUB REMEDIATION] {title}",
                    body=body[:1200],
                    platform="github",
                    channel="github",
                    author=author_login,
                    author_type=author_type,
                    labels=label_names,
                    structured_data={
                        "signal_track": "track_b_remediation",
                        "signal_reason": signal_reason,
                        "proof_of_work_angle": proof_angle,
                    },
                )
                if classification.is_rejected:
                    continue

                repo_meta = await self._fetch_repo_metadata(client, full_name, repo_cache)
                if repo_meta is None:
                    continue
                owner_login = (
                    str((repo_meta.get("owner") or {}).get("login") or "").strip()
                    or full_name.split("/", 1)[0]
                )
                owner_profile = await self._fetch_user_profile(client, owner_login, user_cache)
                if not _is_qualified_track_b_repo(repo_meta, owner_profile, now):
                    continue

                seen_urls.add(html_url)
                combined_lower = combined_text.lower()
                tech_flags = {
                    "aws": (
                        category in {"cicd_hardening", "compliance_vciso"}
                        or "aws" in combined_lower
                    ),
                    "terraform": (
                        category == "k8s_gitops_tf"
                        or "terraform" in combined_lower
                    ),
                    "kubernetes": (
                        category == "k8s_gitops_tf"
                        or "kubernetes" in combined_lower
                        or "helm" in combined_lower
                    ),
                    "ebpf": "ebpf" in combined_lower or "nftables" in combined_lower,
                }
                github_org, domain_hint, company_display, country_code, org_profile, contacts = (
                    await self._build_org_context(
                        client,
                        full_name=full_name,
                        repo_meta=repo_meta,
                        owner_login=owner_login,
                        owner_profile=owner_profile,
                        user_cache=user_cache,
                        contacts_cache=contacts_cache,
                        extra_user_stubs=[user_stub] if author_login else None,
                        tech_flags=tech_flags,
                    )
                )
                captured_at = _parse_gh_timestamp(item.get("created_at")) or now
                pain_summary = ", ".join(pain_signals[:5])
                payloads.append(
                    RawSignalPayload(
                        source_name=self.source_name,
                        external_id=(
                            f"gh_pain_b:{category}:{full_name}#{item.get('number') or html_url}"
                        ),
                        source_url=html_url,
                        company_name=company_display,
                        domain_hint=domain_hint,
                        github_org_hint=github_org,
                        signal_type=signal_type,
                        signal_category=SignalCategory.ACTIVE_DEMAND,
                        evidence_scope=EvidenceScope.PUBLIC_REPO_INDICATOR,
                        raw_excerpt=(
                            f"[{signal_reason}] {title} ({full_name}) — pain: {pain_summary}"
                        )[:500],
                        structured_data={
                            "platform": "github",
                            "channel": "github",
                            "signal_track": "track_b_remediation",
                            "remediation_category": category,
                            "opportunity_type": "freelance",
                            "signal_reason": signal_reason,
                            "matched_pain_signals": pain_signals,
                            "proof_of_work_angle": proof_angle,
                            "repo_name": full_name,
                            "repo_stars": int(repo_meta.get("stargazers_count") or 0),
                            "issue_number": item.get("number"),
                            "issue_title": title,
                            "labels": label_names,
                            "author": author_login,
                            "has_github_issue_channel": True,
                            "org_profile": org_profile,
                            "contacts": contacts,
                            **({"country_code": country_code} if country_code else {}),
                        },
                        captured_at=captured_at,
                    )
                )
            if rate_limited:
                break

        return payloads

    async def _fetch_graphql_issue_batches(
        self,
        client: httpx.AsyncClient,
        *,
        now: datetime,
        cap: int,
        seen_urls: set[str],
        repo_cache: dict[str, dict[str, Any]],
        user_cache: dict[str, dict[str, Any] | None],
        contacts_cache: dict[str, list[dict[str, Any]]],
    ) -> list[RawSignalPayload]:
        """Batch GraphQL `search(type: ISSUE, first: 25)` across the core 40-keyword stack."""
        if not self._token_pool.has_tokens or cap <= 0:
            return []

        gql_query = """
        query($searchQuery: String!, $first: Int!) {
          search(query: $searchQuery, type: ISSUE, first: $first) {
            nodes {
              ... on Issue {
                id
                number
                title
                url
                bodyText
                createdAt
                author { login }
                labels(first: 5) { nodes { name } }
                repository {
                  nameWithOwner
                  isArchived
                  isFork
                  stargazerCount
                  pushedAt
                  owner { login }
                }
              }
            }
          }
        }
        """

        results: list[RawSignalPayload] = []
        for batch_name, search_str in DEFAULT_GRAPHQL_ISSUE_BATCHES:
            if len(results) >= cap:
                break
            try:
                resp, rate_limited = await self._request_with_rotation(
                    client,
                    "POST",
                    f"{GITHUB_API_BASE}/graphql",
                    json_body={
                        "query": gql_query,
                        "variables": {"searchQuery": search_str, "first": 25},
                    },
                    is_search=True,
                )
                if resp is None or resp.status_code != 200:
                    if rate_limited:
                        break
                    continue
                body = resp.json()
                nodes = (((body or {}).get("data") or {}).get("search") or {}).get("nodes") or []
            except (httpx.HTTPError, ValueError, TypeError):
                continue

            for node in nodes:
                if len(results) >= cap or not isinstance(node, dict):
                    break
                html_url = str(node.get("url") or "").strip()
                title = str(node.get("title") or "").strip()
                repo_obj = node.get("repository") or {}
                full_name = str(repo_obj.get("nameWithOwner") or "").strip()
                if not html_url or not title or not full_name or html_url in seen_urls:
                    continue
                if repo_obj.get("isArchived") is True or repo_obj.get("isFork") is True:
                    continue

                author_stub = node.get("author") or {}
                author_login = str(author_stub.get("login") or "").strip()
                if author_login and self._is_bot_login(author_stub, author_login):
                    continue

                label_nodes = ((node.get("labels") or {}).get("nodes")) or []
                label_names = [
                    str(lbl.get("name") or "").strip()
                    for lbl in label_nodes
                    if isinstance(lbl, dict) and lbl.get("name")
                ]
                body_text = str(node.get("bodyText") or "").strip()
                if _GENERIC_FEATURE_REQ_RE.match(title) and not any(
                    k in f"{title} {' '.join(label_names)}".lower()
                    for k in ("hiring", "bounty", "freelance", "contractor", "paid", "intern")
                ):
                    continue

                owner_login = (
                    str(((repo_obj.get("owner") or {}).get("login")) or "").strip()
                    or full_name.split("/", 1)[0]
                )
                captured_at = _parse_gh_timestamp(node.get("createdAt")) or now
                candidate = RawSignalPayload(
                    source_name=self.source_name,
                    external_id=f"gh_gql_issue:{batch_name}:{node.get('id') or html_url}",
                    source_url=html_url,
                    company_name=owner_login or full_name,
                    domain_hint=None,
                    github_org_hint=owner_login,
                    signal_type="github_hiring_issue",
                    signal_category=SignalCategory.ACTIVE_DEMAND,
                    evidence_scope=EvidenceScope.PUBLIC_REPO_INDICATOR,
                    raw_excerpt=f"[GITHUB GQL ISSUE] {title} ({full_name})"[:500],
                    structured_data={
                        "platform": "github",
                        "channel": "github",
                        "batch": batch_name,
                        "repo_name": full_name,
                        "repo_stars": int(repo_obj.get("stargazerCount") or 0),
                        "issue_number": node.get("number"),
                        "issue_title": title,
                        "issue_body": body_text[:1200],
                        "labels": label_names,
                        "author": author_login,
                        "has_github_issue_channel": True,
                    },
                    captured_at=captured_at,
                )
                classification = classify_payload(candidate)
                if classification.is_rejected:
                    continue

                repo_meta = await self._fetch_repo_metadata(client, full_name, repo_cache)
                owner_profile = await self._fetch_user_profile(client, owner_login, user_cache)
                if owner_profile is not None and _is_non_icp_profile(owner_profile):
                    continue

                seen_urls.add(html_url)
                github_org, domain_hint, company_display, country_code, org_profile, contacts = (
                    await self._build_org_context(
                        client,
                        full_name=full_name,
                        repo_meta=repo_meta,
                        owner_login=owner_login,
                        owner_profile=owner_profile,
                        user_cache=user_cache,
                        contacts_cache=contacts_cache,
                        extra_user_stubs=[{"login": author_login}] if author_login else None,
                    )
                )
                candidate.company_name = company_display
                candidate.domain_hint = domain_hint
                candidate.github_org_hint = github_org
                candidate.signal_category = (
                    SignalCategory.HIRING
                    if classification.track in {"job", "internship"}
                    else SignalCategory.ACTIVE_DEMAND
                )
                candidate.evidence_scope = (
                    EvidenceScope.JOB_POST
                    if classification.track in {"job", "internship"}
                    else EvidenceScope.PUBLIC_REPO_INDICATOR
                )
                candidate.structured_data.update(
                    {
                        "opportunity_type": classification.track,
                        "signal_reason": classification.signal_reason or "GitHub Issue Lead",
                        "matched_stack": list(classification.matched_stack),
                        "proof_of_work_angle": (
                            classification.proof_angle or "AWS-CICD-Security-Baseline"
                        ),
                        "org_profile": org_profile,
                        "contacts": contacts,
                        **({"country_code": country_code} if country_code else {}),
                    }
                )
                results.append(candidate)

        return results

    async def fetch_new(
        self,
        since: datetime,
        limit: int = 25,
    ) -> list[RawSignalPayload]:
        """Search workflows, Track A hiring/bounty issues, Track B B2B pain, and advisories."""
        self._token_pool.refresh_transient_limits()
        since_utc = since.replace(tzinfo=UTC) if since.tzinfo is None else since.astimezone(UTC)
        now = datetime.now(UTC)

        per_page = min(max(limit, 10), 50)
        page = (GitHubIntelConnector._run_rotation % 3) + 1
        GitHubIntelConnector._run_rotation += 1

        payloads: list[RawSignalPayload] = []
        advisory_payloads: list[RawSignalPayload] = []
        repo_cache: dict[str, dict[str, Any]] = {}
        user_cache: dict[str, dict[str, Any] | None] = {}
        contacts_cache: dict[str, list[dict[str, Any]]] = {}
        seen_files: set[str] = set()
        seen_urls: set[str] = set()

        client_kwargs: dict[str, Any] = {
            "transport": self._transport,
            "timeout": self._timeout,
            "headers": self._build_headers(),
        }
        if (
            self._transport is None
            and not self._token_pool.has_tokens
            and self._proxy_url
        ):
            client_kwargs["proxy"] = self._proxy_url

        async with httpx.AsyncClient(**client_kwargs) as client:
            if self._include_advisories:
                advisory_payloads = await self._fetch_advisories(client, since_utc)

            effective_queries = (
                list(self._queries) if self._queries is not None else []
            )
            multi_query = len(effective_queries) > 1
            workflow_cap = max(5, limit // 2) if (limit > 0 and self._enable_lead_intel) else limit
            per_query_cap = (
                max(3, workflow_cap // len(effective_queries))
                if (workflow_cap > 0 and multi_query)
                else workflow_cap
            )

            for query in effective_queries:
                if workflow_cap > 0 and len(payloads) >= workflow_cap:
                    break
                query_added = 0
                search_data, rate_limited = await self._search_github_get(
                    client,
                    f"{GITHUB_API_BASE}/search/code",
                    {
                        "q": query,
                        "sort": "indexed",
                        "per_page": per_page,
                        "page": page,
                    },
                )
                if rate_limited:
                    break
                if search_data is None:
                    continue

                items = search_data.get("items", []) if isinstance(search_data, dict) else []
                if (
                    not items
                    and page > 1
                    and isinstance(search_data, dict)
                    and int(search_data.get("total_count") or 0) > 0
                ):
                    fb_data, _ = await self._search_github_get(
                        client,
                        f"{GITHUB_API_BASE}/search/code",
                        {
                            "q": query,
                            "sort": "indexed",
                            "per_page": per_page,
                            "page": 1,
                        },
                    )
                    if isinstance(fb_data, dict):
                        items = fb_data.get("items", [])

                for item in items:
                    if workflow_cap > 0 and len(payloads) >= workflow_cap:
                        break
                    if per_query_cap > 0 and query_added >= per_query_cap:
                        break
                    if not isinstance(item, dict):
                        continue
                    repo_stub = item.get("repository") or {}
                    full_name = str(repo_stub.get("full_name") or "").strip()
                    file_path = str(item.get("path") or "").strip()
                    html_url = item.get("html_url")
                    if not full_name or not file_path or not html_url:
                        continue
                    if not _is_workflow_yaml_path(file_path):
                        continue

                    dedup_id = f"{full_name}:{file_path}"
                    if dedup_id in seen_files:
                        continue
                    seen_files.add(dedup_id)

                    if repo_stub.get("fork") is True:
                        continue

                    repo_meta = await self._fetch_repo_metadata(client, full_name, repo_cache)
                    if repo_meta is None or not _is_active_commercial_repo(repo_meta, now):
                        continue

                    owner_login = str(
                        (repo_meta.get("owner") or {}).get("login")
                        or full_name.split("/", 1)[0]
                    ).strip()
                    owner_profile = await self._fetch_user_profile(
                        client, owner_login, user_cache
                    )
                    if not _is_commercial_owner(owner_profile, repo_meta):
                        continue

                    default_branch = str(repo_meta.get("default_branch") or "main")
                    yaml_text = await self._fetch_raw_workflow(
                        client,
                        full_name,
                        default_branch,
                        file_path,
                    )
                    if not yaml_text:
                        continue

                    candidates = analyze_workflow_yaml(yaml_text, file_path=file_path)
                    correlated_advisories = self.correlate_advisories_with_workflow(
                        yaml_text, candidates, advisory_payloads, file_path=file_path
                    )
                    if not candidates and not correlated_advisories:
                        continue

                    yaml_lower = yaml_text.lower()
                    uses_aws = "aws" in yaml_lower or any(
                        c.finding_type.value
                        in {"STATIC_AWS_CREDENTIALS", "OIDC_MISCONFIGURATION"}
                        for c in candidates
                    )
                    uses_terraform = "terraform" in yaml_lower or any(
                        c.finding_type.value
                        in {"MISSING_IAC_SCANNER", "TERRAFORM_MISCONFIGURATION"}
                        for c in candidates
                    )
                    (
                        github_org,
                        domain_hint,
                        company_display,
                        country_code,
                        org_profile,
                        contacts,
                    ) = await self._build_org_context(
                        client,
                        full_name=full_name,
                        repo_meta=repo_meta,
                        owner_login=owner_login,
                        owner_profile=owner_profile,
                        user_cache=user_cache,
                        contacts_cache=contacts_cache,
                        tech_flags={"aws": uses_aws, "terraform": uses_terraform},
                    )

                    serialized_findings = [
                        {
                            **asdict(c),
                            "finding_type": c.finding_type.value,
                            "severity": c.severity.value,
                            "repo_name": full_name,
                        }
                        for c in candidates
                    ]
                    excerpt = "; ".join(
                        f"[{c.rule_id}] {c.raw_excerpt or c.remediation_summary}"
                        for c in candidates[:5]
                    )
                    if correlated_advisories:
                        ghsa_list = ", ".join(a["ghsa_id"] for a in correlated_advisories)
                        excerpt = (
                            f"{excerpt}; [CVE_CORRELATED] {ghsa_list}"
                            if excerpt
                            else f"[CVE_CORRELATED] {ghsa_list} in {file_path}"
                        )

                    wf_reason = (
                        "GitHub OIDC/IAM Pain"
                        if any(
                            c.finding_type.value
                            in {"STATIC_AWS_CREDENTIALS", "OIDC_MISCONFIGURATION"}
                            for c in candidates
                        )
                        else "GitHub Workflow Security Gap"
                    )
                    structured_data: dict[str, Any] = {
                        "platform": "github",
                        "channel": "github",
                        "opportunity_type": "freelance",
                        "signal_reason": wf_reason,
                        "proof_of_work_angle": "AWS-CICD-Security-Baseline",
                        "repo_name": full_name,
                        "file_path": file_path,
                        "default_branch": default_branch,
                        "findings": serialized_findings,
                        "org_profile": org_profile,
                        "contacts": contacts,
                    }
                    if correlated_advisories:
                        structured_data["ghsa_correlation"] = correlated_advisories
                        structured_data["correlated_advisories"] = correlated_advisories
                        structured_data["affects_workflow_cve"] = True
                    if country_code is not None:
                        structured_data["country_code"] = country_code

                    seen_urls.add(str(html_url))
                    query_added += 1
                    payloads.append(
                        RawSignalPayload(
                            source_name=self.source_name,
                            external_id=dedup_id,
                            source_url=html_url,
                            company_name=company_display,
                            domain_hint=domain_hint,
                            github_org_hint=github_org,
                            signal_type="github_workflow_security_gap",
                            signal_category=SignalCategory.TECH_GAP,
                            evidence_scope=EvidenceScope.PUBLIC_REPO_INDICATOR,
                            raw_excerpt=excerpt,
                            structured_data=structured_data,
                            captured_at=now,
                        )
                    )

            if self._enable_lead_intel:
                remaining = max(0, limit - len(payloads)) if limit > 0 else 20
                if remaining > 0:
                    track_b_cap = max(3, (remaining * 2) // 3)
                    track_b_payloads = await self._fetch_track_b_leads(
                        client,
                        now=now,
                        cap=track_b_cap,
                        seen_urls=seen_urls,
                        repo_cache=repo_cache,
                        user_cache=user_cache,
                        contacts_cache=contacts_cache,
                    )
                    payloads.extend(track_b_payloads)

                    track_a_cap = max(0, remaining - len(track_b_payloads))
                    if track_a_cap > 0:
                        track_a_payloads = await self._fetch_track_a_leads(
                            client,
                            now=now,
                            cap=track_a_cap,
                            seen_urls=seen_urls,
                            repo_cache=repo_cache,
                            user_cache=user_cache,
                            contacts_cache=contacts_cache,
                        )
                        payloads.extend(track_a_payloads)

                    gql_cap = max(0, remaining - len(track_b_payloads) - len(payloads))
                    if gql_cap > 0 and self._token_pool.has_tokens:
                        gql_payloads = await self._fetch_graphql_issue_batches(
                            client,
                            now=now,
                            cap=gql_cap,
                            seen_urls=seen_urls,
                            repo_cache=repo_cache,
                            user_cache=user_cache,
                            contacts_cache=contacts_cache,
                        )
                        payloads.extend(gql_payloads)

            if advisory_payloads:
                payloads.extend(advisory_payloads)

        self._last_cursor_at = now
        return payloads


async def _fetch_safe_contacts(
    connector: GitHubIntelConnector,
    client: httpx.AsyncClient,
    owner_login: str,
    full_name: str,
    owner_profile: dict[str, Any] | None,
    user_cache: dict[str, dict[str, Any] | None],
    contacts_cache: dict[str, list[dict[str, Any]]],
) -> list[dict[str, Any]]:
    """Delegate org public_members & contributors enrichment via connector method."""
    return await connector._fetch_org_contacts(
        client,
        owner_login,
        full_name,
        owner_profile,
        user_cache,
        contacts_cache,
    )
