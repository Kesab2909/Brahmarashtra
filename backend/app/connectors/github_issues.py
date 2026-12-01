"""Live problem interception connector for GitHub security-tool issues & HN IAM pain."""

import re
from datetime import UTC, datetime
from typing import Any

import httpx

from app.config import settings
from app.connectors.base import BaseConnector, RawSignalPayload
from app.connectors.github_intel import (
    GITHUB_API_BASE,
    _extract_contact_from_user_profile,
    _is_non_icp_profile,
    _normalize_commercial_domain,
    _parse_gh_timestamp,
    infer_country_code,
)
from app.db.models import EvidenceScope, SignalCategory
from app.pipeline.normalizer import normalize_github_org

TARGET_ISSUE_REPOS: tuple[str, ...] = (
    "bridgecrewio/checkov",
    "aquasecurity/trivy",
    "woodruffw/zizmor",
    "aws-actions/configure-aws-credentials",
)

_USER_AGENT = "ProjectBrahmastra-EngineA/0.1 (passive-live-issue-interception)"

_BOT_EXACT_LOGINS: frozenset[str] = frozenset(
    {
        "dependabot",
        "renovate",
        "github-actions",
        "pre-commit-ci",
        "allcontributors",
        "codecov",
        "sonarcloud",
        "stale",
        "mergify",
        "coderabbitai",
        "greptile-apps",
    }
)
_PAIN_KEYWORD_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS", re.compile(r"\baws\b", re.IGNORECASE)),
    ("OIDC", re.compile(r"\boidc\b", re.IGNORECASE)),
    ("IAM", re.compile(r"\biam\b|\bassume[-_ ]?role\b|\bsts\b", re.IGNORECASE)),
    ("GitHub Actions", re.compile(r"\bgithub\s+actions?\b|\bworkflow\b|\brunner\b", re.IGNORECASE)),
    ("Permissions", re.compile(r"\bpermissions?\b|write-all|id-token", re.IGNORECASE)),
    ("Credentials", re.compile(r"\bcredentials?\b|\bsecret\b|\btoken\b", re.IGNORECASE)),
    ("SOC 2", re.compile(r"\bsoc\s*2\b|\bcompliance\b|\baudit\b", re.IGNORECASE)),
    ("Terraform", re.compile(r"\bterraform\b|\biac\b", re.IGNORECASE)),
    ("Checkov", re.compile(r"\bcheckov\b", re.IGNORECASE)),
    ("Trivy", re.compile(r"\btrivy\b", re.IGNORECASE)),
    ("Zizmor", re.compile(r"\bzizmor\b", re.IGNORECASE)),
    ("SARIF", re.compile(r"\bsarif\b|\bpull_request_target\b|\bsha\b", re.IGNORECASE)),
)
_SPAM_RE = re.compile(
    r"\b(?:airdrop|crypto\s+giveaway|casino|gambling|seo\s+backlink|buy\s+followers)\b",
    re.IGNORECASE,
)
_LOW_SIGNAL_PREFIX_RE = re.compile(
    r"^(?:docs?|chore|typo|style|ci|test)\s*:",
    re.IGNORECASE,
)
_PAIN_LINE_SIGNAL_RE = re.compile(
    r"(?:error|fail\w*|exception|denied|unauthoriz\w*|unable|broken|stuck|issue|bug|"
    r"oidc|iam|sts|aws|role|permission|credential|token|workflow|terraform|checkov|trivy|zizmor|"
    r"soc\s*2)",
    re.IGNORECASE,
)
_HOBBY_HOST_SUFFIXES: tuple[str, ...] = (
    ".vercel.app",
    ".netlify.app",
    ".github.io",
    ".pages.dev",
    ".herokuapp.com",
    ".onrender.com",
    ".fly.dev",
    ".replit.dev",
)
_FREE_EMAIL_DOMAINS: frozenset[str] = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "yahoo.com",
        "outlook.com",
        "hotmail.com",
        "live.com",
        "msn.com",
        "icloud.com",
        "me.com",
        "proton.me",
        "protonmail.com",
        "pm.me",
        "aol.com",
        "yandex.com",
        "yandex.ru",
        "mail.ru",
        "qq.com",
        "163.com",
        "users.noreply.github.com",
    }
)


def _is_bot_account(user_stub: dict[str, Any], login: str) -> bool:
    if user_stub.get("type") == "Bot":
        return True
    lower = login.lower()
    return (
        lower.endswith("[bot]")
        or lower.endswith("-bot")
        or lower.endswith("_bot")
        or lower in _BOT_EXACT_LOGINS
    )


def _extract_matched_pain_keywords(text: str) -> list[str]:
    return [label for label, pattern in _PAIN_KEYWORD_PATTERNS if pattern.search(text)]


def _is_relevant_security_pain_issue(
    repo: str,
    title: str,
    body: str,
    labels: list[Any],
) -> tuple[bool, list[str]]:
    """Verify issue reflects a genuine CI/CD, AWS, OIDC, or compliance bottleneck."""
    combined = f"{title}\n{body}"
    if _SPAM_RE.search(combined):
        return False, []
    if _LOW_SIGNAL_PREFIX_RE.match(title.strip()):
        return False, []

    matched = _extract_matched_pain_keywords(combined)
    if not matched:
        return False, []

    label_names = {
        str(lbl.get("name") if isinstance(lbl, dict) else lbl).strip().lower()
        for lbl in labels
        if lbl
    }
    high_intent_core = {
        "AWS",
        "OIDC",
        "IAM",
        "GitHub Actions",
        "Permissions",
        "Credentials",
        "SOC 2",
    }
    has_core_pain = bool(set(matched) & high_intent_core)

    # Pure feature/docs enhancements without core AWS/OIDC/IAM/Actions/SOC2 terms are noise.
    if (
        label_names & {"enhancement", "feature", "feature request", "documentation", "docs"}
        and not has_core_pain
        and not _PAIN_LINE_SIGNAL_RE.search(title)
    ):
        return False, []

    # Tool repos require either core CI/AWS terms or concrete failure/error text.
    if repo != "aws-actions/configure-aws-credentials" and not (
        has_core_pain or _PAIN_LINE_SIGNAL_RE.search(combined)
    ):
        return False, []

    return True, matched


def _extract_pain_snippet(title: str, body: str) -> str:
    """Extract the highest-signal error or bottleneck snippet from an issue body."""
    if not body.strip():
        return title[:240]

    cleaned_lines: list[str] = []
    in_code_fence = False
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if line.startswith("```"):
            in_code_fence = not in_code_fence
            continue
        if not line or line.startswith(("#", "<!--", "---", "**Describe", "**Expected", "### ")):
            continue
        cleaned_lines.append(" ".join(line.split()))

    for line in cleaned_lines:
        if _PAIN_LINE_SIGNAL_RE.search(line) and len(line) >= 20:
            return line[:260]
    joined = " ".join(cleaned_lines)
    return (joined or title)[:260]


def _is_hobby_preview_domain(domain: str | None) -> bool:
    if not domain:
        return True
    lower = domain.lower().strip()
    return any(lower.endswith(suffix) for suffix in _HOBBY_HOST_SUFFIXES)


def _extract_commercial_email_domain(raw_email: Any) -> str | None:
    if not isinstance(raw_email, str) or "@" not in raw_email:
        return None
    email_host = raw_email.strip().rsplit("@", 1)[-1].lower()
    if not email_host or email_host in _FREE_EMAIL_DOMAINS:
        return None
    domain = _normalize_commercial_domain(email_host)
    if domain and not _is_hobby_preview_domain(domain):
        return domain
    return None


class GitHubIssuesConnector(BaseConnector):
    """Poll recent GitHub issues on CI/IaC security tools."""

    source_name = "github_issues"

    def __init__(
        self,
        token: str | None = None,
        repos: tuple[str, ...] | list[str] = TARGET_ISSUE_REPOS,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 20.0,
        max_issues_per_repo: int = 25,
    ) -> None:
        self._token = settings.GITHUB_TOKEN if token is None else token
        self._repos = tuple(repos)
        self._transport = transport
        self._timeout = timeout
        self._max_issues_per_repo = max_issues_per_repo

    def _build_github_headers(self) -> dict[str, str]:
        headers = {
            "User-Agent": _USER_AGENT,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    async def _fetch_user(
        self,
        client: httpx.AsyncClient,
        login: str,
        cache: dict[str, dict[str, Any] | None],
    ) -> dict[str, Any] | None:
        if login in cache:
            return cache[login]
        try:
            resp = await client.get(
                f"{GITHUB_API_BASE}/users/{login}",
                headers=self._build_github_headers(),
            )
            profile = resp.json() if resp.status_code == 200 else None
        except (httpx.HTTPError, ValueError):
            profile = None
        cache[login] = profile if isinstance(profile, dict) else None
        return cache[login]

    async def _fetch_user_orgs(
        self,
        client: httpx.AsyncClient,
        login: str,
        cache: dict[str, list[dict[str, Any]]],
    ) -> list[dict[str, Any]]:
        if login in cache:
            return cache[login]
        try:
            resp = await client.get(
                f"{GITHUB_API_BASE}/users/{login}/orgs",
                headers=self._build_github_headers(),
                params={"per_page": 5},
            )
            orgs = resp.json() if resp.status_code == 200 else []
        except (httpx.HTTPError, ValueError):
            orgs = []
        clean = [o for o in orgs if isinstance(o, dict)] if isinstance(orgs, list) else []
        cache[login] = clean
        return clean

    async def _resolve_commercial_author(
        self,
        client: httpx.AsyncClient,
        login: str,
        user_cache: dict[str, dict[str, Any] | None],
        orgs_cache: dict[str, list[dict[str, Any]]],
    ) -> dict[str, Any] | None:
        """Return commercial author metadata if the user has a company domain or org."""
        profile = await self._fetch_user(client, login, user_cache)
        if profile is None or _is_non_icp_profile(profile):
            return None

        domain_hint = _normalize_commercial_domain(profile.get("blog"))
        if domain_hint and _is_hobby_preview_domain(domain_hint):
            domain_hint = None
        if domain_hint is None:
            domain_hint = _extract_commercial_email_domain(profile.get("email"))
        company_raw = str(profile.get("company") or "").strip().lstrip("@")
        orgs = await self._fetch_user_orgs(client, login, orgs_cache)

        org_login: str | None = None
        for org in orgs:
            candidate = str(org.get("login") or "").strip()
            if candidate:
                org_login = candidate
                break

        if org_login is None and company_raw and " " not in company_raw and "." not in company_raw:
            org_login = normalize_github_org(company_raw)

        # Require commercial website domain, non-empty company, or public GitHub org.
        if domain_hint is None and not company_raw and org_login is None:
            return None

        org_profile_data: dict[str, Any] | None = None
        if org_login:
            org_profile_data = await self._fetch_user(client, org_login, user_cache)
            if org_profile_data is not None and _is_non_icp_profile(org_profile_data):
                org_profile_data = None
                org_login = None
            elif org_profile_data is not None and domain_hint is None:
                org_domain = _normalize_commercial_domain(org_profile_data.get("blog"))
                if org_domain and not _is_hobby_preview_domain(org_domain):
                    domain_hint = org_domain

        if domain_hint is None and org_login is None:
            return None
        if domain_hint is None and not company_raw and (
            org_profile_data is None or int(org_profile_data.get("public_repos") or 0) == 0
        ):
            return None

        company_name = (
            (str(org_profile_data.get("name") or "").strip() if org_profile_data else "")
            or company_raw
            or org_login
            or (domain_hint.split(".", 1)[0].title() if domain_hint else login)
        )
        country_code = infer_country_code(
            (org_profile_data.get("location") if org_profile_data else None)
            or profile.get("location")
        )
        contact = _extract_contact_from_user_profile(profile)
        if contact is None and (domain_hint or org_login):
            contact = {
                "full_name": str(profile.get("name") or "").strip() or login,
                "role_title": "Engineering / Infrastructure",
                "persona_type": "INFRA_LEAD",
                "github_username": login,
                "email": None,
                "linkedin_url": None,
                "blog_url": profile.get("blog"),
                "twitter_username": profile.get("twitter_username"),
            }
        contacts = [contact] if contact is not None else []

        return {
            "company_name": company_name,
            "domain_hint": domain_hint,
            "github_org": normalize_github_org(org_login) if org_login else None,
            "country_code": country_code,
            "contacts": contacts,
            "author_profile": {
                "login": login,
                "company": company_raw or None,
                "blog": str(profile.get("blog") or "").strip() or None,
                "email": str(profile.get("email") or "").strip() or None,
                "twitter_username": str(profile.get("twitter_username") or "").strip() or None,
                "github_url": f"https://github.com/{login}",
            },
            "org_profile": {
                "company_name": company_name,
                "domain_hint": domain_hint,
                "country_code": country_code,
                "is_b2b_saas": True,
                "employee_count_est": 25,
                "tech_stack": {
                    "is_b2b_saas": True,
                    "github": True,
                    "aws": True,
                    "terraform": True,
                },
            },
        }

    async def _poll_github_issues(
        self,
        client: httpx.AsyncClient,
        since_utc: datetime,
        now: datetime,
    ) -> list[RawSignalPayload]:
        payloads: list[RawSignalPayload] = []
        user_cache: dict[str, dict[str, Any] | None] = {}
        orgs_cache: dict[str, list[dict[str, Any]]] = {}
        seen_ids: set[str] = set()

        for repo in self._repos:
            try:
                resp = await client.get(
                    f"{GITHUB_API_BASE}/repos/{repo}/issues",
                    headers=self._build_github_headers(),
                    params={
                        "state": "all",
                        "sort": "created",
                        "direction": "desc",
                        "since": since_utc.isoformat(),
                        "per_page": self._max_issues_per_repo,
                    },
                )
            except httpx.HTTPError:
                continue
            if resp.status_code != 200:
                continue

            items = resp.json()
            if not isinstance(items, list):
                continue

            for item in items:
                if not isinstance(item, dict):
                    continue
                if "pull_request" in item:
                    continue
                user_stub = item.get("user") or {}
                login = str(user_stub.get("login") or "").strip()
                if not login or _is_bot_account(user_stub, login):
                    continue

                created_at = _parse_gh_timestamp(item.get("created_at"))
                updated_at = _parse_gh_timestamp(item.get("updated_at"))
                opened_ts = created_at or updated_at or now
                if opened_ts < since_utc:
                    continue

                issue_num = item.get("number")
                html_url = item.get("html_url")
                title = str(item.get("title") or "").strip()
                if not issue_num or not html_url or not title:
                    continue

                body = str(item.get("body") or "").strip()
                labels = item.get("labels") if isinstance(item.get("labels"), list) else []
                is_relevant, pain_keywords = _is_relevant_security_pain_issue(
                    repo, title, body, labels
                )
                if not is_relevant:
                    continue

                ext_id = f"gh_issue:{repo}#{issue_num}"
                if ext_id in seen_ids:
                    continue

                commercial = await self._resolve_commercial_author(
                    client, login, user_cache, orgs_cache
                )
                if commercial is None:
                    continue

                seen_ids.add(ext_id)
                snippet = _extract_pain_snippet(title, body)
                issue_ts = updated_at or opened_ts
                post_age_hours = round(max(0.0, (now - opened_ts).total_seconds() / 3600.0), 2)

                payloads.append(
                    RawSignalPayload(
                        source_name=self.source_name,
                        external_id=ext_id,
                        source_url=html_url,
                        company_name=commercial["company_name"],
                        domain_hint=commercial["domain_hint"],
                        github_org_hint=commercial["github_org"],
                        signal_type="live_issue_request",
                        signal_category=SignalCategory.ACTIVE_DEMAND,
                        evidence_scope=EvidenceScope.PUBLIC_FORUM_POST,
                        raw_excerpt=(
                            f"[{repo}#{issue_num}] "
                            f"({commercial['domain_hint'] or commercial['github_org']}) "
                            f"{title} — Pain: {snippet}"
                        ),
                        structured_data={
                            "repo": repo,
                            "issue_number": issue_num,
                            "issue_url": str(html_url),
                            "issue_title": title,
                            "pain_snippet": snippet,
                            "pain_keywords": pain_keywords,
                            "commercial_domain": commercial["domain_hint"],
                            "author_login": login,
                            "author_profile": commercial["author_profile"],
                            "has_github_issue_channel": True,
                            "post_age_hours": post_age_hours,
                            "country_code": commercial["country_code"],
                            "org_profile": commercial["org_profile"],
                            "contacts": commercial["contacts"],
                        },
                        captured_at=issue_ts,
                    )
                )

        return payloads

    async def fetch_new(self, since: datetime) -> list[RawSignalPayload]:
        """Poll GitHub Issues on security tools for commercial CI/CD & AWS pain."""
        since_utc = since.replace(tzinfo=UTC) if since.tzinfo is None else since.astimezone(UTC)
        now = datetime.now(UTC)

        async with httpx.AsyncClient(
            transport=self._transport,
            timeout=self._timeout,
            follow_redirects=True,
        ) as client:
            return await self._poll_github_issues(client, since_utc, now)
