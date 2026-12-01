"""GitHub Technical Intelligence connector for public workflow gaps and advisories."""

import re
from dataclasses import asdict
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

GITHUB_API_BASE = "https://api.github.com"
_USER_AGENT = "ProjectBrahmastra-EngineA/0.1 (passive-github-intel)"

DEFAULT_WORKFLOW_QUERIES: tuple[str, ...] = (
    'path:.github/workflows "aws-actions/configure-aws-credentials" "aws-access-key-id"',
    'path:.github/workflows "pull_request_target" "actions/checkout"',
    'path:.github/workflows "permissions: write-all"',
    'path:.github/workflows "terraform apply"',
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


class GitHubIntelConnector(BaseConnector):
    """Passive GitHub REST connector inspecting public workflows and Actions advisories."""

    source_name = "github_intel"
    _run_rotation: int = 0

    def __init__(
        self,
        token: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 20.0,
        max_results_per_query: int = 10,
        include_advisories: bool = True,
        queries: tuple[str, ...] = DEFAULT_WORKFLOW_QUERIES,
    ) -> None:
        self._token = settings.GITHUB_TOKEN if token is None else token
        self._transport = transport
        self._timeout = timeout
        self._max_results_per_query = max_results_per_query
        self._include_advisories = include_advisories
        self._queries = queries

    def _build_headers(self) -> dict[str, str]:
        headers = {
            "User-Agent": _USER_AGENT,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    async def _fetch_repo_metadata(
        self,
        client: httpx.AsyncClient,
        full_name: str,
        cache: dict[str, dict[str, Any]],
    ) -> dict[str, Any] | None:
        if full_name in cache:
            return cache[full_name]
        resp = await client.get(f"{GITHUB_API_BASE}/repos/{full_name}")
        if resp.status_code != 200:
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
        resp = await client.get(f"{GITHUB_API_BASE}/users/{login}")
        if resp.status_code != 200:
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

    async def fetch_new(
        self,
        since: datetime,
        limit: int = 25,
    ) -> list[RawSignalPayload]:
        """Search public workflow files, enrich org/contacts, and correlate Actions advisories."""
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

        async with httpx.AsyncClient(
            transport=self._transport,
            timeout=self._timeout,
            headers=self._build_headers(),
        ) as client:
            if self._include_advisories:
                advisory_payloads = await self._fetch_advisories(client, since_utc)

            effective_queries = self._build_effective_queries(advisory_payloads)
            multi_query = len(effective_queries) > 1
            per_query_cap = (
                max(3, limit // len(effective_queries)) if (limit > 0 and multi_query) else limit
            )

            for query in effective_queries:
                if limit > 0 and len(payloads) >= limit:
                    break
                query_added = 0
                search_resp = await client.get(
                    f"{GITHUB_API_BASE}/search/code",
                    params={
                        "q": query,
                        "sort": "indexed",
                        "per_page": per_page,
                        "page": page,
                    },
                )
                if search_resp.status_code in {401, 403, 422, 429}:
                    # Unauthenticated code search or rate-limit hit: degrade gracefully.
                    break
                if search_resp.status_code != 200:
                    continue

                search_data = search_resp.json()
                items = search_data.get("items", []) if isinstance(search_data, dict) else []
                if (
                    not items
                    and page > 1
                    and isinstance(search_data, dict)
                    and int(search_data.get("total_count") or 0) > 0
                ):
                    fallback_resp = await client.get(
                        f"{GITHUB_API_BASE}/search/code",
                        params={
                            "q": query,
                            "sort": "indexed",
                            "per_page": per_page,
                            "page": 1,
                        },
                    )
                    if fallback_resp.status_code == 200:
                        fb_data = fallback_resp.json()
                        items = fb_data.get("items", []) if isinstance(fb_data, dict) else []

                for item in items:
                    if limit > 0 and len(payloads) >= limit:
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

                    github_org = normalize_github_org(owner_login or full_name)
                    homepage_domain = _normalize_commercial_domain(repo_meta.get("homepage"))
                    blog_domain = (
                        _normalize_commercial_domain(owner_profile.get("blog"))
                        if owner_profile is not None
                        else None
                    )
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

                    org_profile: dict[str, Any] = {
                        "company_name": company_display,
                        "domain_hint": domain_hint,
                        "country_code": country_code,
                        "bio": owner_bio,
                        "public_repos": public_repos,
                        "owner_type": (
                            owner_profile.get("type") if owner_profile is not None else None
                        ),
                        "is_b2b_saas": True,
                        "employee_count_est": 25,
                        "tech_stack": {
                            "is_b2b_saas": True,
                            "github": True,
                            "aws": uses_aws,
                            "terraform": uses_terraform,
                        },
                    }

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

                    structured_data: dict[str, Any] = {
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

            if advisory_payloads:
                payloads.extend(advisory_payloads)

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
