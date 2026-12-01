"""GitHub Security Advisory (GHSA) connector and Actions CVE workflow correlator."""

import re
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from app.config import settings
from app.connectors.base import BaseConnector, RawSignalPayload
from app.db.models import EvidenceScope, SignalCategory

GITHUB_API_BASE = "https://api.github.com"
_USER_AGENT = "ProjectBrahmastra-EngineA/0.1 (passive-github-advisories)"
_DEFAULT_ADVISORY_LOOKBACK_DAYS = 365

_SEVERITY_MAP: dict[str, str] = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MODERATE",
    "moderate": "MODERATE",
    "low": "LOW",
}
_USES_REF_RE = re.compile(
    r"uses\s*:\s*[\"']?([a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+)(?:/[^@\s\"']+)?@([^\s\"'#]+)",
    re.IGNORECASE,
)
_SHA40_RE = re.compile(r"^[0-9a-f]{40}$", re.IGNORECASE)
_SEMVER_RE = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?")
_RANGE_CLAUSE_RE = re.compile(r"^(<=|>=|<|>|=)\s*v?(.+)$")
_UNPINNED_EXTERNAL_RE = re.compile(r"^(?:actions|aws-actions)/", re.IGNORECASE)


def normalize_advisory_severity(raw: Any) -> str:
    """Normalize GitHub Advisory severity strings into CRITICAL/HIGH/MODERATE/LOW."""
    cleaned = str(raw or "").strip().lower()
    return _SEVERITY_MAP.get(cleaned, cleaned.upper() or "MODERATE")


def _parse_iso_ts(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _parse_semver_tuple(raw: str) -> tuple[int, int, int] | None:
    match = _SEMVER_RE.match(raw.strip())
    if not match:
        return None
    return (
        int(match.group(1)),
        int(match.group(2) or 0),
        int(match.group(3) or 0),
    )


def _version_matches_range(ref: str, vulnerable_range: str | None) -> bool:
    """Return True if a workflow action ref is unpinned or falls inside vulnerable_range."""
    clean_ref = ref.strip()
    if _SHA40_RE.match(clean_ref):
        return False
    if not vulnerable_range or not vulnerable_range.strip():
        return True

    ver = _parse_semver_tuple(clean_ref)
    if ver is None:
        # Mutable branch refs like @main/@master or unparseable tags remain vulnerable.
        return True

    # Handle bare major/minor tags conservatively: e.g. @v1 when range is < 1.2.1 -> check bounds.
    has_patch = clean_ref.lstrip("vV").count(".") >= 2
    clauses = [c.strip() for c in vulnerable_range.split(",") if c.strip()]
    for clause in clauses:
        m = _RANGE_CLAUSE_RE.match(clause)
        if not m:
            continue
        op, target_raw = m.group(1), m.group(2).strip()
        target = _parse_semver_tuple(target_raw)
        if target is None:
            continue
        if not has_patch:
            # Major-only tag like @v1 could resolve to any 1.x; check major compatibility.
            if op in {"<", "<="} and ver[0] > target[0]:
                return False
            if op in {">", ">="} and ver[0] < target[0]:
                return False
            if op == "=" and ver[0] != target[0]:
                return False
            continue
        if op == "<" and not (ver < target):
            return False
        if op == "<=" and not (ver <= target):
            return False
        if op == ">" and not (ver > target):
            return False
        if op == ">=" and not (ver >= target):
            return False
        if op == "=" and not (ver == target):
            return False
    return True


def extract_workflow_action_refs(yaml_text: str) -> list[tuple[str, str]]:
    """Return ordered `(owner/repo, ref)` tuples referenced in GitHub Actions YAML."""
    refs: list[tuple[str, str]] = []
    for match in _USES_REF_RE.finditer(yaml_text):
        slug = match.group(1).strip().lower()
        ref = match.group(2).strip()
        refs.append((slug, ref))
    return refs


def _has_pr_head_checkout(yaml_text: str) -> bool:
    lowered = yaml_text.lower()
    if "actions/checkout" not in lowered:
        return False
    return any(
        token in lowered
        for token in (
            "pull_request.head",
            "refs/pull/",
            "head.sha",
            "head.ref",
            "pull_request_target",
        )
    )


async def fetch_actions_advisories(
    client: httpx.AsyncClient,
    *,
    headers: dict[str, str],
    since_utc: datetime,
    per_page: int = 30,
    source_name: str = "github_advisories",
) -> list[RawSignalPayload]:
    """Fetch GitHub Actions ecosystem advisories with CVE, affected slugs, and version ranges."""
    resp = await client.get(
        f"{GITHUB_API_BASE}/advisories",
        headers=headers,
        params={"ecosystem": "actions", "per_page": per_page},
    )
    if resp.status_code != 200:
        return []
    items = resp.json()
    if not isinstance(items, list):
        return []

    now = datetime.now(UTC)
    effective_cutoff = min(since_utc, now - timedelta(days=_DEFAULT_ADVISORY_LOOKBACK_DAYS))
    advisories: list[RawSignalPayload] = []

    for item in items:
        if not isinstance(item, dict):
            continue
        ghsa_id = str(item.get("ghsa_id") or "").strip()
        html_url = item.get("html_url")
        summary = str(item.get("summary") or "").strip()
        published_at = _parse_iso_ts(item.get("published_at"))
        if not ghsa_id or not html_url or not summary:
            continue
        if published_at is not None and published_at < effective_cutoff:
            continue

        cve_id = str(item.get("cve_id") or "").strip() or None
        severity = normalize_advisory_severity(item.get("severity"))
        packages: list[str] = []
        affected_actions: list[str] = []
        vulnerable_ranges: list[dict[str, str | None]] = []

        for vuln in item.get("vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            pkg = vuln.get("package") or {}
            pkg_name = str(pkg.get("name") or "").strip() if isinstance(pkg, dict) else ""
            if not pkg_name:
                continue
            packages.append(pkg_name)
            if "/" in pkg_name and not pkg_name.startswith("@"):
                slug = pkg_name.lower()
                if slug not in affected_actions:
                    affected_actions.append(slug)
            vrange = str(vuln.get("vulnerable_version_range") or "").strip() or None
            patched = vuln.get("first_patched_version")
            raw_patched = (
                patched.get("identifier") if isinstance(patched, dict) else patched or ""
            )
            patched_str = str(raw_patched).strip() or None
            vulnerable_ranges.append(
                {
                    "package": pkg_name,
                    "vulnerable_version_range": vrange,
                    "first_patched_version": patched_str,
                }
            )

        primary_action = (
            affected_actions[0]
            if affected_actions
            else (packages[0] if packages else None)
        )
        primary_range = (
            vulnerable_ranges[0]["vulnerable_version_range"] if vulnerable_ranges else None
        )
        cve_label = f" ({cve_id})" if cve_id else ""

        advisories.append(
            RawSignalPayload(
                source_name=source_name,
                external_id=f"ghsa:{ghsa_id}",
                source_url=html_url,
                company_name="GitHub Actions Advisories",
                signal_type="github_actions_advisory",
                signal_category=SignalCategory.TECH_GAP,
                evidence_scope=EvidenceScope.ADVISORY,
                raw_excerpt=f"{ghsa_id}{cve_label} [{severity}] {summary}",
                structured_data={
                    "ghsa_id": ghsa_id,
                    "cve_id": cve_id,
                    "severity": severity,
                    "summary": summary,
                    "packages": packages,
                    "affected_actions": affected_actions,
                    "primary_action": primary_action,
                    "vulnerable_version_range": primary_range,
                    "vulnerable_ranges": vulnerable_ranges,
                    "affects_workflow_cve": True,
                },
                captured_at=published_at or now,
            )
        )
    return advisories


def correlate_advisories_with_workflow(
    yaml_text: str,
    candidates: list[Any],
    advisories: list[RawSignalPayload],
    *,
    file_path: str | None = None,
) -> list[dict[str, Any]]:
    """Correlate GHSA advisories with vulnerable action refs, PR-head checkouts, and AWS chains."""
    if not advisories:
        return []

    action_refs = extract_workflow_action_refs(yaml_text)
    has_pr_target = "pull_request_target" in yaml_text or any(
        getattr(c, "finding_type", None) and c.finding_type.value == "PULL_REQUEST_TARGET_EXPOSURE"
        for c in candidates
    )
    pr_head_checkout = has_pr_target and _has_pr_head_checkout(yaml_text)

    uses_aws_creds = any(slug == "aws-actions/configure-aws-credentials" for slug, _ in action_refs)
    unpinned_third_party = [
        (slug, ref)
        for slug, ref in action_refs
        if not _UNPINNED_EXTERNAL_RE.match(slug) and not _SHA40_RE.match(ref)
    ]
    aws_supply_chain_exposure = uses_aws_creds and bool(unpinned_third_party)

    workflow_path = file_path or ".github/workflows/unknown.yml"
    correlated: list[dict[str, Any]] = []
    seen_ghsa: set[str] = set()

    for adv in advisories:
        data = adv.structured_data or {}
        ghsa_id = str(data.get("ghsa_id") or "").strip()
        if not ghsa_id or ghsa_id in seen_ghsa:
            continue

        cve_id = data.get("cve_id")
        severity = normalize_advisory_severity(data.get("severity"))
        summary = str(data.get("summary") or adv.raw_excerpt or "")
        summary_lower = summary.lower()
        packages = [str(p).strip().lower() for p in (data.get("packages") or []) if p]
        vuln_ranges_map: dict[str, str | None] = {}
        for entry in data.get("vulnerable_ranges") or []:
            if isinstance(entry, dict) and entry.get("package"):
                vuln_ranges_map[str(entry["package"]).strip().lower()] = entry.get(
                    "vulnerable_version_range"
                )

        matched_action: str | None = None
        matched_ref: str | None = None
        matched_range: str | None = data.get("vulnerable_version_range")
        exploit_vector: str | None = None

        for slug, ref in action_refs:
            for pkg in packages:
                if slug == pkg or slug.startswith(pkg):
                    vrange = vuln_ranges_map.get(pkg) or matched_range
                    if _version_matches_range(ref, vrange):
                        matched_action = slug
                        matched_ref = ref
                        matched_range = vrange
                        exploit_vector = "affected_action_vulnerable_ref"
                        break
            if exploit_vector:
                break

        if exploit_vector is None and pr_head_checkout and (
            "pull_request_target" in summary_lower
            or "pwn request" in summary_lower
            or "arbitrary code execution" in summary_lower
            or "pull request" in summary_lower
            or "checkout" in summary_lower
        ):
            matched_action = "actions/checkout"
            exploit_vector = "pull_request_target_pr_head_checkout"

        if exploit_vector is None and aws_supply_chain_exposure and (
            severity in {"CRITICAL", "HIGH"}
            or "command injection" in summary_lower
            or "token" in summary_lower
            or "credential" in summary_lower
        ):
            matched_action = unpinned_third_party[0][0]
            matched_ref = unpinned_third_party[0][1]
            exploit_vector = "aws_credentials_unpinned_supply_chain"

        if exploit_vector is not None:
            seen_ghsa.add(ghsa_id)
            correlated.append(
                {
                    "ghsa_id": ghsa_id,
                    "cve_id": cve_id,
                    "affected_action": matched_action,
                    "affected_ref": matched_ref,
                    "vulnerable_version_range": matched_range,
                    "workflow_path": workflow_path,
                    "exploit_vector": exploit_vector,
                    "severity": severity,
                    "summary": summary,
                    "html_url": str(adv.source_url),
                    "packages": packages,
                    "matched_reason": f"{exploit_vector}:{matched_action}",
                }
            )

    return correlated


class GitHubAdvisoriesConnector(BaseConnector):
    """Dedicated connector polling newly disclosed GitHub Actions Security Advisories."""

    source_name = "github_advisories"

    def __init__(
        self,
        token: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 20.0,
        per_page: int = 30,
    ) -> None:
        self._token = settings.GITHUB_TOKEN if token is None else token
        self._transport = transport
        self._timeout = timeout
        self._per_page = per_page

    def _build_headers(self) -> dict[str, str]:
        headers = {
            "User-Agent": _USER_AGENT,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    async def fetch_new(self, since: datetime) -> list[RawSignalPayload]:
        """Fetch newly disclosed GitHub Actions GHSAs with CVE & version-range metadata."""
        since_utc = since.replace(tzinfo=UTC) if since.tzinfo is None else since.astimezone(UTC)
        async with httpx.AsyncClient(
            transport=self._transport,
            timeout=self._timeout,
            headers=self._build_headers(),
        ) as client:
            return await fetch_actions_advisories(
                client,
                headers=self._build_headers(),
                since_utc=since_utc,
                per_page=self._per_page,
                source_name=self.source_name,
            )
