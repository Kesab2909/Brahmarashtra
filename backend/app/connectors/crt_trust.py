"""Certificate Transparency (`crt.sh` + Cert Spotter fallback) `trust.*` connector."""

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from app.connectors.base import BaseConnector, RawSignalPayload
from app.db.models import EvidenceScope, SignalCategory
from app.pipeline.normalizer import is_aggregator_domain, normalize_domain

CRT_SH_URL = "https://crt.sh/?q=trust.%25&output=json"
CERTSPOTTER_URL = (
    "https://api.certspotter.com/v1/issuances?domain=trust&include_subdomains=true&expand=dns_names"
)
URLSCAN_TRUST_URL = "https://urlscan.io/api/v1/search/?q=page.domain:trust.*&size=50"
DEFAULT_TRUST_PROBE_DOMAINS: tuple[str, ...] = (
    "modal.com",
    "posthog.com",
    "clerk.com",
    "supabase.com",
    "linear.app",
    "vercel.com",
    "ramp.com",
    "brex.com",
    "replit.com",
    "anthropic.com",
    "sentry.io",
    "snyk.io",
    "chainguard.dev",
    "tailscale.com",
    "render.com",
    "datadoghq.com",
)
_USER_AGENT = "ProjectBrahmastra-EngineA/0.1 (passive-ct-observer)"

NOISE_DOMAINS: frozenset[str] = frozenset(
    {
        "amazonaws.com",
        "cloudfront.net",
        "azurewebsites.net",
        "herokuapp.com",
        "vercel.app",
        "netlify.app",
        "github.io",
        "fastly.net",
        "akamaized.net",
        "cloudflare.com",
        "cloudflare.net",
        "vanta.com",
        "drata.com",
        "sprinto.com",
        "safe.base",
        "safebase.io",
        "trustpage.com",
    }
)


def _is_noise_domain(hostname: str, root_domain: str | None) -> bool:
    """Return True if hostname or normalized root belongs to CDN/hosting/GRC noise."""
    candidates = [hostname.lower().strip(".")]
    if root_domain:
        candidates.append(root_domain.lower().strip("."))
    for host in candidates:
        if any(host == noise or host.endswith(f".{noise}") for noise in NOISE_DOMAINS):
            return True
    return is_aggregator_domain(root_domain)


def _parse_crt_timestamp(raw: Any) -> datetime | None:
    """Parse crt.sh or Cert Spotter ISO timestamp into timezone-aware UTC datetime."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    cleaned = raw.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _extract_trust_names(entry: dict[str, Any]) -> list[str]:
    """Extract unique `trust.*` hostnames from common_name, name_value, and dns_names."""
    raw_names: list[str] = []
    common_name = entry.get("common_name")
    if isinstance(common_name, str):
        raw_names.append(common_name)
    name_value = entry.get("name_value")
    if isinstance(name_value, str):
        raw_names.extend(name_value.splitlines())
    dns_names = entry.get("dns_names")
    if isinstance(dns_names, list):
        raw_names.extend(str(name) for name in dns_names if isinstance(name, str))

    results: list[str] = []
    seen: set[str] = set()
    for candidate in raw_names:
        host = candidate.strip().lower().lstrip("*.")
        if host.startswith("trust.") and host not in seen:
            seen.add(host)
            results.append(host)
    return results


def _extract_issuer_name(entry: dict[str, Any]) -> str:
    """Extract issuer display string from crt.sh or Cert Spotter issuance payload."""
    direct = entry.get("issuer_name")
    if isinstance(direct, str) and direct.strip():
        return direct.strip()
    issuer_obj = entry.get("issuer")
    if isinstance(issuer_obj, dict):
        name = issuer_obj.get("name") or issuer_obj.get("friendly_name")
        if isinstance(name, str) and name.strip():
            return name.strip()
    elif isinstance(issuer_obj, str) and issuer_obj.strip():
        return issuer_obj.strip()
    return "Unknown CA"


class CrtTrustConnector(BaseConnector):
    """Passive CT log connector observing newly issued `trust.<domain>` SSL certs."""

    source_name = "crt_trust"

    def __init__(
        self,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 15.0,
        endpoint: str = CRT_SH_URL,
        fallback_endpoint: str = CERTSPOTTER_URL,
        urlscan_endpoint: str = URLSCAN_TRUST_URL,
        probe_domains: tuple[str, ...] | list[str] | None = None,
    ) -> None:
        self._transport = transport
        self._timeout = timeout
        self._endpoint = endpoint
        self._fallback_endpoint = fallback_endpoint
        self._urlscan_endpoint = urlscan_endpoint
        self._probe_domains = (
            tuple(probe_domains)
            if probe_domains is not None
            else (DEFAULT_TRUST_PROBE_DOMAINS if transport is None else ())
        )

    async def _fetch_urlscan_and_domain_ct(
        self, client: httpx.AsyncClient
    ) -> tuple[list[Any], str]:
        """Fallback to urlscan.io `trust.*` index and per-domain CertSpotter issuances."""
        entries: list[dict[str, Any]] = []
        provider = "urlscan"

        if self._urlscan_endpoint:
            try:
                resp = await client.get(self._urlscan_endpoint)
                if resp.status_code == 200:
                    data = resp.json()
                    for item in data.get("results", []) if isinstance(data, dict) else []:
                        if not isinstance(item, dict):
                            continue
                        task = item.get("task") or {}
                        page = item.get("page") or {}
                        tags = [str(t).lower() for t in (task.get("tags") or [])]
                        if "spoof" in tags or "phishing" in tags:
                            continue
                        host = str(page.get("domain") or task.get("domain") or "").strip().lower()
                        if not host.startswith("trust."):
                            continue
                        # Reject multi-nested test/random subdomains like a.b.trust.x.com
                        if len(host.split(".")) > 4:
                            continue
                        entries.append(
                            {
                                "id": task.get("uuid") or item.get("_id"),
                                "common_name": host,
                                "name_value": host,
                                "not_before": task.get("time") or page.get("tlsValidFrom"),
                                "issuer_name": page.get("tlsIssuer") or "Public CT / TLS",
                            }
                        )
            except (httpx.HTTPError, ValueError):
                pass

        if self._probe_domains:
            sem = asyncio.Semaphore(6)

            async def _probe_domain(dom: str) -> list[dict[str, Any]]:
                async with sem:
                    try:
                        cs_resp = await client.get(
                            "https://api.certspotter.com/v1/issuances",
                            params={
                                "domain": dom,
                                "include_subdomains": "true",
                                "expand": "dns_names",
                            },
                        )
                        if cs_resp.status_code == 200:
                            data = cs_resp.json()
                            if isinstance(data, list):
                                return [e for e in data if isinstance(e, dict)]
                    except (httpx.HTTPError, ValueError):
                        pass
                    return []

            per_domain_results = await asyncio.gather(
                *(_probe_domain(dom) for dom in self._probe_domains)
            )
            for batch in per_domain_results:
                for entry in batch:
                    if _extract_trust_names(entry):
                        entries.append(entry)
                        if provider == "urlscan":
                            provider = "urlscan+certspotter"

        return entries, provider

    async def _fetch_entries(self, client: httpx.AsyncClient) -> tuple[list[Any], str]:
        """Fetch raw CT entries from crt.sh, falling back to Cert Spotter / urlscan on failure."""
        response: httpx.Response | None = None
        last_exc: Exception | None = None

        for attempt in range(3):
            try:
                response = await client.get(self._endpoint)
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last_exc = exc
                response = None
                if self._transport is None and attempt < 2:
                    await asyncio.sleep(1.0 * (attempt + 1))
                continue

            if response.status_code == 200:
                data = response.json()
                return (data if isinstance(data, list) else []), "crt.sh"

            if response.status_code not in {429, 502, 503, 504} or attempt == 2:
                break
            if self._transport is None:
                await asyncio.sleep(1.0 * (attempt + 1))

        should_fallback = last_exc is not None or (
            response is not None and response.status_code in {429, 502, 503, 504}
        )
        if should_fallback and self._fallback_endpoint:
            try:
                fb_resp = await client.get(self._fallback_endpoint)
                if fb_resp.status_code == 200:
                    fb_data = fb_resp.json()
                    return (fb_data if isinstance(fb_data, list) else []), "certspotter"
            except httpx.HTTPError:
                pass

        if should_fallback:
            return await self._fetch_urlscan_and_domain_ct(client)

        if response is not None:
            response.raise_for_status()
        if last_exc is not None:
            raise last_exc
        return [], "crt.sh"

    async def fetch_new(self, since: datetime) -> list[RawSignalPayload]:
        """Fetch deduplicated `trust.<domain>` certs issued within the last 7 days."""
        since_utc = since.replace(tzinfo=UTC) if since.tzinfo is None else since.astimezone(UTC)
        now = datetime.now(UTC)
        cutoff = max(since_utc, now - timedelta(days=7))

        async with httpx.AsyncClient(
            transport=self._transport,
            timeout=self._timeout,
            headers={"User-Agent": _USER_AGENT, "Accept": "application/json"},
        ) as client:
            entries, ct_provider = await self._fetch_entries(client)
            payloads = self._build_payloads(entries, ct_provider, cutoff, now)
            if not payloads and ct_provider == "crt.sh" and self._transport is None:
                fb_entries, fb_provider = await self._fetch_urlscan_and_domain_ct(client)
                payloads = self._build_payloads(fb_entries, fb_provider, cutoff, now)
        return payloads

    def _build_payloads(
        self,
        entries: list[Any],
        ct_provider: str,
        cutoff: datetime,
        now: datetime,
    ) -> list[RawSignalPayload]:
        payloads: list[RawSignalPayload] = []
        seen_domains: set[str] = set()

        for entry in entries:
            if not isinstance(entry, dict):
                continue
            not_before = _parse_crt_timestamp(
                entry.get("not_before") or entry.get("entry_timestamp")
            )
            if not_before is None or not_before < cutoff:
                continue

            for trust_host in _extract_trust_names(entry):
                if len(trust_host.split(".")) < 3:
                    continue
                root_domain = normalize_domain(trust_host)
                if (
                    root_domain is None
                    or root_domain == trust_host
                    or _is_noise_domain(trust_host, root_domain)
                ):
                    continue
                if root_domain in seen_domains:
                    continue
                seen_domains.add(root_domain)

                crt_id = entry.get("id")
                issuer = _extract_issuer_name(entry)
                if crt_id is not None and ct_provider == "crt.sh":
                    source_url = f"https://crt.sh/?id={crt_id}"
                elif crt_id is not None and ct_provider == "certspotter":
                    source_url = f"https://api.certspotter.com/v1/issuances/{crt_id}"
                elif crt_id is not None and "urlscan" in ct_provider and "-" in str(crt_id):
                    source_url = f"https://urlscan.io/result/{crt_id}/"
                elif crt_id is not None and "certspotter" in ct_provider:
                    source_url = f"https://api.certspotter.com/v1/issuances/{crt_id}"
                else:
                    source_url = f"https://{trust_host}"

                company_label = root_domain.split(".", 1)[0].replace("-", " ").title()
                cert_age_days = round(max(0.0, (now - not_before).total_seconds() / 86400.0), 2)

                payloads.append(
                    RawSignalPayload(
                        source_name=self.source_name,
                        external_id=str(crt_id or f"{root_domain}:{not_before.isoformat()}"),
                        source_url=source_url,
                        company_name=company_label,
                        domain_hint=root_domain,
                        signal_type="new_trust_subdomain_cert",
                        signal_category=SignalCategory.COMMERCIAL_TRIGGER,
                        evidence_scope=EvidenceScope.TRUST_CERT,
                        raw_excerpt=(
                            f"CT log SSL certificate issued for {trust_host} "
                            f"(issuer: {issuer})"
                        ),
                        structured_data={
                            "common_name": trust_host,
                            "root_domain": root_domain,
                            "cert_id": crt_id,
                            "issuer_name": issuer,
                            "ct_provider": ct_provider,
                            "not_before": not_before.isoformat(),
                            "cert_age_days": cert_age_days,
                        },
                        captured_at=not_before,
                    )
                )

        return payloads
