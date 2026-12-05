"""Deterministic normalization utilities for domains, org slugs, and company names."""

import re
from urllib.parse import urlparse

STRIP_SUBDOMAIN_PREFIXES: tuple[str, ...] = (
    "www.",
    "trust.",
    "security.",
    "status.",
    "jobs.",
    "careers.",
    "api.",
    "app.",
    "docs.",
)

AGGREGATOR_DOMAINS: frozenset[str] = frozenset(
    {
        "github.com",
        "gist.github.com",
        "raw.githubusercontent.com",
        "lever.co",
        "greenhouse.io",
        "ashbyhq.com",
        "crt.sh",
        "certspotter.com",
        "urlscan.io",
        "upwork.com",
        "contra.com",
        "fiverr.com",
        "peopleperhour.com",
        "bark.com",
        "kolabtree.com",
        "news.ycombinator.com",
        "ycombinator.com",
        "workatastartup.com",
        "workingnomads.com",
        "devo.zone",
        "startup.jobs",
        "weworkremotely.com",
        "remoteok.com",
        "remoteok.io",
        "remotive.com",
        "remotive.io",
        "himalayas.app",
        "foorilla.com",
        "remoterocketship.com",
        "jobsforge.io",
        "lobste.rs",
        "linkedin.com",
        "wellfound.com",
        "angel.co",
        "reddit.com",
        "clutch.co",
        "vanta.com",
        "drata.com",
        "sprinto.com",
        "amazonaws.com",
        "a2z.com",
        "sec.gov",
        "codeur.com",
        "freelance.de",
        "infojobs.net",
        "infojobs.it",
        "infojobs.es",
        "addlance.com",
        "freelance.nl",
    }
)

_LEGAL_SUFFIXES: frozenset[str] = frozenset(
    {
        "inc",
        "incorporated",
        "ltd",
        "limited",
        "llc",
        "corp",
        "corporation",
        "gmbh",
        "co",
        "plc",
        "pty",
    }
)

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_TLD_RE = re.compile(r"^[a-z]{2,63}$")
_GITHUB_RESERVED_SEGMENTS: frozenset[str] = frozenset(
    {
        "orgs",
        "users",
        "topics",
        "search",
        "marketplace",
        "settings",
        "explore",
        "sponsors",
        "features",
        "enterprise",
        "pricing",
        "login",
        "join",
    }
)
_GITHUB_SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?$")
_LINKEDIN_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]*[a-z0-9]$|^[a-z0-9]$")


def is_aggregator_domain(domain: str | None) -> bool:
    """Return True when a normalized domain belongs to a known platform/aggregator."""
    if not domain:
        return False
    host = domain.lower().strip(".")
    return any(host == agg or host.endswith(f".{agg}") for agg in AGGREGATOR_DOMAINS)


def normalize_domain(raw: str | None) -> str | None:
    """Normalize a URL or hostname into a lowercase root domain or return None."""
    if raw is None:
        return None
    candidate = raw.strip().lower()
    if not candidate or " " in candidate:
        return None

    # Prepend scheme if missing so urlparse consistently populates netloc.
    to_parse = candidate if "://" in candidate else f"http://{candidate}"
    parsed = urlparse(to_parse)
    host = parsed.netloc or parsed.path.split("/", 1)[0]

    # Strip userinfo and port if present.
    if "@" in host:
        host = host.rsplit("@", 1)[-1]
    if ":" in host:
        host = host.split(":", 1)[0]

    host = host.strip(".")
    if not host or "." not in host:
        return None

    # Iteratively strip non-canonical subdomain prefixes while keeping at least 2 labels.
    changed = True
    while changed:
        changed = False
        labels = host.split(".")
        if len(labels) <= 2:
            break
        for prefix in STRIP_SUBDOMAIN_PREFIXES:
            if host.startswith(prefix):
                host = host[len(prefix) :]
                changed = True
                break

    labels = host.split(".")
    if len(labels) < 2:
        return None
    if not all(_DOMAIN_LABEL_RE.match(label) for label in labels):
        return None
    if not _TLD_RE.match(labels[-1]):
        return None

    return host


def normalize_github_org(raw: str | None) -> str | None:
    """Extract lowercase GitHub organization/owner slug from a URL or org/repo string."""
    if raw is None:
        return None
    candidate = raw.strip().lower()
    if not candidate:
        return None

    if "://" in candidate or candidate.startswith("github.com/") or candidate.startswith(
        "www.github.com/"
    ):
        to_parse = candidate if "://" in candidate else f"https://{candidate}"
        parsed = urlparse(to_parse)
        host = parsed.netloc.split(":", 1)[0]
        if host not in {"github.com", "www.github.com"}:
            return None
        parts = [p for p in parsed.path.split("/") if p]
        if not parts:
            return None
        if parts[0] in {"orgs", "users"}:
            slug = parts[1] if len(parts) > 1 else ""
        elif parts[0] in _GITHUB_RESERVED_SEGMENTS:
            return None
        else:
            slug = parts[0]
    else:
        slug = candidate.lstrip("@").split("/", 1)[0]

    slug = slug.removesuffix(".git").strip()
    if not slug or not _GITHUB_SLUG_RE.match(slug):
        return None
    return slug


def normalize_linkedin_slug(raw: str | None) -> str | None:
    """Extract lowercase company slug from a LinkedIn company URL or raw slug."""
    if raw is None:
        return None
    candidate = raw.strip().lower()
    if not candidate:
        return None

    if "://" in candidate or "linkedin.com" in candidate:
        to_parse = candidate if "://" in candidate else f"https://{candidate}"
        parsed = urlparse(to_parse)
        host = parsed.netloc.split(":", 1)[0]
        if host != "linkedin.com" and not host.endswith(".linkedin.com"):
            return None
        parts = [p for p in parsed.path.split("/") if p]
        if len(parts) >= 2 and parts[0] == "company":
            slug = parts[1]
        else:
            return None
    else:
        if "/" in candidate:
            return None
        slug = candidate

    slug = slug.strip("/")
    if not slug or not _LINKEDIN_SLUG_RE.match(slug):
        return None
    return slug


def normalize_company_name(raw: str) -> str:
    """Normalize a company name by lowercasing and stripping trailing legal suffixes."""
    collapsed = " ".join(raw.lower().strip().split())
    if not collapsed:
        return ""

    tokens = collapsed.split(" ")
    while len(tokens) > 1:
        cleaned_last = tokens[-1].strip(".,")
        if cleaned_last in _LEGAL_SUFFIXES:
            tokens.pop()
            # Also strip trailing punctuation left on the preceding token (e.g., "Acme,")
            tokens[-1] = tokens[-1].rstrip(",.")
        else:
            break

    return " ".join(tokens).strip(" .,")
