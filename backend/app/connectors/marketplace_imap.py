"""Compliant 20-domain marketplace, Blogtrottr RSS digest, and F5Bot sniper IMAP ingestion."""

import asyncio
import email
import hashlib
import html as html_lib
import imaplib
import re
from datetime import UTC, datetime
from email.header import decode_header
from email.message import Message
from email.utils import parseaddr, parsedate_to_datetime
from html.parser import HTMLParser
from urllib.parse import parse_qsl, unquote, urlencode, urlparse, urlunparse

from app.config import settings
from app.connectors.base import BaseConnector, RawSignalPayload
from app.db.models import EvidenceScope, SignalCategory

STACK_KEYWORDS: tuple[str, ...] = (
    "GitHub Actions",
    "OIDC",
    "AWS",
    "Terraform",
    "Checkov",
    "Trivy",
    "SOC 2",
    "AWS IAM",
    "DevOps",
    "DevSecOps",
    "Zizmor",
)

ALERT_DOMAIN_TAGS: dict[str, str] = {
    "upwork.com": "upwork",
    "contra.com": "contra",
    "wellfound.com": "wellfound",
    "angel.co": "wellfound",
    "peopleperhour.com": "peopleperhour",
    "bark.com": "bark",
    "kolabtree.com": "kolabtree",
    "kolabtreeadmin.com": "kolabtree",
    "workatastartup.com": "workatastartup",
    "ycombinator.com": "workatastartup",
    "workingnomads.com": "workingnomads",
    "devo.zone": "devo_zone",
    "startup.jobs": "startup_jobs",
    "f5bot.com": "f5bot",
    "blogtrottr.com": "blogtrottr",
    "himalayas.app": "himalayas",
    "weworkremotely.com": "weworkremotely",
    "remoteok.com": "remoteok",
    "remoteok.io": "remoteok",
    "remotive.com": "remotive",
    "remotive.io": "remotive",
    "foorilla.com": "foorilla",
    "remoterocketship.com": "remoterocketship",
    "jobsforge.io": "jobsforge",
    "codeur.com": "codeur",
    "freelance.de": "freelance_de",
    "infojobs.net": "infojobs",
    "infojobs.it": "infojobs",
    "infojobs.es": "infojobs",
    "addlance.com": "addlance",
    "freelance.nl": "freelance_nl",
    "linkedin.com": "linkedin",
    "fiverr.com": "fiverr",
    "reddit.com": "f5bot_reddit",
    "news.ycombinator.com": "f5bot_hn",
    "lobste.rs": "f5bot_lobsters",
}

BOARD_DISPLAY_NAMES: dict[str, str] = {
    "upwork": "Upwork",
    "contra": "Contra",
    "wellfound": "Wellfound",
    "peopleperhour": "PeoplePerHour",
    "bark": "Bark",
    "kolabtree": "Kolabtree",
    "workatastartup": "Work at a Startup",
    "workingnomads": "Working Nomads",
    "devo_zone": "Devo.zone",
    "startup_jobs": "Startup.jobs",
    "f5bot": "F5Bot",
    "f5bot_reddit": "Reddit",
    "f5bot_hn": "Hacker News",
    "f5bot_lobsters": "Lobsters",
    "blogtrottr": "Blogtrottr",
    "himalayas": "Himalayas",
    "weworkremotely": "We Work Remotely",
    "remoteok": "Remote OK",
    "remotive": "Remotive",
    "foorilla": "Foorilla",
    "remoterocketship": "Remote Rocketship",
    "jobsforge": "JobsForge",
    "codeur": "Codeur.com",
    "freelance_de": "freelance.de",
    "infojobs": "InfoJobs",
    "addlance": "AddLance",
    "freelance_nl": "freelance.nl",
    "linkedin": "LinkedIn",
    "fiverr": "Fiverr",
}

SNIPER_PLATFORMS: frozenset[str] = frozenset(
    {
        "upwork",
        "contra",
        "peopleperhour",
        "bark",
        "kolabtree",
        "codeur",
        "freelance_de",
        "infojobs",
        "addlance",
        "freelance_nl",
        "f5bot",
        "f5bot_reddit",
        "f5bot_hn",
        "f5bot_lobsters",
    }
)

_BOARD_HINT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bremote\s*ok\b", re.IGNORECASE), "remoteok"),
    (re.compile(r"\bremotive\b", re.IGNORECASE), "remotive"),
    (re.compile(r"\bhimalayas\b", re.IGNORECASE), "himalayas"),
    (re.compile(r"\bwe\s*work\s*remotely\b", re.IGNORECASE), "weworkremotely"),
    (re.compile(r"\bworking\s*nomads\b", re.IGNORECASE), "workingnomads"),
    (re.compile(r"\bdevo\.?zone\b", re.IGNORECASE), "devo_zone"),
    (re.compile(r"\bstartup\.?jobs\b", re.IGNORECASE), "startup_jobs"),
    (re.compile(r"\bwellfound\b", re.IGNORECASE), "wellfound"),
    (re.compile(r"\bwork\s*at\s*a\s*startup\b", re.IGNORECASE), "workatastartup"),
    (re.compile(r"\bcodeur(?:\.com)?\b", re.IGNORECASE), "codeur"),
    (re.compile(r"\bfreelance\.de\b", re.IGNORECASE), "freelance_de"),
    (re.compile(r"\binfojobs(?:\.(?:net|it|es))?\b", re.IGNORECASE), "infojobs"),
    (re.compile(r"\baddlance(?:\.com)?\b", re.IGNORECASE), "addlance"),
    (re.compile(r"\bfreelance\.nl\b", re.IGNORECASE), "freelance_nl"),
    (re.compile(r"\bfiverr(?:\.com)?\b", re.IGNORECASE), "fiverr"),
)

_TRACKING_PARAMS: frozenset[str] = frozenset(
    {
        "utm_source",
        "utm_medium",
        "utm_campaign",
        "utm_content",
        "utm_term",
        "ref",
        "mc_cid",
        "mc_eid",
        "fbclid",
        "gclid",
        "trk",
        "source",
    }
)
_LINKEDIN_TRACKING_PARAMS: frozenset[str] = frozenset(
    {
        "trackingid",
        "refid",
        "midtoken",
        "midsig",
        "trkemail",
        "eid",
        "otptoken",
        "lipi",
        "originalsubdomain",
    }
)
_REDIRECT_QUERY_KEYS: frozenset[str] = frozenset(
    {"u", "url", "target", "redirect", "redirect_url", "dest", "destination", "link"}
)

_JOB_URL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"https?://(?:www\.)?upwork\.com/(?:jobs|ab/proposals/job|nx/(?:search/)?jobs)/[^\s\"'<>)]+",
        re.IGNORECASE,
    ),
    re.compile(
        r"https?://(?:www\.)?contra\.com/(?:opportunity|opportunities|p|project)/[^\s\"'<>)]+",
        re.IGNORECASE,
    ),
    re.compile(
        r"https?://(?:www\.)?(?:wellfound\.com|angel\.co)/jobs/[^\s\"'<>)]+",
        re.IGNORECASE,
    ),
    re.compile(
        r"https?://(?:www\.)?peopleperhour\.com/(?:freelance-jobs|job)/[^\s\"'<>)]+",
        re.IGNORECASE,
    ),
    re.compile(
        r"https?://(?:www\.)?bark\.com/(?:en/[^/]+/)?(?:sellers|leads|projects)/[^\s\"'<>)]+",
        re.IGNORECASE,
    ),
    re.compile(
        r"https?://(?:www\.)?kolabtree\.com/(?:project|projects|job)/[^\s\"'<>)]+",
        re.IGNORECASE,
    ),
    re.compile(
        r"https?://(?:www\.)?workatastartup\.com/(?:jobs|companies)/[^\s\"'<>)]+",
        re.IGNORECASE,
    ),
    re.compile(
        r"https?://(?:www\.)?workingnomads\.com/jobs?/[^\s\"'<>)]+",
        re.IGNORECASE,
    ),
    re.compile(
        r"https?://(?:www\.)?devo\.zone/jobs?/[^\s\"'<>)]+",
        re.IGNORECASE,
    ),
    re.compile(
        r"https?://(?:www\.)?startup\.jobs/(?!account|login|signup|pricing)[^\s\"'<>)?]+",
        re.IGNORECASE,
    ),
    re.compile(
        r"https?://(?:www\.)?himalayas\.app/(?:companies/[^/]+/jobs|jobs)/[^\s\"'<>)]+",
        re.IGNORECASE,
    ),
    re.compile(
        r"https?://(?:www\.)?weworkremotely\.com/(?:remote-jobs|listings)/[^\s\"'<>)]+",
        re.IGNORECASE,
    ),
    re.compile(
        r"https?://(?:www\.)?remoteok\.(?:com|io)/(?:remote-jobs|l)/[^\s\"'<>)]+",
        re.IGNORECASE,
    ),
    re.compile(
        r"https?://(?:www\.)?remotive\.(?:com|io)/remote-jobs/[^\s\"'<>)]+",
        re.IGNORECASE,
    ),
    re.compile(
        r"https?://(?:www\.)?codeur\.com/projects?/[^\s\"'<>)]+",
        re.IGNORECASE,
    ),
    re.compile(
        r"https?://(?:www\.)?freelance\.de/(?:projekte|projekt|jobs?)/[^\s\"'<>)]+",
        re.IGNORECASE,
    ),
    re.compile(
        r"https?://(?:www\.)?infojobs\.(?:net|it|es)/(?!login|register|signup|account)[^\s\"'<>)]+",
        re.IGNORECASE,
    ),
    re.compile(
        r"https?://(?:www\.)?addlance\.com/(?:progetti|progetto|projects?|jobs?)/[^\s\"'<>)]+",
        re.IGNORECASE,
    ),
    re.compile(
        r"https?://(?:www\.)?freelance\.nl/(?:opdrachten|opdracht|projecten|projects?)/[^\s\"'<>)]+",
        re.IGNORECASE,
    ),
    re.compile(
        r"https?://(?:www\.)?fiverr\.com/(?!login|register|signup|join)[^\s\"'<>)]+",
        re.IGNORECASE,
    ),
    re.compile(
        r"https?://(?:www\.|old\.)?reddit\.com/r/[^/]+/comments/[^\s\"'<>)]+",
        re.IGNORECASE,
    ),
    re.compile(
        r"https?://news\.ycombinator\.com/item\?id=\d+",
        re.IGNORECASE,
    ),
    re.compile(
        r"https?://lobste\.rs/s/[^\s\"'<>)]+",
        re.IGNORECASE,
    ),
    re.compile(
        r"https?://(?:[a-z0-9-]+\.)?linkedin\.com/(?:comm/)?jobs/view/[^\s\"'<>)]+",
        re.IGNORECASE,
    ),
)

_BUDGET_RE = re.compile(
    r"(?:(?:est\.?\s*budget|budget|fixed[- ]price|hourly(?:\s*rate)?|rate)\s*:\s*)?"
    r"\$\s?\d[\d,]*(?:\.\d{1,2})?(?:\s*[-–—to]+\s*\$\s?\d[\d,]*(?:\.\d{1,2})?)?"
    r"(?:\s*(?:/hr|per\s+hour|usd|fixed))?",
    re.IGNORECASE,
)
_GENERIC_CTA_RE = re.compile(
    r"^(view\s+job(?:\s+on\s+linkedin)?|apply(?:\s+now|\s+on\s+company\s+website)?|"
    r"easy\s+apply|open\s+in\s+\w+|see\s+details|view\s+opportunity|"
    r"view\s+lead|read\s+more|click\s+here|activate\s+account|confirm\s+my\s+job\s+alerts|"
    r"browse\s+startup\s+jobs|see\s+(?:all|more)\s+jobs|view\s+all\s+jobs|"
    r"manage\s+(?:job\s+)?alerts)$",
    re.IGNORECASE,
)
_BOILERPLATE_URL_RE = re.compile(
    r"(?:unsubscribe|opt[-_]?out|preferences|manage[-_]?alerts|privacy|terms|"
    r"help\.|support\.|mailto:|tel:|facebook\.com|instagram\.com|youtube\.com|"
    r"twitter\.com/|x\.com/|pinterest\.|tiktok\.com/|threads\.net/|licdn\.com/|"
    r"(?:[a-z0-9-]+\.)?linkedin\.com/(?:company|in|school|feed|mynetwork|messaging|"
    r"notifications|sales|talent|learning|legal|help|psettings|e/|comm/psettings|"
    r"(?:comm/)?jobs/(?:search|alerts|collections))|"
    r"/verify(?:email)?|/confirm(?:_email|ation)?|"
    r"/activate|/dash\b|/guides\b|/tiers\b|/pricing\b|/premium|/login\b|/signin\b|"
    r"/signup\b|/register\b|/account/|/settings\b|/billing\b|/otp\b|[?&]magic=|"
    r"\.(?:png|jpe?g|gif|svg|webp|css|ico)(?:$|\?))",
    re.IGNORECASE,
)
_NON_JOB_EMAIL_SUBJECT_RE = re.compile(
    r"(?:verify\s+your\s+email|confirm\s+your\s+(?:email|subscription)|"
    r"action\s+required\s*[-–:]\s*confirm|activate\s+your\s+account|"
    r"^welcome\s+to\s+|otp\s+verification\s+code|suspicious\s+activity\s+detected|"
    r"alert\s+limit\s+reached|your\s+alert\s+is\s+active\s+again|"
    r"congratulations\s+on\s+joining|stay\s+visible\s+and\s+respond\s+fast)",
    re.IGNORECASE,
)
_SENDER_SUBDOMAIN_PREFIX_RE = re.compile(
    r"^(?:mail|email|cmail|alerts|notifications|notify|noreply|no-reply|digest|bounce|mg)\.",
    re.IGNORECASE,
)
_MAILTRACK_CL0_RE = re.compile(r"/CL0/(https?%3A%2F%2F[^/]+)", re.IGNORECASE)
_F5BOT_HIT_LINE_RE = re.compile(
    r"^(?:Reddit\s+(?:Posts|Comments)\s*\([^)]+\)|Hacker\s*News(?:\s+Comments)?|Lobsters)\s*:\s*"
    r"['\"](.+?)['\"]\s+by\s+\S+$",
    re.IGNORECASE,
)


_LINKEDIN_PREAMBLE_RE = re.compile(
    r"^(?:your\s+job\s+alert|new\s+jobs?\s+(?:for|in|match)|jobs?\s+matching|"
    r"top\s+job\s+picks|daily\s+job\s+alert|\d+\s+new\s+jobs?\b|"
    r"linkedin\s+corporation|you\s+are\s+receiving|view\s+job\s*:|apply\s*:)",
    re.IGNORECASE,
)
_LINKEDIN_BADGE_RE = re.compile(
    r"^(?:actively\s+recruiting|be\s+an\s+early\s+applicant|promoted|reposted|"
    r"fast\s+growing|top\s+applicant|see\s+who\s+you\s+know|"
    r"full-time|part-time|contract|temporary|internship|"
    r"\d+\+?\s+(?:connections?|alumni|applicants?|employees?|followers?)\b|"
    r"(?:posted|reposted)\s+\d+\s+\w+\s+ago|"
    r"(?:£|\$|€)\s?\d[\d,.]*(?:k|m)?(?:/(?:yr|hr|month))?(?:\s*[-–—]\s*(?:£|\$|€)\s?\d[\d,.]*(?:k|m)?(?:/(?:yr|hr|month))?)?)$",
    re.IGNORECASE,
)
_LINKEDIN_LOCATION_RE = re.compile(
    r"^(?:remote|hybrid|on-?site|"
    r"(?:united\s+states|united\s+kingdom|canada|germany|france|india|netherlands|"
    r"spain|italy|australia|singapore|ireland|europe|emea|north\s+america)"
    r"(?:\s*\((?:remote|hybrid|on-?site)\))?|"
    r"[^,·|]+,\s*[A-Z]{2}(?:\s*\((?:remote|hybrid|on-?site)\))?|"
    r"[^,·|]+,\s*(?:[^,·|]+,\s*)?(?:united\s+states|united\s+kingdom|canada|germany|france|india|netherlands|spain|italy|australia|singapore|ireland|switzerland|sweden|poland|brazil|japan|israel)"
    r"(?:\s*\((?:remote|hybrid|on-?site)\))?|"
    r"greater\s+.+\s+area|.+\s+metropolitan\s+area)$",
    re.IGNORECASE,
)
_LINKEDIN_SUFFIX_WORKPLACE_RE = re.compile(
    r"\s+\((?:remote|hybrid|on-?site)\)\s*$",
    re.IGNORECASE,
)


class _HtmlLinkAndTextParser(HTMLParser):
    """Extract visible text lines, headings, and `(href, anchor_text)` pairs from HTML."""

    def __init__(self) -> None:
        super().__init__()
        self._skip_depth = 0
        self._current_href: str | None = None
        self._current_link_text: list[str] = []
        self._current_link_start_part: int = 0
        self._last_link_end_part: int = 0
        self._current_heading_tag: str | None = None
        self._current_heading_text: list[str] = []
        self._text_parts: list[str] = []
        self.links: list[tuple[str, str]] = []
        self.link_details: list[tuple[str, str, list[str], int, int]] = []
        self.headings: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        if tag_lower in {"style", "script"}:
            self._skip_depth += 1
            return
        if tag_lower in {"br", "p", "div", "tr", "li", "h1", "h2", "h3", "h4"}:
            self._text_parts.append("\n")
            if self._current_href is not None:
                self._current_link_text.append("\n")
        if tag_lower in {"title", "h1", "h2", "h3"}:
            self._current_heading_tag = tag_lower
            self._current_heading_text = []
        if tag_lower == "a":
            attr_map = {k.lower(): v for k, v in attrs if v}
            if "href" in attr_map:
                self._current_href = attr_map["href"].strip()
                self._current_link_text = []
                self._current_link_start_part = len(self._text_parts)

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        if self._current_heading_tag is not None:
            self._current_heading_text.append(data)
        if self._current_heading_tag != "title":
            self._text_parts.append(data)
        if self._current_href is not None:
            self._current_link_text.append(data)

    def handle_endtag(self, tag: str) -> None:
        tag_lower = tag.lower()
        if tag_lower in {"style", "script"} and self._skip_depth > 0:
            self._skip_depth -= 1
            return
        if tag_lower == self._current_heading_tag:
            heading = html_lib.unescape(" ".join("".join(self._current_heading_text).split()))
            if heading:
                self.headings.append(heading)
            self._current_heading_tag = None
            self._current_heading_text = []
        if tag_lower in {"p", "div", "tr", "li", "h1", "h2", "h3", "h4"}:
            self._text_parts.append("\n")
            if self._current_href is not None:
                self._current_link_text.append("\n")
        if tag_lower == "a" and self._current_href is not None:
            raw_anchor = "".join(self._current_link_text)
            anchor_lines = [
                html_lib.unescape(" ".join(line.split()))
                for line in raw_anchor.splitlines()
            ]
            anchor_lines = [line for line in anchor_lines if line]
            anchor_text = " ".join(anchor_lines)
            self.links.append((self._current_href, anchor_text))
            self.link_details.append(
                (
                    self._current_href,
                    anchor_text,
                    anchor_lines,
                    self._current_link_start_part,
                    self._last_link_end_part,
                )
            )
            self._last_link_end_part = len(self._text_parts)
            self._current_href = None
            self._current_link_text = []

    def context_lines_for_part(
        self, part_idx: int, min_before_part: int = 0
    ) -> tuple[list[str], list[str]]:
        """Return `(lines_before, lines_from_and_after)` around a `_text_parts` index."""
        before_raw = "".join(self._text_parts[min_before_part:part_idx])
        after_raw = "".join(self._text_parts[part_idx:])
        before_lines = [
            html_lib.unescape(" ".join(line.split())) for line in before_raw.splitlines()
        ]
        after_lines = [
            html_lib.unescape(" ".join(line.split())) for line in after_raw.splitlines()
        ]
        return (
            [line for line in before_lines if line][-4:],
            [line for line in after_lines if line][:6],
        )

    def visible_text(self) -> str:
        raw = "".join(self._text_parts)
        lines = [html_lib.unescape(" ".join(line.split())) for line in raw.splitlines()]
        return "\n".join(line for line in lines if line)


def _decode_mime_header(raw_value: str | None) -> str:
    if not raw_value:
        return ""
    decoded_parts: list[str] = []
    for part, charset in decode_header(raw_value):
        if isinstance(part, bytes):
            decoded_parts.append(part.decode(charset or "utf-8", errors="replace"))
        else:
            decoded_parts.append(part)
    return "".join(decoded_parts).strip()


def _unwrap_redirect_url(raw_url: str) -> str:
    """Unwrap F5Bot, mailtrack CL0, and generic digest redirect URLs to their target."""
    current = raw_url.strip()
    for _ in range(2):
        parsed = urlparse(current)
        cl0_match = _MAILTRACK_CL0_RE.search(parsed.path)
        if cl0_match:
            candidate = unquote(cl0_match.group(1)).strip()
            if candidate.startswith(("http://", "https://")):
                current = candidate
                continue

        query_pairs = parse_qsl(parsed.query, keep_blank_values=False)
        unwrapped: str | None = None
        for key, value in query_pairs:
            if key.lower() in _REDIRECT_QUERY_KEYS:
                decoded = unquote(value).strip()
                if decoded.startswith(("http://", "https://")):
                    unwrapped = decoded
                    break
        if unwrapped:
            current = unwrapped
            continue
        break
    return current


def _canonicalize_job_url(raw_url: str) -> str:
    """Unwrap tracking redirects and strip tracking query parameters."""
    unwrapped = _unwrap_redirect_url(raw_url)
    parsed = urlparse(unwrapped)
    host_lower = parsed.netloc.lower()
    is_linkedin = host_lower == "linkedin.com" or host_lower.endswith(".linkedin.com")
    kept_query = [
        (k, v)
        for k, v in parse_qsl(parsed.query, keep_blank_values=False)
        if k.lower() not in _TRACKING_PARAMS
        and not (is_linkedin and k.lower() in _LINKEDIN_TRACKING_PARAMS)
    ]
    clean_path = parsed.path.rstrip("/") or "/"
    if is_linkedin and clean_path.startswith("/comm/jobs/view/"):
        clean_path = clean_path.removeprefix("/comm")
    return urlunparse(
        (
            parsed.scheme.lower() or "https",
            host_lower,
            clean_path,
            "",
            urlencode(kept_query),
            "",
        )
    )


_SORTED_DOMAIN_TAGS: tuple[tuple[str, str], ...] = tuple(
    sorted(ALERT_DOMAIN_TAGS.items(), key=lambda kv: len(kv[0]), reverse=True)
)


def _match_domain_tag(host_or_text: str) -> str | None:
    lowered = host_or_text.lower().strip(".")
    if not lowered:
        return None
    for domain, tag in _SORTED_DOMAIN_TAGS:
        if lowered == domain or lowered.endswith(f".{domain}"):
            return tag
    for domain, tag in _SORTED_DOMAIN_TAGS:
        if domain in lowered:
            return tag
    return None


def _extract_sender_domain(sender: str) -> str | None:
    """Extract normalized root/sender domain cleanly from a From header."""
    _, addr = parseaddr(sender)
    if "@" not in addr:
        return None
    domain = addr.split("@", 1)[1].strip().lower().strip(">")
    while True:
        stripped = _SENDER_SUBDOMAIN_PREFIX_RE.sub("", domain)
        if stripped == domain or "." not in stripped:
            break
        domain = stripped
    return domain or None


def _detect_platform(
    url: str,
    sender: str,
    subject: str,
    item_context: str = "",
) -> str:
    """Map canonical URL host, item context, sender domain, or subject into a source tag."""
    host = urlparse(url).netloc.lower()
    host_tag = _match_domain_tag(host)
    if host_tag and host_tag not in {"blogtrottr", "f5bot"}:
        return host_tag

    for pattern, board_tag in _BOARD_HINT_PATTERNS:
        if pattern.search(item_context):
            return board_tag
    for pattern, board_tag in _BOARD_HINT_PATTERNS:
        if pattern.search(subject):
            return board_tag

    if host_tag:
        return host_tag
    if sender_tag := _match_domain_tag(sender):
        return sender_tag
    for pattern, board_tag in _BOARD_HINT_PATTERNS:
        if pattern.search(sender):
            return board_tag
    if subject_tag := _match_domain_tag(subject):
        return subject_tag
    if host and host != "alerts.brahmastra.local":
        return host.split(".")[0].replace("-", "_")
    return "marketplace_alert"


def _extract_keywords(text: str) -> list[str]:
    found: list[str] = []
    lowered = text.lower()
    for kw in STACK_KEYWORDS:
        if kw == "SOC 2":
            if re.search(r"\bsoc\s*2\b", lowered):
                found.append(kw)
        elif re.search(rf"\b{re.escape(kw.lower())}\b", lowered):
            found.append(kw)
    return found


def _extract_budget_hint(text: str) -> str | None:
    match = _BUDGET_RE.search(text)
    if match:
        return " ".join(match.group(0).split())
    return None


def _parse_email_date(msg: Message, fallback: datetime) -> datetime:
    raw_date = msg.get("Date")
    if raw_date:
        try:
            dt = parsedate_to_datetime(raw_date)
            if dt.tzinfo is None:
                return dt.replace(tzinfo=UTC)
            return dt.astimezone(UTC)
        except (TypeError, ValueError):
            pass
    return fallback


def _extract_bodies(msg: Message) -> tuple[str, str]:
    """Return `(plain_text, html_text)` decoded from a MIME email message."""
    plain_chunks: list[str] = []
    html_chunks: list[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            disposition = (part.get("Content-Disposition") or "").lower()
            if "attachment" in disposition:
                continue
            ctype = part.get_content_type().lower()
            payload = part.get_payload(decode=True)
            if payload is None:
                continue
            charset = part.get_content_charset() or "utf-8"
            decoded = payload.decode(charset, errors="replace")
            if ctype == "text/plain":
                plain_chunks.append(decoded)
            elif ctype == "text/html":
                html_chunks.append(decoded)
    else:
        payload = msg.get_payload(decode=True)
        if payload is not None:
            charset = msg.get_content_charset() or "utf-8"
            decoded = payload.decode(charset, errors="replace")
            if msg.get_content_type().lower() == "text/html":
                html_chunks.append(decoded)
            else:
                plain_chunks.append(decoded)

    return "\n".join(plain_chunks), "\n".join(html_chunks)


def _clean_f5bot_or_digest_title(raw_line: str) -> str:
    cleaned = html_lib.unescape(raw_line.strip())
    f5_match = _F5BOT_HIT_LINE_RE.match(cleaned)
    if f5_match:
        return f5_match.group(1).strip()
    return cleaned


def _collect_item_context(
    lines: list[str],
    raw_url: str,
    canon_url: str,
    *,
    anchor_title: str = "",
    html_context_lines: list[str] | None = None,
) -> str:
    """Gather surrounding lines around an item URL for scoped board/keyword/budget extraction."""
    target_path = urlparse(canon_url).path
    for idx, line in enumerate(lines):
        if raw_url in line or canon_url in line or (
            target_path and target_path != "/" and target_path in line
        ):
            start = max(0, idx - 3)
            end = min(len(lines), idx + 3)
            return "\n".join(lines[start:end])
    if html_context_lines:
        return "\n".join(html_context_lines)
    if anchor_title.strip():
        needle = anchor_title.strip()
        for idx, line in enumerate(lines):
            if needle in line:
                start = max(0, idx - 2)
                end = min(len(lines), idx + 4)
                return "\n".join(lines[start:end])
    return ""


def _collect_plain_card_lines_before_url(
    plain_lines: list[str],
    raw_url: str,
    canon_url: str,
) -> list[str]:
    """Collect up to 5 non-URL lines immediately preceding a job URL in plain-text emails."""
    target_path = urlparse(canon_url).path
    for idx, line in enumerate(plain_lines):
        if (
            raw_url in line
            or canon_url in line
            or (target_path and target_path != "/" and target_path in line)
        ):
            collected: list[str] = []
            same_line_prefix = re.sub(r"https?://\S+", "", line).strip(" :-–—|")
            if same_line_prefix and not _is_linkedin_noise_line(same_line_prefix):
                collected.append(same_line_prefix)
            for back_idx in range(idx - 1, max(-1, idx - 6), -1):
                candidate = plain_lines[back_idx].strip()
                if not candidate:
                    continue
                if "http://" in candidate.lower() or "https://" in candidate.lower():
                    break
                if re.match(r"^[-_=*]{3,}$", candidate):
                    break
                collected.append(candidate)
            collected.reverse()
            return collected
    return []


def _strip_list_prefix(line: str) -> str:
    return re.sub(r"^(?:\d+[.)]\s*|[•*\-–—]\s+)", "", line.strip()).strip()


def _is_linkedin_noise_line(line: str) -> bool:
    cleaned = line.strip()
    if not cleaned:
        return True
    lowered = cleaned.lower()
    if "http://" in lowered or "https://" in lowered:
        return True
    if _GENERIC_CTA_RE.match(cleaned):
        return True
    if _LINKEDIN_PREAMBLE_RE.match(cleaned):
        return True
    if _LINKEDIN_BADGE_RE.match(cleaned):
        return True
    return False


def _clean_linkedin_company_fragment(raw: str) -> str | None:
    cleaned = _strip_list_prefix(raw)
    if not cleaned:
        return None
    first_part = re.split(r"\s*[·|]\s*", cleaned, maxsplit=1)[0].strip()
    first_part = _LINKEDIN_SUFFIX_WORKPLACE_RE.sub("", first_part).strip()
    first_part = re.sub(
        r"\s+[-–—]\s+(?:remote|hybrid|on-?site|united\s+states|united\s+kingdom|"
        r"canada|germany|france|india|netherlands|spain|italy|australia|"
        r"[^,]+,\s*[A-Z]{2})\s*$",
        "",
        first_part,
        flags=re.IGNORECASE,
    ).strip()
    first_part = first_part.strip(" -–—·|,")
    if len(first_part) < 2:
        return None
    if _is_linkedin_noise_line(first_part) or _LINKEDIN_LOCATION_RE.match(first_part):
        return None
    return first_part[:120]


def _split_linkedin_title_and_company(raw_title: str) -> tuple[str, str | None]:
    cleaned = _strip_list_prefix(raw_title)
    if not cleaned:
        return "", None
    at_match = re.match(r"^(.{3,}?)\s+at\s+([A-Z0-9].{1,})$", cleaned)
    if at_match:
        left, right = at_match.group(1).strip(), at_match.group(2).strip()
        company = _clean_linkedin_company_fragment(right)
        if company:
            return left[:180], company
    sep_match = re.match(r"^(.{3,}?)\s+[-–—|]\s+(.{2,})$", cleaned)
    if sep_match:
        left, right = sep_match.group(1).strip(), sep_match.group(2).strip()
        company = _clean_linkedin_company_fragment(right)
        if company:
            return left[:180], company
    return cleaned[:180], None


def _extract_linkedin_job_fields(
    *,
    anchor_title: str,
    anchor_lines: list[str],
    html_before: list[str],
    html_after: list[str],
    plain_before: list[str],
    subject: str,
) -> tuple[str, str | None]:
    """Extract `(role_title, company_name)` cleanly from a LinkedIn job card."""
    clean_anchor_lines = [
        _strip_list_prefix(ln) for ln in anchor_lines if not _is_linkedin_noise_line(ln)
    ]
    clean_anchor_lines = [ln for ln in clean_anchor_lines if ln]

    role_title: str | None = None
    company_name: str | None = None

    if len(clean_anchor_lines) >= 2:
        role_title, inline_co = _split_linkedin_title_and_company(clean_anchor_lines[0])
        company_name = inline_co or _clean_linkedin_company_fragment(clean_anchor_lines[1])
    elif anchor_title.strip() and not _is_linkedin_noise_line(anchor_title):
        role_title, company_name = _split_linkedin_title_and_company(anchor_title)

    if role_title and not company_name:
        for line in html_after:
            stripped = _strip_list_prefix(line)
            if not stripped or stripped == role_title or stripped in clean_anchor_lines:
                continue
            if _is_linkedin_noise_line(stripped):
                continue
            candidate_co = _clean_linkedin_company_fragment(stripped)
            if candidate_co and candidate_co.lower() != role_title.lower():
                company_name = candidate_co
                break
            if _LINKEDIN_LOCATION_RE.match(stripped):
                break

    if role_title and not company_name and plain_before:
        clean_plain = [
            _strip_list_prefix(ln) for ln in plain_before if not _is_linkedin_noise_line(ln)
        ]
        for idx, line in enumerate(clean_plain):
            if role_title.lower() in line.lower() and idx + 1 < len(clean_plain):
                candidate_co = _clean_linkedin_company_fragment(clean_plain[idx + 1])
                if candidate_co:
                    company_name = candidate_co
                break

    if not role_title:
        scoped_html_before = html_before
        for b_idx in range(len(html_before) - 1, -1, -1):
            if _GENERIC_CTA_RE.match(html_before[b_idx].strip()):
                scoped_html_before = html_before[b_idx + 1 :]
                break
        source_lines = plain_before or scoped_html_before
        card_lines = [
            _strip_list_prefix(ln) for ln in source_lines if not _is_linkedin_noise_line(ln)
        ]
        card_lines = [
            ln for ln in card_lines if ln and not _LINKEDIN_LOCATION_RE.match(ln)
        ]
        if len(card_lines) > 2:
            card_lines = card_lines[-2:]
        if len(card_lines) >= 2:
            role_title, inline_co = _split_linkedin_title_and_company(card_lines[0])
            if inline_co:
                company_name = inline_co
            else:
                for candidate in card_lines[1:]:
                    co = _clean_linkedin_company_fragment(candidate)
                    if co:
                        company_name = co
                        break
        elif len(card_lines) == 1:
            role_title, company_name = _split_linkedin_title_and_company(card_lines[0])

    if not role_title:
        cleaned_subj = re.sub(
            r"^(?:new\s+job\s*[:\-–]\s*|job\s+alert\s*[:\-–]\s*|your\s+job\s+alert\s+for\s+)",
            "",
            subject,
            flags=re.IGNORECASE,
        ).strip()
        if cleaned_subj and not _LINKEDIN_PREAMBLE_RE.match(cleaned_subj):
            role_title, subj_co = _split_linkedin_title_and_company(cleaned_subj)
            if not company_name and subj_co:
                company_name = subj_co

    return (role_title or "LinkedIn Job Opportunity")[:180], company_name


def _infer_title_from_text(
    lines: list[str],
    url: str,
    fallback_subject: str,
    headings: list[str] | None = None,
    raw_url: str | None = None,
) -> str:
    """Pick the closest non-URL heading line near `url`, HTML heading, or clean subject."""
    url_path = urlparse(url).path
    for idx, line in enumerate(lines):
        if (
            url in line
            or (raw_url and raw_url in line)
            or (url_path and url_path != "/" and url_path in line)
        ):
            for offset in range(1, min(4, idx + 1)):
                candidate = _clean_f5bot_or_digest_title(lines[idx - offset])
                if (
                    candidate
                    and "http" not in candidate.lower()
                    and not _GENERIC_CTA_RE.match(candidate)
                    and not candidate.lower().startswith("keyword:")
                    and len(candidate) >= 8
                ):
                    return candidate[:180]
    for heading in headings or []:
        if len(heading) >= 8 and not _GENERIC_CTA_RE.match(heading):
            return heading[:180]
    cleaned_subj = re.sub(
        r"^(?:new\s+(?:upwork|contra|wellfound|bark|f5bot)\s+"
        r"(?:jobs?|opportunit(?:y|ies)|alerts?|leads?)\s*[:\-–]\s*)",
        "",
        fallback_subject,
        flags=re.IGNORECASE,
    ).strip()
    return (cleaned_subj or "Marketplace Security Hardening Opportunity")[:180]


def _matches_known_job_url(url: str) -> bool:
    return any(pattern.match(url) for pattern in _JOB_URL_PATTERNS)


def _is_usable_fallback_link(href: str, anchor_text: str) -> bool:
    if not href.lower().startswith(("http://", "https://")):
        return False
    if _BOILERPLATE_URL_RE.search(href) or _BOILERPLATE_URL_RE.search(anchor_text):
        return False
    parsed = urlparse(href)
    if not parsed.netloc:
        return False
    host_tag = _match_domain_tag(parsed.netloc)
    # Never treat internal digest-wrapper links (f5bot.com/..., blogtrottr.com/...) as jobs.
    if host_tag in {"f5bot", "blogtrottr"}:
        return False
    clean_path = parsed.path.rstrip("/")
    if clean_path in {"", "/jobs", "/remote-jobs"} and not parsed.query:
        return False
    return True


def parse_marketplace_email(
    raw_email: bytes | str,
    default_captured_at: datetime | None = None,
) -> list[RawSignalPayload]:
    """Parse 20-domain alerts, Blogtrottr RSS digests, and F5Bot mentions into payloads."""
    raw_bytes = raw_email.encode("utf-8") if isinstance(raw_email, str) else raw_email
    msg = email.message_from_bytes(raw_bytes)

    now = default_captured_at or datetime.now(UTC)
    subject = _decode_mime_header(msg.get("Subject"))
    sender = _decode_mime_header(msg.get("From"))
    message_id = _decode_mime_header(msg.get("Message-ID"))
    posted_at = _parse_email_date(msg, now)
    post_age_hours = round(max(0.0, (now - posted_at).total_seconds() / 3600.0), 2)

    plain_text, html_text = _extract_bodies(msg)

    links_with_titles: list[tuple[str, str]] = []
    html_link_details: list[tuple[str, str, list[str], int, int]] = []
    html_parser: _HtmlLinkAndTextParser | None = None
    html_headings: list[str] = []
    combined_lines: list[str] = []
    plain_lines: list[str] = []

    if html_text.strip():
        html_parser = _HtmlLinkAndTextParser()
        html_parser.feed(html_text)
        links_with_titles.extend(html_parser.links)
        html_link_details.extend(html_parser.link_details)
        html_headings.extend(html_parser.headings)
        combined_lines.extend(html_parser.visible_text().splitlines())

    if plain_text.strip():
        plain_lines = [
            html_lib.unescape(line.strip()) for line in plain_text.splitlines() if line.strip()
        ]
        combined_lines.extend(plain_lines)

    combined_text = "\n".join(combined_lines)
    sender_tag = _match_domain_tag(sender)
    is_digest_email = (
        sender_tag in {"blogtrottr", "f5bot"}
        or "digest" in subject.lower()
        or "daily job alert" in subject.lower()
    )

    # Map canonical URL -> (best_title, raw_original_url)
    discovered: dict[str, tuple[str, str]] = {}
    # Map canonical URL -> (anchor_lines, html_before, html_after)
    discovered_html_meta: dict[str, tuple[list[str], list[str], list[str]]] = {}

    # 1) Primary pass: collect known marketplace/job-board URLs (after redirect unwrapping).
    for idx, (href, anchor_text) in enumerate(links_with_titles):
        unwrapped = _unwrap_redirect_url(href)
        if _matches_known_job_url(unwrapped):
            canon = _canonicalize_job_url(unwrapped)
            clean_anchor = (
                ""
                if _GENERIC_CTA_RE.match(anchor_text)
                or anchor_text.lower().startswith(("http://", "https://"))
                else anchor_text
            )
            prev_title, _ = discovered.get(canon, ("", href))
            is_better = canon not in discovered or (
                clean_anchor and len(clean_anchor) > len(prev_title)
            )
            if is_better:
                discovered[canon] = (clean_anchor, href)
                if html_parser is not None and idx < len(html_link_details):
                    _, _, anchor_lines, part_idx, prev_end_part = html_link_details[idx]
                    before_lines, after_lines = html_parser.context_lines_for_part(
                        part_idx, min_before_part=prev_end_part
                    )
                    discovered_html_meta[canon] = (anchor_lines, before_lines, after_lines)

    for match in re.finditer(r"https?://[^\s\"'<>)]+", combined_text):
        raw_link = match.group(0).rstrip(".,);:")
        unwrapped = _unwrap_redirect_url(raw_link)
        if _matches_known_job_url(unwrapped):
            canon = _canonicalize_job_url(unwrapped)
            discovered.setdefault(canon, ("", raw_link))

    # Drop obvious account-verification / welcome / OTP / alert-limit emails without job links.
    if not discovered and _NON_JOB_EMAIL_SUBJECT_RE.search(subject):
        return []

    # 2) Digest & HTML fallback pass: for multi-link Blogtrottr/F5Bot digests or unknown senders,
    # also capture usable outbound links so multi-item digests split cleanly.
    if (is_digest_email and sender_tag != "linkedin") or not discovered:
        for idx, (href, anchor_text) in enumerate(links_with_titles):
            unwrapped = _unwrap_redirect_url(href)
            if not _is_usable_fallback_link(unwrapped, anchor_text):
                continue
            canon = _canonicalize_job_url(unwrapped)
            if _match_domain_tag(urlparse(canon).netloc) or len(anchor_text.strip()) >= 8:
                clean_anchor = (
                    ""
                    if _GENERIC_CTA_RE.match(anchor_text)
                    or anchor_text.lower().startswith(("http://", "https://"))
                    else anchor_text
                )
                prev_title, _ = discovered.get(canon, ("", href))
                is_better = canon not in discovered or (
                    clean_anchor and len(clean_anchor) > len(prev_title)
                )
                if is_better:
                    discovered[canon] = (clean_anchor, href)
                    if html_parser is not None and idx < len(html_link_details):
                        _, _, anchor_lines, part_idx, prev_end_part = html_link_details[idx]
                        before_lines, after_lines = html_parser.context_lines_for_part(
                            part_idx, min_before_part=prev_end_part
                        )
                        discovered_html_meta[canon] = (anchor_lines, before_lines, after_lines)

        if not discovered:
            for match in re.finditer(r"https?://[^\s\"'<>)]+", combined_text):
                raw_link = match.group(0).rstrip(".,);:")
                unwrapped = _unwrap_redirect_url(raw_link)
                if _is_usable_fallback_link(unwrapped, ""):
                    discovered[_canonicalize_job_url(unwrapped)] = ("", raw_link)
                    if not is_digest_email:
                        break

    if not discovered and (
        _match_domain_tag(sender) or _match_domain_tag(subject) or subject or html_headings
    ):
        sender_domain = _extract_sender_domain(sender) or "alerts.brahmastra.local"
        msg_material = message_id or f"{sender}|{subject}|{combined_text[:200]}"
        msg_hash = hashlib.sha256(msg_material.encode("utf-8")).hexdigest()[:12]
        fallback_url = f"https://{sender_domain}/alert/{msg_hash}"
        fallback_title = _infer_title_from_text(
            combined_lines, fallback_url, subject, headings=html_headings
        )
        discovered[fallback_url] = (fallback_title, fallback_url)

    if not discovered:
        return []

    single_item = len(discovered) == 1
    payloads: list[RawSignalPayload] = []
    for job_url, (anchor_title, raw_original_url) in discovered.items():
        anchor_lines, html_before, html_after = discovered_html_meta.get(
            job_url, ([], [], [])
        )
        html_ctx_lines = [*html_before, *html_after]
        item_context = (
            combined_text
            if single_item
            else _collect_item_context(
                combined_lines,
                raw_original_url,
                job_url,
                anchor_title=anchor_title,
                html_context_lines=html_ctx_lines,
            )
        )
        platform = _detect_platform(job_url, sender, subject, item_context=item_context)
        board_name = BOARD_DISPLAY_NAMES.get(platform, platform.replace("_", " ").title())
        extracted_company: str | None = None
        if platform == "linkedin":
            plain_before = _collect_plain_card_lines_before_url(
                plain_lines, raw_original_url, job_url
            )
            job_title, extracted_company = _extract_linkedin_job_fields(
                anchor_title=anchor_title,
                anchor_lines=anchor_lines,
                html_before=html_before,
                html_after=html_after,
                plain_before=plain_before,
                subject=subject,
            )
        else:
            job_title = (
                _clean_f5bot_or_digest_title(anchor_title)[:180]
                if len(anchor_title.strip()) >= 8
                else _infer_title_from_text(
                    combined_lines,
                    job_url,
                    subject,
                    headings=html_headings if single_item else None,
                    raw_url=raw_original_url,
                )
            )
        scope_text = f"{job_title}\n{item_context}"
        if single_item or sender_tag == "f5bot":
            scope_text = f"{subject}\n{scope_text}"
        budget_hint = _extract_budget_hint(scope_text)
        keywords = _extract_keywords(scope_text)

        is_sniper = platform in SNIPER_PLATFORMS or sender_tag == "f5bot"
        sniper_tier = "<5m_SNIPER" if is_sniper else "STANDARD"
        short_id = hashlib.sha256(job_url.encode("utf-8")).hexdigest()[:10]
        ext_id = f"{platform}:{short_id}"

        excerpt_parts = [f"[{platform.upper()}]"]
        if is_sniper:
            excerpt_parts[0] = f"[{platform.upper()} | {sniper_tier}]"
        excerpt_parts[0] = f"{excerpt_parts[0]} {job_title}"
        if extracted_company:
            excerpt_parts.append(f"Company: {extracted_company}")
        if budget_hint:
            excerpt_parts.append(f"Budget: {budget_hint}")
        if keywords:
            excerpt_parts.append(f"Stack: {', '.join(keywords)}")
        excerpt = " | ".join(excerpt_parts)

        sender_domain = _extract_sender_domain(sender)
        structured_payload: dict[str, object] = {
            "platform": platform,
            "channel": platform,
            "board_name": board_name,
            "via_sender": sender_tag,
            "sender_domain": sender_domain,
            "speed_priority": sniper_tier,
            "sniper_tier": sniper_tier,
            "job_title": job_title,
            "job_url": job_url,
            "budget_hint": budget_hint,
            "keywords": keywords,
            "posted_at": posted_at.isoformat(),
            "post_age_hours": post_age_hours,
            "message_id": message_id,
            "has_marketplace_reply_channel": True,
        }
        if extracted_company:
            structured_payload["company_name"] = extracted_company

        payloads.append(
            RawSignalPayload(
                source_name="marketplace_imap",
                external_id=ext_id,
                source_url=job_url,
                company_name=extracted_company or f"{board_name} Lead ({short_id})",
                signal_type="marketplace_job_post",
                signal_category=SignalCategory.ACTIVE_SEEKER,
                evidence_scope=EvidenceScope.MARKETPLACE_POST,
                raw_excerpt=excerpt,
                structured_data=structured_payload,
                captured_at=posted_at,
            )
        )

    return payloads


class MarketplaceImapConnector(BaseConnector):
    """Compliant IMAP email alert connector selecting Brahmastra-Alerts with INBOX fallback."""

    source_name = "marketplace_imap"

    def __init__(
        self,
        host: str | None = None,
        port: int | None = None,
        user: str | None = None,
        password: str | None = None,
        folder: str | None = None,
    ) -> None:
        self._host = settings.IMAP_HOST if host is None else host
        self._port = settings.IMAP_PORT if port is None else port
        self._user = settings.IMAP_USER if user is None else user
        self._password = settings.IMAP_PASSWORD if password is None else password
        self._folder = settings.IMAP_FOLDER if folder is None else folder

    def _is_configured(self) -> bool:
        return bool(self._host.strip() and self._user.strip() and self._password.strip())

    def _candidate_folders(self) -> list[str]:
        candidates: list[str] = ["Brahmastra-Alerts"]
        preferred = self._folder.strip()
        if preferred and preferred not in candidates and preferred.upper() != "INBOX":
            candidates.append(preferred)
        if "INBOX" not in [c.upper() for c in candidates]:
            candidates.append("INBOX")
        return candidates

    def _select_folder_with_fallback(self, conn: imaplib.IMAP4) -> str | None:
        for folder in self._candidate_folders():
            for variant in (folder, f'"{folder}"'):
                try:
                    status, _ = conn.select(variant, readonly=True)
                    if status == "OK":
                        return folder
                except imaplib.IMAP4.error:
                    continue
        return None

    def _fetch_raw_emails_sync(self, since_utc: datetime) -> list[bytes]:
        since_criterion = since_utc.strftime("%d-%b-%Y")
        conn: imaplib.IMAP4 = (
            imaplib.IMAP4(self._host, self._port, timeout=30)
            if self._port == 143
            else imaplib.IMAP4_SSL(self._host, self._port, timeout=30)
        )
        raw_messages: list[bytes] = []
        try:
            conn.login(self._user, self._password)
            selected = self._select_folder_with_fallback(conn)
            if selected is None:
                return []

            search_queries = (
                ("UNSEEN", f'(SINCE "{since_criterion}")')
                if selected.upper() != "INBOX"
                else (f'(UNSEEN SINCE "{since_criterion}")', f'(SINCE "{since_criterion}")')
            )
            seen_nums: set[bytes] = set()
            ordered_nums: list[bytes] = []
            for query in search_queries:
                try:
                    status, msg_nums = conn.search(None, query)
                except imaplib.IMAP4.error:
                    continue
                if status != "OK" or not msg_nums or not msg_nums[0]:
                    continue
                for num in msg_nums[0].split():
                    if num not in seen_nums:
                        seen_nums.add(num)
                        ordered_nums.append(num)

            for num in ordered_nums:
                fetch_status, data = conn.fetch(num, "(RFC822)")
                if fetch_status != "OK" or not data:
                    continue
                for item in data:
                    if isinstance(item, tuple) and len(item) >= 2 and isinstance(item[1], bytes):
                        raw_messages.append(item[1])
        finally:
            try:
                conn.logout()
            except Exception:
                pass
        return raw_messages

    async def fetch_new(self, since: datetime) -> list[RawSignalPayload]:
        """Fetch, parse, and deduplicate 20-domain alert emails since `since`."""
        if not self._is_configured():
            return []

        since_utc = since.replace(tzinfo=UTC) if since.tzinfo is None else since.astimezone(UTC)
        now = datetime.now(UTC)
        raw_messages = await asyncio.to_thread(self._fetch_raw_emails_sync, since_utc)

        seen_message_ids: set[str] = set()
        seen_urls: set[str] = set()
        payloads: list[RawSignalPayload] = []

        for raw_bytes in raw_messages:
            msg_headers = email.message_from_bytes(raw_bytes)
            msg_id = _decode_mime_header(msg_headers.get("Message-ID")).lower()
            if msg_id:
                if msg_id in seen_message_ids:
                    continue
                seen_message_ids.add(msg_id)

            for payload in parse_marketplace_email(raw_bytes, default_captured_at=now):
                if payload.captured_at < since_utc:
                    continue
                canon_url = str(payload.source_url)
                if canon_url in seen_urls:
                    continue
                seen_urls.add(canon_url)
                payloads.append(payload)
        return payloads
