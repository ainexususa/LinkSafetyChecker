#!/usr/bin/env python3
"""
Website Safety Checker (CLI & Engine) v2.5.0

Zero-API-key, SSRF-guarded link safety checker built for everyday users and
security triage alike.

Key features:
  - URL hygiene, IDN/Unicode & brand-impersonation lookalike analysis
  - Shared-hosting / PSL private-domain detection (include_psl_private_domains)
  - Full redirect-chain inspection with IP pinning (DNS-rebinding defense)
  - Separates unregistered domains (NOT FOUND), unreachable hosts, and SSRF blocks
  - Optional pure-stdlib Tor SOCKS5 routing (--tor) with remote DNS (ATYP=0x03)
  - Single capped GET (64 KiB) for headers + static HTML/form/title inspection
  - TLS/SSL certificate verification (separates unreachable hosts from bad TLS)
  - Direct IANA RDAP bootstrap caching (dns.json, RFC 9224) + rdap.org fallback
  - Silenced optional python-whois fallback (clean WhoisDomainNotFoundError handling)
  - Optional DNS email-trust checks (MX / Null MX, SPF, DMARC, CAA; skipped on NXDOMAIN/Tor)
  - Optional local offline blocklist (--blocklist)
  - Plain-English verdicts, score caps on partial/shared-host/unreachable checks,
    --short, --batch, --extract, --defang everywhere, interactive loop, and --html

Usage:
    urlcheck https://example.com
    urlcheck --tor https://example.com
    urlcheck --demo
    urlcheck --offline --defang http://xn--pypal-4ve.tk/login/verify-account
    urlcheck --extract "USPS: click hxxps://xn--pypal-4ve[.]tk/login now"
    urlcheck --batch links.txt --html safety_report.html
    urlcheck                                 # paste-anything interactive loop
"""

from __future__ import annotations

import argparse
import contextlib
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import html
from html.parser import HTMLParser
import http.client
import io
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import socket
import ssl
import struct
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

try:
    import tldextract
except ImportError:
    tldextract = None  # type: ignore[assignment]

try:
    import whois as python_whois
except ImportError:
    python_whois = None  # type: ignore[assignment]

try:
    import dns.exception  # type: ignore[import-not-found]
    import dns.resolver  # type: ignore[import-not-found]
except ImportError:
    dns = None  # type: ignore[assignment]


VERSION = "2.5.0"
USER_AGENT = f"WebsiteSafetyChecker-CLI/{VERSION}"
DEFAULT_TIMEOUT = 8
DEFAULT_TOR_TIMEOUT = 20
DEFAULT_BATCH_DELAY = 0.2
DEFAULT_TOR_HOST = "127.0.0.1"
DEFAULT_TOR_PORTS = (9050, 9150)  # 9050: Tor daemon, 9150: Tor Browser
MAX_REDIRECTS = 5
MAX_RDAP_REDIRECTS = 4
MAX_RESPONSE_BYTES = 65_536       # 64 KiB cap for scanned page bodies
MAX_RDAP_BYTES = 262_144          # 256 KiB cap for RDAP JSON responses
MAX_BOOTSTRAP_BYTES = 524_288     # 512 KiB cap for IANA dns.json
IANA_RDAP_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
RDAP_BOOTSTRAP_TTL_SECONDS = 7 * 86_400

UNREACHABLE_SCORE_CAP = 75
SHARED_HOST_SCORE_CAP = 85
PARTIAL_CHECK_SCORE_CAP = 92

# Commonly abused free/high-risk TLDs (heuristic signal, not a blocklist)
SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "zip", "mov", "xyz", "top", "click",
    "work", "buzz", "loan", "fit", "support", "rest", "surf", "kim",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rb.gy", "shorturl.at", "rebrand.ly", "tiny.cc", "lnkd.in",
    "soo.gd", "s.id", "v.gd",
}

# Fallback multi-tenant hosting suffixes when tldextract is absent
SHARED_HOSTING_SUFFIXES = {
    "netlify.app", "vercel.app", "pages.dev", "workers.dev", "github.io",
    "gitlab.io", "bitbucket.io", "blogspot.com", "wordpress.com", "wixsite.com",
    "weebly.com", "web.app", "firebaseapp.com", "herokuapp.com", "onrender.com",
    "railway.app", "fly.dev", "glitch.me", "replit.app", "replit.dev",
    "surge.sh", "carrd.co", "notion.site", "sites.google.com", "azurewebsites.net",
    "blob.core.windows.net", "s3.amazonaws.com", "cloudfront.net", "r2.dev",
    "trycloudflare.com", "ngrok-free.app", "ngrok.io",
}

PHISHING_KEYWORDS = {
    "login", "signin", "sign-in", "verify", "verification", "account",
    "update", "secure", "security", "password", "passwd", "wallet",
    "confirm", "billing", "suspend", "suspended", "unlock", "webscr",
    "refund", "delivery", "package", "invoice",
}

RISKY_DOWNLOAD_EXTS = (".exe", ".msi", ".apk", ".scr", ".bat", ".ps1", ".dmg", ".vbs", ".hta")
RISKY_DOWNLOAD_CTYPES = (
    "application/x-msdownload",
    "application/x-msdos-program",
    "application/vnd.android.package-archive",
    "application/x-apple-diskimage",
)

# Frequently impersonated brands and their legitimate registered domains.
# Note: github.io is intentionally excluded because anyone can host on *.github.io.
TARGETED_BRANDS: Dict[str, Tuple[str, ...]] = {
    "paypal": ("paypal.com",),
    "google": ("google.com", "google.co.uk", "google.ca", "google.de", "google.fr"),
    "apple": ("apple.com", "icloud.com"),
    "microsoft": ("microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"),
    "amazon": ("amazon.com", "amazon.co.uk", "amazon.ca", "amazon.de", "amazon.co.jp", "amazon.fr"),
    "netflix": ("netflix.com",),
    "facebook": ("facebook.com", "fb.com"),
    "instagram": ("instagram.com",),
    "whatsapp": ("whatsapp.com",),
    "chase": ("chase.com",),
    "bankofamerica": ("bankofamerica.com", "bofa.com"),
    "wellsfargo": ("wellsfargo.com",),
    "citibank": ("citi.com", "citibank.com"),
    "capitalone": ("capitalone.com",),
    "venmo": ("venmo.com",),
    "cashapp": ("cash.app",),
    "coinbase": ("coinbase.com",),
    "binance": ("binance.com",),
    "kraken": ("kraken.com",),
    "usps": ("usps.com",),
    "fedex": ("fedex.com",),
    "ups": ("ups.com",),
    "dhl": ("dhl.com",),
    "irs": ("irs.gov",),
    "ssa": ("ssa.gov",),
    "steam": ("steampowered.com", "steamcommunity.com"),
    "discord": ("discord.com", "discordapp.com"),
    "linkedin": ("linkedin.com",),
    "dropbox": ("dropbox.com",),
    "docusign": ("docusign.com", "docusign.net"),
    "adobe": ("adobe.com",),
    "github": ("github.com",),
    "stripe": ("stripe.com",),
    "walmart": ("walmart.com",),
    "target": ("target.com",),
    "costco": ("costco.com",),
    "ebay": ("ebay.com",),
    "spotify": ("spotify.com",),
    "tiktok": ("tiktok.com",),
    "bestbuy": ("bestbuy.com",),
    "americanexpress": ("americanexpress.com", "aexp.com"),
}

_CONFUSABLE_MAP = str.maketrans({
    # Cyrillic lowercase
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0445": "x", "\u0443": "y", "\u0456": "i",
    "\u0457": "i", "\u0458": "j", "\u0455": "s", "\u04bb": "h",
    "\u0501": "d", "\u0261": "g", "\u04cf": "l", "\u043a": "k",
    "\u043c": "m", "\u0442": "t",
    # Cyrillic uppercase
    "\u0410": "a", "\u0415": "e", "\u041e": "o", "\u0420": "p",
    "\u0421": "c", "\u0425": "x", "\u0423": "y", "\u0406": "i",
    "\u041a": "k", "\u041c": "m", "\u0422": "t", "\u041d": "h",
    # Greek lowercase
    "\u03b1": "a", "\u03b5": "e", "\u03bf": "o", "\u03c1": "p",
    "\u03bd": "v", "\u03ba": "k", "\u03c4": "t", "\u03b9": "i",
    "\u03c7": "x",
    # Misc lookalikes
    "\u2113": "l", "\u0131": "i", "\u017f": "s",
    # Digit substitutions
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s",
})

MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "org.au",
    "co.jp", "ne.jp", "or.jp", "co.nz", "com.br", "co.in", "com.mx",
    "co.za", "com.cn", "com.sg", "com.hk", "co.kr", "com.tr", "co.id",
}

_EXTRA_BLOCKED_IPV4 = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),   # RFC 6598 CGNAT / shared space
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),  # Link-local / cloud metadata
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
    ipaddress.IPv4Network("224.0.0.0/4"),     # Multicast
    ipaddress.IPv4Network("240.0.0.0/4"),     # Reserved / broadcast
)

_EXTRA_BLOCKED_IPV6 = (
    ipaddress.IPv6Network("::/128"),
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("64:ff9b::/96"),
    ipaddress.IPv6Network("64:ff9b:1::/48"),
    ipaddress.IPv6Network("100::/64"),
    ipaddress.IPv6Network("2001:db8::/32"),
    ipaddress.IPv6Network("fc00::/7"),        # Unique local
    ipaddress.IPv6Network("fe80::/10"),       # Link-local
    ipaddress.IPv6Network("ff00::/8"),        # Multicast
)

REQUIRED_SECURITY_HEADERS = {
    "strict-transport-security": ("HSTS", 4),
    "content-security-policy": ("CSP", 4),
    "x-frame-options": ("X-Frame-Options", 2),
    "x-content-type-options": ("X-Content-Type-Options", 2),
    "referrer-policy": ("Referrer-Policy", 2),
}

DEMO_TARGETS: List[Dict[str, Any]] = [
    {"url": "https://example.com", "label": "Benign baseline", "offline": False},
    {"url": "https://www.google.com", "label": "Benign major site", "offline": False},
    {"url": "https://expired.badssl.com", "label": "Expired TLS cert test", "offline": False},
    {"url": "http://neverssl.com", "label": "No-HTTPS test", "offline": False},
    {
        "url": "http://xn--pypal-4ve.tk/login/verify-account",
        "label": "Synthetic phishing lookalike (static/offline only)",
        "offline": True,
    },
]

_TLD_EXTRACTOR_PUBLIC = (
    tldextract.TLDExtract(suffix_list_urls=(), cache_dir=False, include_psl_private_domains=False)
    if tldextract is not None
    else None
)
_TLD_EXTRACTOR_PRIVATE = (
    tldextract.TLDExtract(suffix_list_urls=(), cache_dir=False, include_psl_private_domains=True)
    if tldextract is not None
    else None
)

_DEFANG_URL_RE = re.compile(r"https?://[^\s<>\"'\)\],;]*[^\s<>\"'\)\],;.]", re.IGNORECASE)
_DEFANG_HOST_RE = re.compile(
    r"(?<![a-zA-Z0-9_./\[\]])((?:[^\W_](?:[^\W_]|-){0,61}\.)+[a-zA-Z]{2,24})(?![a-zA-Z0-9_\[\]]|\.[a-zA-Z0-9])"
)
_EXTRACT_URL_RE = re.compile(
    r"(?:(?:https?|hxxps?)://[^\s<>\"']+)|"
    r"(?:(?:[^\W_](?:[^\W_]|-){0,61}(?:\.|\[\.\]))+(?:xn--[a-z0-9-]+|[a-z]{2,24})(?::\d{1,5})?(?:/[^\s<>\"']*)?)",
    re.IGNORECASE,
)
_META_REFRESH_URL_RE = re.compile(r"url\s*=\s*['\"]?([^'\"\s;>]+)", re.IGNORECASE)
_JS_REDIRECT_RE = re.compile(
    r"(?:window\.|self\.|top\.)?location(?:\.href)?\s*=\s*['\"](https?://[^'\"]+)['\"]|"
    r"(?:window\.)?location\.replace\(\s*['\"](https?://[^'\"]+)['\"]\s*\)",
    re.IGNORECASE,
)

_SOCKS5_ERRORS = {
    0x01: "general SOCKS server failure",
    0x02: "connection not allowed by ruleset",
    0x03: "network unreachable",
    0x04: "host unreachable",
    0x05: "connection refused by destination",
    0x06: "TTL expired",
    0x07: "command not supported",
    0x08: "address type not supported",
}


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class CheckResult:
    input_url: str
    normalized_url: str
    scheme_defaulted: bool
    scheme_fallback_note: Optional[str] = None
    domain: str = ""
    base_domain: str = ""
    shared_hosting_platform: Optional[str] = None
    is_shared_hosting: bool = False
    hostname: str = ""
    port: Optional[int] = None
    offline_mode: bool = False
    tor_used: bool = False
    tor_proxy: Optional[str] = None
    ssrf_blocked: bool = False
    ssrf_reason: Optional[str] = None
    domain_not_found: bool = False
    blocklist_match: Optional[str] = None
    redirects: List[str] = field(default_factory=list)
    final_url: str = ""
    redirect_error: Optional[str] = None
    http_status: Optional[int] = None
    http_reason: Optional[str] = None
    http_error: Optional[str] = None
    http_error_is_ssl: bool = False
    http_header_method: Optional[str] = None
    content_type: Optional[str] = None
    security_headers: Dict[str, Optional[str]] = field(default_factory=dict)
    ssl_valid: Optional[bool] = None
    ssl_status: str = "skipped"
    ssl_message: str = "Not checked"
    ssl_issuer: Optional[str] = None
    ssl_days_remaining: Optional[int] = None
    domain_source: Optional[str] = None
    creation_date: Optional[str] = None
    expiration_date: Optional[str] = None
    registrar: Optional[str] = None
    domain_age_days: Optional[int] = None
    domain_age_note: Optional[str] = None
    dns_checks: Dict[str, Any] = field(default_factory=dict)
    html_findings: List[str] = field(default_factory=list)
    phishing_signals: List[str] = field(default_factory=list)
    brand_impersonation: Optional[str] = None
    score_capped_reason: Optional[str] = None
    score: int = 100
    verdict: str = "LOW RISK"
    recommendation: str = ""
    reasons: List[str] = field(default_factory=list)
    checked_at_utc: str = ""


# ---------------------------------------------------------------------------
# Timezone, cache paths, defanging, extraction & URL helpers
# ---------------------------------------------------------------------------

def utc_now() -> datetime:
    """Return the current timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


def get_default_cache_dir() -> Path:
    """Return an OS-appropriate user cache directory for urlcheck."""
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "urlcheck"
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "urlcheck"


def to_utc_datetime(value: Any) -> Optional[datetime]:
    """Normalize a datetime or ISO-8601/TLS date string into timezone-aware UTC."""
    if value is None:
        return None
    if isinstance(value, list):
        return to_utc_datetime(value[0]) if value else None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
            return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
        except ValueError:
            pass
        for fmt in ("%b %d %H:%M:%S %Y %Z", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
            try:
                dt = datetime.strptime(text, fmt)
                return dt.replace(tzinfo=timezone.utc)
            except ValueError:
                continue
    return None


def refang_url(text: str) -> str:
    """Convert common defanged forms (hxxps://, [.]) back to usable URL syntax."""
    out = re.sub(r"^hxxps://", "https://", text.strip(), flags=re.IGNORECASE)
    out = re.sub(r"^hxxp://", "http://", out, flags=re.IGNORECASE)
    out = out.replace("[.]", ".").replace("(.)", ".")
    return out


def extract_url_from_text(text: str) -> Optional[str]:
    """Extract and refang the first URL or domain-like link from pasted SMS/email text."""
    cleaned = text.strip()
    if not cleaned:
        return None
    match = _EXTRACT_URL_RE.search(cleaned)
    if not match:
        return None
    candidate = match.group(0).rstrip(".,;:!?)'\"]")
    return refang_url(candidate) if candidate else None


def defang_url(url: str) -> str:
    """Defang a URL so it can be shared safely in chat, email, or tickets."""
    out = re.sub(r"^https://", "hxxps://", url, flags=re.IGNORECASE)
    out = re.sub(r"^http://", "hxxp://", out, flags=re.IGNORECASE)
    parsed = urlparse(url)
    if parsed.netloc:
        safe_netloc = parsed.netloc.replace(".", "[.]")
        return out.replace(parsed.netloc, safe_netloc, 1)
    return out.replace(".", "[.]", 1)


def defang_text(text: str) -> str:
    """Defang embedded URLs and bare domains inside human-readable reason strings."""
    step1 = _DEFANG_URL_RE.sub(lambda m: defang_url(m.group(0)), text)
    return _DEFANG_HOST_RE.sub(lambda m: m.group(1).replace(".", "[.]"), step1)


def _check_url_syntax_hygiene(url: str) -> None:
    """Reject control characters, whitespace, and backslash parser-confusion tricks."""
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise ValueError("URL contains control characters.")
    if any(ch.isspace() for ch in url):
        raise ValueError("URL contains whitespace.")
    parsed = urlparse(url)
    scheme_and_auth = url.split("://", 1)[1] if "://" in url else url
    authority_part = scheme_and_auth.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "\\" in authority_part:
        raise ValueError("URL authority contains backslashes, which cause parser confusion.")
    if not parsed.hostname:
        raise ValueError("URL is missing a valid hostname.")


def normalize_url(raw_url: str, refang: bool = False) -> Tuple[str, bool]:
    """
    Clean and normalize user input URL.
    Defaults to https:// consistently when no scheme is provided.
    Rejects protocol-relative URLs (//host), non-HTTP(S) schemes, and malformed hosts.
    """
    cleaned = refang_url(raw_url) if refang else raw_url.strip()
    if not cleaned:
        raise ValueError("URL cannot be empty.")

    if cleaned.startswith("//"):
        raise ValueError(
            "Protocol-relative URLs starting with '//' are ambiguous. "
            "Include 'https://' or 'http://' explicitly."
        )

    scheme_defaulted = False
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", cleaned):
        parsed = urlparse(cleaned)
        if parsed.scheme.lower() not in ("http", "https"):
            raise ValueError(f"Unsupported URL scheme '{parsed.scheme}'. Use http:// or https://.")
        normalized = cleaned
    else:
        normalized = f"https://{cleaned}"
        scheme_defaulted = True

    _check_url_syntax_hygiene(normalized)
    return normalized, scheme_defaulted


def is_ip_literal(hostname: str) -> bool:
    """Return True if hostname is an IPv4 or IPv6 literal."""
    if not hostname:
        return False
    stripped = hostname.strip("[]")
    try:
        ipaddress.ip_address(stripped)
        return True
    except ValueError:
        return False


def to_ascii_hostname(hostname: str) -> str:
    """Convert Unicode hostname to ASCII Punycode (A-label) when possible."""
    host = hostname.rstrip(".").lower()
    if not host or is_ip_literal(host):
        return host
    if host.isascii():
        return host
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def to_unicode_hostname(hostname: str) -> str:
    """Decode ASCII Punycode (A-label) hostname to readable Unicode when possible."""
    host = hostname.rstrip(".").lower()
    if not host or is_ip_literal(host) or "xn--" not in host:
        return host
    try:
        return host.encode("ascii").decode("idna")
    except UnicodeError:
        return host


def _extract_public_domain_fallback(hostname: str) -> str:
    labels = hostname.split(".")
    if len(labels) <= 2:
        return hostname
    last_two = ".".join(labels[-2:])
    if last_two in MULTI_PART_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def analyze_domain_info(url_or_host: str) -> Tuple[str, str, Optional[str], bool]:
    """
    Return (effective_domain, base_domain, shared_platform_suffix, is_shared_hosting).

    For standard sites (e.g. www.isekaizero.ai):
      ("isekaizero.ai", "isekaizero.ai", None, False)
    For shared multi-tenant subdomains (e.g. stealthbrowser-preview.netlify.app):
      ("stealthbrowser-preview.netlify.app", "netlify.app", "netlify.app", True)
    For the hosting provider root itself (e.g. https://netlify.app):
      ("netlify.app", "netlify.app", None, False)
    """
    parsed = urlparse(url_or_host if "://" in url_or_host else f"https://{url_or_host}")
    hostname = to_ascii_hostname(parsed.hostname or "")
    if not hostname or is_ip_literal(hostname):
        return hostname, hostname, None, False

    if _TLD_EXTRACTOR_PUBLIC is not None and _TLD_EXTRACTOR_PRIVATE is not None:
        pub = _TLD_EXTRACTOR_PUBLIC(hostname)
        base_domain = f"{pub.domain}.{pub.suffix}".lower() if (pub.domain and pub.suffix) else hostname

        priv = _TLD_EXTRACTOR_PRIVATE(hostname)
        if priv.is_private and priv.domain and priv.suffix:
            eff_domain = f"{priv.domain}.{priv.suffix}".lower()
            return eff_domain, base_domain, priv.suffix.lower(), True

        return base_domain, base_domain, None, False

    base_domain = _extract_public_domain_fallback(hostname)
    for suffix in sorted(SHARED_HOSTING_SUFFIXES, key=len, reverse=True):
        if hostname.endswith("." + suffix):
            prefix = hostname[: -(len(suffix) + 1)]
            tenant_label = prefix.split(".")[-1]
            if tenant_label:
                return f"{tenant_label}.{suffix}", base_domain, suffix, True
    return base_domain, base_domain, None, False


def extract_registered_domain(url_or_host: str) -> str:
    """Return effective domain (including customer subdomain on PSL private/shared hosts)."""
    eff_domain, _base, _plat, _is_shared = analyze_domain_info(url_or_host)
    return eff_domain


def extract_base_domain(url_or_host: str) -> str:
    """Return public registrable base domain (used for RDAP/DNS lookups)."""
    _eff, base_domain, _plat, _is_shared = analyze_domain_info(url_or_host)
    return base_domain


# ---------------------------------------------------------------------------
# Local offline blocklist (optional, zero API keys)
# ---------------------------------------------------------------------------

def load_blocklist(path: str) -> Tuple[set[str], set[str]]:
    """Load a plain-text blocklist (one domain or URL per line; '#' comments ok)."""
    blocked_urls: set[str] = set()
    blocked_domains: set[str] = set()
    for raw_line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        cleaned = refang_url(line).lower()
        if "://" in cleaned:
            blocked_urls.add(cleaned.rstrip("/"))
        else:
            host = to_ascii_hostname(cleaned.split("/", 1)[0])
            if host:
                blocked_domains.add(host)
    return blocked_urls, blocked_domains


def check_local_blocklist(
    urls: List[str],
    blocklist: Optional[Tuple[set[str], set[str]]],
) -> Optional[str]:
    """Return a match description if any URL/domain hits the local blocklist."""
    if not blocklist:
        return None
    blocked_urls, blocked_domains = blocklist
    for candidate in urls:
        norm = candidate.lower().rstrip("/")
        if norm in blocked_urls:
            return f"Exact URL matched local blocklist ({candidate})."
        parsed = urlparse(candidate)
        host = to_ascii_hostname(parsed.hostname or "")
        for blocked_dom in blocked_domains:
            if host == blocked_dom or host.endswith("." + blocked_dom):
                return f"Domain '{host}' matched local blocklist entry '{blocked_dom}'."
    return None


# ---------------------------------------------------------------------------
# Tor SOCKS5 helper (pure stdlib, RFC 1928 with ATYP=0x03 remote DNS)
# ---------------------------------------------------------------------------

def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("SOCKS5 proxy closed connection unexpectedly.")
        buf.extend(chunk)
    return bytes(buf)


def probe_tor_proxy(
    host: str = DEFAULT_TOR_HOST,
    ports: Tuple[int, ...] = DEFAULT_TOR_PORTS,
    timeout: float = 0.4,
) -> Optional[Tuple[str, int]]:
    """Return the first reachable local Tor SOCKS5 (host, port), or None."""
    for port in ports:
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                sock.sendall(b"\x05\x01\x00")
                reply = _recv_exact(sock, 2)
                if reply == b"\x05\x00":
                    return (host, port)
        except OSError:
            continue
    return None


def _socks5_connect(
    proxy_host: str,
    proxy_port: int,
    target_host: str,
    target_port: int,
    timeout: int = DEFAULT_TOR_TIMEOUT,
) -> socket.socket:
    """
    Open a TCP tunnel through a SOCKS5 proxy using ATYP=0x03 for hostnames so
    DNS resolution occurs remotely at the Tor exit node (no local DNS leak).
    """
    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    try:
        sock.settimeout(timeout)
        sock.sendall(b"\x05\x01\x00")
        greeting = _recv_exact(sock, 2)
        if greeting != b"\x05\x00":
            raise OSError(f"SOCKS5 proxy rejected no-auth negotiation ({greeting.hex()}).")

        stripped = target_host.strip("[]")
        if is_ip_literal(stripped):
            ip_obj = ipaddress.ip_address(stripped)
            atyp = b"\x01" if isinstance(ip_obj, ipaddress.IPv4Address) else b"\x04"
            addr_part = ip_obj.packed
        else:
            host_bytes = to_ascii_hostname(target_host).encode("ascii")
            if not host_bytes or len(host_bytes) > 255:
                raise ValueError(f"Invalid SOCKS5 target hostname length for '{target_host}'.")
            atyp = b"\x03"
            addr_part = bytes([len(host_bytes)]) + host_bytes

        req = b"\x05\x01\x00" + atyp + addr_part + struct.pack("!H", target_port)
        sock.sendall(req)

        ver, rep, _rsv, reply_atyp = _recv_exact(sock, 4)
        if ver != 0x05:
            raise OSError(f"Unexpected SOCKS version in reply: {ver}.")
        if rep != 0x00:
            err_desc = _SOCKS5_ERRORS.get(rep, f"code {rep:#x}")
            raise OSError(f"Tor SOCKS5 connection failed: {err_desc}.")

        if reply_atyp == 0x01:
            _recv_exact(sock, 4)
        elif reply_atyp == 0x04:
            _recv_exact(sock, 16)
        elif reply_atyp == 0x03:
            ln = _recv_exact(sock, 1)[0]
            _recv_exact(sock, ln)
        else:
            raise OSError(f"Unknown SOCKS5 reply ATYP: {reply_atyp:#x}.")
        _recv_exact(sock, 2)  # bound port
        return sock
    except BaseException:
        sock.close()
        raise


def resolve_tor_proxy(
    tor_enabled: bool,
    tor_host: str = DEFAULT_TOR_HOST,
    tor_port: Optional[int] = None,
) -> Optional[Tuple[str, int]]:
    """Resolve active Tor proxy or raise RuntimeError (fail closed for privacy)."""
    if not tor_enabled:
        return None
    ports = (tor_port,) if tor_port else DEFAULT_TOR_PORTS
    found = probe_tor_proxy(tor_host, ports=ports)
    if found is None:
        ports_str = ", ".join(str(p) for p in ports)
        raise RuntimeError(
            f"Tor mode enabled, but no SOCKS5 proxy responded on {tor_host} (port {ports_str}). "
            "Start Tor (or Tor Browser) and retry, or disable --tor."
        )
    return found


# ---------------------------------------------------------------------------
# SSRF safety guard & single-resolution IP pinning (TOCTOU defense)
# ---------------------------------------------------------------------------

def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if an IP is non-public (private, CGNAT, loopback, link-local, multicast, etc.)."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _is_disallowed_ip(ip_obj.ipv4_mapped)
    if not ip_obj.is_global or ip_obj.is_multicast:
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return any(ip_obj in net for net in _EXTRA_BLOCKED_IPV4)
    return any(ip_obj in net for net in _EXTRA_BLOCKED_IPV6)


def _is_ssrf_block_message(error_text: Optional[str]) -> bool:
    """Return True only for actual SSRF guard rejections (not DNS lookup errors)."""
    return bool(error_text and error_text.startswith("Blocked by SSRF guard:"))


def _is_dns_lookup_failure(error_text: Optional[str]) -> bool:
    """Return True when direct DNS resolution failed for the hostname."""
    if not error_text:
        return False
    low = error_text.lower()
    return "dns resolution failed" in low or "no ip addresses resolved" in low


def _is_unreachable_error_text(error_text: Optional[str]) -> bool:
    """Return True when an HTTP error indicates the host could not be resolved/reached."""
    if not error_text:
        return False
    low = error_text.lower()
    return any(
        token in low
        for token in (
            "dns resolution failed",
            "no ip addresses resolved",
            "host unreachable",
            "name or service not known",
            "nodename nor servname",
            "temporary failure in name resolution",
            "getaddrinfo failed",
            "network unreachable",
        )
    )


def resolve_and_validate_destination(
    hostname: str,
    port: Optional[int] = None,
    allow_private: bool = False,
    remote_dns: bool = False,
) -> Tuple[bool, Optional[str], Optional[str]]:
    """
    Validate target hostname.
      - Direct mode (remote_dns=False): resolves ONCE, verifies EVERY IP is
        globally routable, returns pinned IP for TOCTOU-safe connection.
      - Tor mode (remote_dns=True): blocks localhost and non-public IP literals
        locally, skips local getaddrinfo() so DNS does not leak to the ISP.
    """
    if not hostname:
        return False, "Missing hostname.", None

    stripped = hostname.strip("[]")
    if is_ip_literal(stripped):
        ip_obj = ipaddress.ip_address(stripped)
        if not allow_private and _is_disallowed_ip(ip_obj):
            return False, f"Blocked by SSRF guard: {ip_obj} is a private/non-public IP address.", None
        return True, None, str(ip_obj)

    ascii_host = to_ascii_hostname(hostname)
    if not allow_private and (ascii_host == "localhost" or ascii_host.endswith(".localhost")):
        return False, f"Blocked by SSRF guard: '{hostname}' resolves to localhost.", None

    if remote_dns:
        return True, None, ascii_host

    try:
        addr_info = socket.getaddrinfo(ascii_host, port or 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return False, f"DNS resolution failed for '{hostname}': {exc}", None
    except UnicodeError as exc:
        return False, f"Invalid hostname encoding '{hostname}': {exc}", None

    resolved_ips: List[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for entry in addr_info:
        sockaddr = entry[4]
        ip_str = sockaddr[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if not allow_private and _is_disallowed_ip(ip_obj):
            return (
                False,
                f"Blocked by SSRF guard: '{hostname}' resolves to non-public IP {ip_obj}.",
                None,
            )
        resolved_ips.append(ip_obj)

    if not resolved_ips:
        return False, f"No IP addresses resolved for '{hostname}'.", None

    preferred = next(
        (ip for ip in resolved_ips if isinstance(ip, ipaddress.IPv4Address)),
        resolved_ips[0],
    )
    return True, None, str(preferred)


# ---------------------------------------------------------------------------
# Brand-lookalike / impersonation detection
# ---------------------------------------------------------------------------

def _to_skeleton(text: str) -> str:
    mapped = text.lower().translate(_CONFUSABLE_MAP)
    mapped = mapped.replace("i", "l")
    mapped = mapped.replace("rn", "m").replace("vv", "w")
    return mapped


def _collapse_repeats(text: str) -> str:
    return re.sub(r"(.)\1+", r"\1", text)


def _is_adjacent_transposition(a: str, b: str) -> bool:
    if len(a) != len(b) or a == b:
        return False
    diffs = [i for i in range(len(a)) if a[i] != b[i]]
    if len(diffs) != 2 or diffs[1] != diffs[0] + 1:
        return False
    i, j = diffs
    return a[i] == b[j] and a[j] == b[i]


def detect_brand_impersonation(url: str) -> Optional[Tuple[str, str, int]]:
    """
    Detect likely brand impersonation via homographs, leetspeak, doubled letters,
    adjacent swaps, hyphenated tokens, or unofficial subdomains (including on
    shared-hosting subdomains like paypal-login.netlify.app).
    """
    parsed = urlparse(url)
    raw_host = (parsed.hostname or "").lower().rstrip(".")
    ascii_host = to_ascii_hostname(raw_host)
    if not ascii_host or is_ip_literal(ascii_host):
        return None

    eff_domain, base_domain, _platform, is_shared = analyze_domain_info(ascii_host)
    unicode_host = to_unicode_hostname(ascii_host)
    unicode_domain = to_unicode_hostname(eff_domain)

    sld = unicode_domain.split(".", 1)[0]
    sld_skel = _to_skeleton(sld)
    sld_tokens = [tok for tok in re.split(r"[-_]+", sld) if tok]
    sld_token_skels = [_to_skeleton(tok) for tok in sld_tokens]

    sub_prefix = ""
    if unicode_host != unicode_domain and unicode_host.endswith("." + unicode_domain):
        sub_prefix = unicode_host[: -(len(unicode_domain) + 1)]
    sub_tokens = [tok for tok in re.split(r"[.\-_]+", sub_prefix) if tok]
    sub_token_skels = [_to_skeleton(tok) for tok in sub_tokens]

    for brand, official_domains in TARGETED_BRANDS.items():
        if not is_shared and base_domain in official_domains:
            return None

        brand_skel = _to_skeleton(brand)
        brand_collapsed = _collapse_repeats(brand_skel)
        official_disp = official_domains[0]

        if sld_skel == brand_skel:
            return (
                brand,
                f"Likely impersonating '{brand}' (lookalike domain '{eff_domain}' vs. official {official_disp}).",
                30,
            )

        if len(brand_skel) >= 5:
            if _is_adjacent_transposition(sld_skel, brand_skel):
                return (
                    brand,
                    f"Likely typosquatting '{brand}' ('{eff_domain}' swaps letters of {official_disp}).",
                    28,
                )
            if (
                abs(len(sld_skel) - len(brand_skel)) <= 2
                and _collapse_repeats(sld_skel) == brand_collapsed
                and sld_skel != brand_skel
            ):
                return (
                    brand,
                    f"Likely typosquatting '{brand}' ('{eff_domain}' repeats letters of {official_disp}).",
                    25,
                )

        if brand_skel in sld_token_skels and len(sld_tokens) > 1:
            return (
                brand,
                f"Domain '{eff_domain}' includes brand name '{brand}' but is not official {official_disp}.",
                25,
            )

        if brand_skel in sub_token_skels and len(brand) >= 4:
            return (
                brand,
                f"Subdomain mentions '{brand}' on unofficial domain '{eff_domain}' (official: {official_disp}).",
                25,
            )

    return None


# ---------------------------------------------------------------------------
# Static URL phishing / lookalike analysis
# ---------------------------------------------------------------------------

def _inspect_single_url(
    url: str,
    context_label: Optional[str] = None,
) -> Tuple[List[Tuple[str, int]], Optional[str]]:
    signals: List[Tuple[str, int]] = []
    brand_hit: Optional[str] = None
    parsed = urlparse(url)
    raw_hostname = (parsed.hostname or "").lower().rstrip(".")
    ascii_hostname = to_ascii_hostname(raw_hostname)
    eff_domain, base_domain, _plat, _is_shared = analyze_domain_info(url)
    path_and_query = f"{parsed.path or ''}?{parsed.query or ''}".lower()
    prefix = f"[{context_label}] " if context_label else ""

    if "@" in parsed.netloc:
        signals.append((
            f"{prefix}URL contains '@' userinfo syntax, commonly used to mask the true host.",
            25,
        ))

    if is_ip_literal(raw_hostname):
        signals.append((
            f"{prefix}URL uses a raw IP address instead of a registered domain name.",
            20,
        ))

    has_idn = ("xn--" in ascii_hostname) or (bool(raw_hostname) and not raw_hostname.isascii())
    if has_idn:
        decoded = to_unicode_hostname(ascii_hostname)
        signals.append((
            f"{prefix}Internationalized / Punycode domain detected ({ascii_hostname} -> {decoded}); "
            "check carefully for lookalike characters.",
            25,
        ))

    brand_match = detect_brand_impersonation(url)
    if brand_match:
        brand_hit, brand_msg, brand_penalty = brand_match
        signals.append((f"{prefix}{brand_msg}", brand_penalty))

    tld = ascii_hostname.rsplit(".", 1)[-1] if "." in ascii_hostname and not is_ip_literal(ascii_hostname) else ""
    if tld in SUSPICIOUS_TLDS:
        signals.append((f"{prefix}Uses a high-risk / frequently abused TLD (.{tld}).", 15))

    if base_domain in URL_SHORTENERS:
        signals.append((f"{prefix}Uses a URL shortener ({base_domain}), which hides the final destination.", 10))

    if len(url) > 150:
        signals.append((f"{prefix}Unusually long URL ({len(url)} characters).", 10))
    elif len(url) > 100:
        signals.append((f"{prefix}Long URL ({len(url)} characters).", 5))

    if ascii_hostname and eff_domain and ascii_hostname != eff_domain and not is_ip_literal(ascii_hostname):
        if ascii_hostname.endswith("." + eff_domain):
            sub_prefix = ascii_hostname[: -(len(eff_domain) + 1)]
            sub_count = len([part for part in sub_prefix.split(".") if part])
            if sub_count >= 3:
                signals.append((
                    f"{prefix}Excessive subdomain depth ({sub_count} subdomains before {eff_domain}).",
                    10,
                ))

    matched_kw = sorted({
        kw for kw in PHISHING_KEYWORDS
        if re.search(rf"(^|[^a-z0-9]){re.escape(kw)}([^a-z0-9]|$)", f"{ascii_hostname} {path_and_query}")
    })
    if matched_kw:
        elevated = (tld in SUSPICIOUS_TLDS or has_idn or is_ip_literal(raw_hostname) or brand_hit is not None)
        penalty = 12 if elevated else 4
        signals.append((
            f"{prefix}Contains sensitive/account keywords ({', '.join(matched_kw[:4])}).",
            penalty,
        ))

    return signals, brand_hit


def analyze_url_signals(
    url: str,
    redirects: Optional[List[str]] = None,
) -> Tuple[List[Tuple[str, int]], Optional[str]]:
    """Inspect initial URL, redirect hops, and final URL for phishing indicators."""
    signals: List[Tuple[str, int]] = []
    seen_keys: set[str] = set()
    brand_hit: Optional[str] = None

    def _add(msg: str, penalty: int, dedupe_key: Optional[str] = None) -> None:
        key = dedupe_key or re.sub(r"^\[[^\]]+\]\s*", "", msg)
        if key not in seen_keys:
            seen_keys.add(key)
            signals.append((msg, penalty))

    init_signals, init_brand = _inspect_single_url(url)
    if init_brand:
        brand_hit = init_brand
    for msg, penalty in init_signals:
        _add(msg, penalty)

    if redirects:
        for idx, hop_url in enumerate(redirects, start=1):
            label = "final URL" if idx == len(redirects) else f"redirect hop {idx}"
            hop_signals, hop_brand = _inspect_single_url(hop_url, context_label=label)
            if hop_brand and not brand_hit:
                brand_hit = hop_brand
            for msg, penalty in hop_signals:
                _add(msg, penalty)

        orig_domain = extract_registered_domain(url)
        final_domain = extract_registered_domain(redirects[-1])
        if orig_domain and final_domain and orig_domain != final_domain:
            _add(
                f"Cross-domain redirect detected ({orig_domain} -> {final_domain}).",
                12,
                dedupe_key="cross-domain-redirect",
            )
        if len(redirects) > 3:
            _add(
                f"Multiple redirects ({len(redirects)} hops), which can obscure the destination.",
                8,
                dedupe_key="excessive-redirects",
            )

    return signals, brand_hit


# ---------------------------------------------------------------------------
# Zero-browser static HTML / form / title inspector (stdlib html.parser)
# ---------------------------------------------------------------------------

class _PageInspector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.in_title = False
        self.in_script = False
        self.title_parts: List[str] = []
        self.script_parts: List[str] = []
        self.meta_refresh_urls: List[str] = []
        self.forms: List[Dict[str, Any]] = []
        self._cur_form: Optional[Dict[str, Any]] = None
        self.has_password_input = False

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "").strip() for k, v in attrs}
        if t == "title":
            self.in_title = True
        elif t == "script":
            self.in_script = True
        elif t == "meta":
            if attr_map.get("http-equiv", "").lower() == "refresh":
                m = _META_REFRESH_URL_RE.search(attr_map.get("content", ""))
                if m:
                    self.meta_refresh_urls.append(m.group(1).strip())
        elif t == "form":
            self._cur_form = {
                "action": attr_map.get("action", ""),
                "has_password": False,
                "has_sensitive": False,
            }
            self.forms.append(self._cur_form)
        elif t == "input":
            itype = attr_map.get("type", "text").lower()
            iname = (attr_map.get("name", "") + " " + attr_map.get("id", "")).lower()
            if itype == "password":
                self.has_password_input = True
                if self._cur_form is not None:
                    self._cur_form["has_password"] = True
                    self._cur_form["has_sensitive"] = True
            elif itype == "email" or any(
                k in iname for k in ("pass", "card", "cc-", "cvv", "ssn", "pin", "otp", "token")
            ):
                if self._cur_form is not None:
                    self._cur_form["has_sensitive"] = True

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self.in_title = False
        elif t == "script":
            self.in_script = False
        elif t == "form":
            self._cur_form = None

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_parts.append(data)
        elif self.in_script:
            self.script_parts.append(data)


def analyze_html_content(
    final_url: str,
    html_bytes: bytes,
    content_type: Optional[str] = None,
    is_shared_hosting: bool = False,
    domain_age_days: Optional[int] = None,
) -> Tuple[List[Tuple[str, int]], Optional[str]]:
    """
    Inspect up to 64 KiB of fetched HTML for password/form phishing cues,
    brand-vs-domain <title> mismatches, meta-refresh/JS redirects, and risky
    executable downloads. Returns (findings, brand_hit).
    """
    findings: List[Tuple[str, int]] = []
    brand_hit: Optional[str] = None
    parsed_final = urlparse(final_url)
    final_scheme = parsed_final.scheme.lower()
    final_base = extract_base_domain(final_url)
    final_eff = extract_registered_domain(final_url)

    ctype_low = (content_type or "").lower()
    path_low = (parsed_final.path or "").lower()
    if any(path_low.endswith(ext) for ext in RISKY_DOWNLOAD_EXTS) or any(
        ct in ctype_low for ct in RISKY_DOWNLOAD_CTYPES
    ):
        if is_shared_hosting or (domain_age_days is not None and domain_age_days < 90):
            findings.append((
                "Direct executable/installer download served from a shared-hosting or newly registered domain.",
                20,
            ))

    if not html_bytes or ("html" not in ctype_low and b"<" not in html_bytes[:256]):
        return findings, None

    text = html_bytes.decode("utf-8", errors="replace")
    parser = _PageInspector()
    try:
        parser.feed(text)
    except Exception:
        return findings, None

    title_text = " ".join(" ".join(parser.title_parts).split())
    title_low = title_text.lower()

    if parser.has_password_input:
        if final_scheme == "http":
            findings.append((
                "Page contains a password input field over unencrypted HTTP.",
                25,
            ))
        elif is_shared_hosting or (domain_age_days is not None and domain_age_days < 30):
            findings.append((
                "Page contains a password login field on a shared-hosting or very new domain.",
                12,
            ))

    for form in parser.forms:
        if not form["has_sensitive"]:
            continue
        action_raw = form["action"]
        if not action_raw:
            continue
        action_url = urljoin(final_url, action_raw)
        action_parsed = urlparse(action_url)
        if action_parsed.scheme.lower() not in ("http", "https"):
            continue
        action_base = extract_base_domain(action_url)
        action_host = to_ascii_hostname(action_parsed.hostname or "")
        if action_parsed.scheme.lower() == "http" and final_scheme == "https":
            findings.append((
                f"Login/sensitive form submits over unencrypted HTTP ({action_host}).",
                22,
            ))
            break
        if is_ip_literal(action_host):
            findings.append((
                f"Login/sensitive form submits directly to a raw IP address ({action_host}).",
                25,
            ))
            break
        if action_base and final_base and action_base != final_base:
            findings.append((
                f"Login/sensitive form submits credentials to a different domain ({action_base}).",
                22,
            ))
            break

    auth_context = parser.has_password_input or any(
        kw in title_low
        for kw in ("log in", "login", "sign in", "signin", "verify", "password", "account", "suspended", "wallet")
    )
    if title_text and auth_context:
        for brand, official_domains in TARGETED_BRANDS.items():
            if len(brand) < 5 and not parser.has_password_input:
                continue
            if re.search(rf"\b{re.escape(brand)}\b", title_low):
                if (not is_shared_hosting) and final_base in official_domains:
                    break
                brand_hit = brand
                findings.append((
                    f"Page title references '{brand}' on a login/account page hosted at '{final_eff}' "
                    f"(official: {official_domains[0]}).",
                    25,
                ))
                break

    for target_raw in parser.meta_refresh_urls:
        target_url = urljoin(final_url, target_raw)
        target_parsed = urlparse(target_url)
        target_host = to_ascii_hostname(target_parsed.hostname or "")
        target_base = extract_base_domain(target_url)
        target_tld = target_host.rsplit(".", 1)[-1] if "." in target_host and not is_ip_literal(target_host) else ""
        if is_ip_literal(target_host) or target_tld in SUSPICIOUS_TLDS:
            findings.append((
                f"HTML meta-refresh redirects to a suspicious destination ({target_host}).",
                18,
            ))
            break
        if target_base and final_base and target_base != final_base:
            findings.append((
                f"HTML meta-refresh redirects off-domain to {target_base}.",
                8,
            ))
            break

    if parser.script_parts:
        js_blob = "\n".join(parser.script_parts)
        for m in _JS_REDIRECT_RE.finditer(js_blob):
            js_target = m.group(1) or m.group(2)
            js_host = to_ascii_hostname(urlparse(js_target).hostname or "")
            js_tld = js_host.rsplit(".", 1)[-1] if "." in js_host and not is_ip_literal(js_host) else ""
            if is_ip_literal(js_host) or js_tld in SUSPICIOUS_TLDS:
                findings.append((
                    f"Inline JavaScript redirects to a suspicious target ({js_host}).",
                    15,
                ))
                break

    return findings, brand_hit


# ---------------------------------------------------------------------------
# Pinned & Tor-capable HTTP/HTTPS client
# ---------------------------------------------------------------------------

def _format_host_header(hostname: str, port: int, scheme: str) -> str:
    ascii_host = to_ascii_hostname(hostname)
    host_part = f"[{ascii_host}]" if ":" in ascii_host and not ascii_host.startswith("[") else ascii_host
    default_port = 443 if scheme == "https" else 80
    return host_part if port == default_port else f"{host_part}:{port}"


def _build_request_target(parsed_url) -> str:
    path = parsed_url.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    return f"{path}?{parsed_url.query}" if parsed_url.query else path


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection connecting to a validated IP (or Tor SOCKS5 tunnel) with SNI."""

    def __init__(
        self,
        connect_host: str,
        server_hostname: str,
        port: int = 443,
        timeout: int = DEFAULT_TIMEOUT,
        context: Optional[ssl.SSLContext] = None,
        tor_proxy: Optional[Tuple[str, int]] = None,
    ) -> None:
        self._connect_host = connect_host
        self._server_hostname = server_hostname
        self._tor_proxy = tor_proxy
        super().__init__(
            host=connect_host,
            port=port,
            timeout=timeout,
            context=context or ssl.create_default_context(),
        )

    def connect(self) -> None:
        if self._tor_proxy is not None:
            sock = _socks5_connect(
                self._tor_proxy[0], self._tor_proxy[1], self._server_hostname, self.port, timeout=self.timeout
            )
        else:
            sock = socket.create_connection((self._connect_host, self.port), self.timeout, self.source_address)
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self._server_hostname)
        except BaseException:
            sock.close()
            raise


class _TorHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection routed through a Tor SOCKS5 proxy with remote DNS (ATYP=0x03)."""

    def __init__(
        self,
        target_host: str,
        port: int,
        tor_proxy: Tuple[str, int],
        timeout: int = DEFAULT_TOR_TIMEOUT,
    ) -> None:
        self._target_host = target_host
        self._tor_proxy = tor_proxy
        super().__init__(host=target_host, port=port, timeout=timeout)

    def connect(self) -> None:
        self.sock = _socks5_connect(
            self._tor_proxy[0], self._tor_proxy[1], self._target_host, self.port, timeout=self.timeout
        )


def _pinned_http_request(
    method: str,
    url: str,
    pinned_ip: str,
    timeout: int = DEFAULT_TIMEOUT,
    max_bytes: int = MAX_RESPONSE_BYTES,
    accept: str = "*/*",
    read_body: bool = False,
    tor_proxy: Optional[Tuple[str, int]] = None,
) -> Tuple[int, str, Dict[str, str], bytes]:
    """
    Send one HTTP(S) request directly to pinned_ip (or via Tor SOCKS5 tunnel),
    not following redirects automatically, and capping response body reads.
    """
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    raw_host = parsed.hostname or ""
    ascii_host = to_ascii_hostname(raw_host)
    port = parsed.port or (443 if scheme == "https" else 80)
    target = _build_request_target(parsed)
    headers = {
        "Host": _format_host_header(raw_host, port, scheme),
        "User-Agent": USER_AGENT,
        "Accept": accept,
        "Connection": "close",
    }

    if scheme == "https":
        conn: http.client.HTTPConnection = _PinnedHTTPSConnection(
            connect_host=pinned_ip,
            server_hostname=ascii_host,
            port=port,
            timeout=timeout,
            context=ssl.create_default_context(),
            tor_proxy=tor_proxy,
        )
    elif tor_proxy is not None:
        conn = _TorHTTPConnection(target_host=ascii_host, port=port, tor_proxy=tor_proxy, timeout=timeout)
    else:
        conn = http.client.HTTPConnection(host=pinned_ip, port=port, timeout=timeout)

    try:
        conn.request(method.upper(), target, headers=headers)
        resp = conn.getresponse()
        norm_headers = {k.lower(): v for k, v in resp.getheaders()}
        body = b""
        if method.upper() != "HEAD":
            ctype = norm_headers.get("content-type", "").lower()
            is_redirect = 300 <= resp.status < 400
            should_capture = read_body and not is_redirect and (
                not ctype or "html" in ctype or "json" in ctype or "xml" in ctype or "text/" in ctype
            )
            if should_capture:
                chunks: List[bytes] = []
                total = 0
                while total < max_bytes:
                    chunk = resp.read(min(16_384, max_bytes - total))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                body = b"".join(chunks)
            elif not is_redirect and "html" in ctype:
                total = 0
                while total < max_bytes:
                    chunk = resp.read(min(16_384, max_bytes - total))
                    if not chunk:
                        break
                    total += len(chunk)
        return resp.status, resp.reason, norm_headers, body
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# TLS / SSL certificate check (IP-pinned or Tor SOCKS5)
# ---------------------------------------------------------------------------

def _clean_ssl_error_text(exc: BaseException) -> str:
    msg = re.sub(r"\s*\(_ssl\.c:\d+\)\s*", "", str(exc)).strip()
    msg = re.sub(r"^\[SSL:[^\]]+\]\s*", "", msg).strip()
    return msg


def check_ssl_certificate(
    url: str,
    timeout: int = DEFAULT_TIMEOUT,
    allow_private: bool = False,
    tor_proxy: Optional[Tuple[str, int]] = None,
) -> Tuple[Optional[bool], str, Optional[str], Optional[int], str]:
    """Return (is_valid, message, issuer_name, days_remaining, ssl_status)."""
    parsed = urlparse(url)
    if parsed.scheme.lower() != "https":
        return False, "Site does not use HTTPS.", None, None, "no_https"

    hostname = parsed.hostname
    if not hostname:
        return False, "Invalid URL: missing hostname for SSL check.", None, None, "invalid"

    ascii_host = to_ascii_hostname(hostname)
    port = parsed.port or 443
    is_safe, ssrf_msg, pinned_ip = resolve_and_validate_destination(
        hostname, port, allow_private=allow_private, remote_dns=(tor_proxy is not None)
    )
    if not is_safe or not pinned_ip:
        if _is_ssrf_block_message(ssrf_msg):
            return False, ssrf_msg or "SSL check blocked by SSRF guard.", None, None, "skipped"
        return None, "Not checked (domain did not resolve in DNS).", None, None, "unreachable"

    try:
        context = ssl.create_default_context()
        if tor_proxy is not None:
            raw_sock = _socks5_connect(tor_proxy[0], tor_proxy[1], ascii_host, port, timeout=timeout)
        else:
            raw_sock = socket.create_connection((pinned_ip, port), timeout=timeout)

        with raw_sock as sock:
            with context.wrap_socket(sock, server_hostname=ascii_host) as ssock:
                cert = ssock.getpeercert()
                if not cert:
                    return False, "No SSL certificate presented by server.", None, None, "invalid"

                issuer_fields = dict(x[0] for x in cert.get("issuer", ()))
                issuer = (
                    issuer_fields.get("organizationName")
                    or issuer_fields.get("commonName")
                    or "Unknown"
                )

                not_after_raw = cert.get("notAfter")
                not_after = to_utc_datetime(not_after_raw)
                if not_after is None:
                    return (
                        False,
                        f"Unable to parse certificate expiration ({not_after_raw}).",
                        issuer,
                        None,
                        "invalid",
                    )

                now = utc_now()
                delta = not_after - now
                days_remaining = delta.days

                if not_after <= now:
                    elapsed_seconds = (now - not_after).total_seconds()
                    elapsed_days = int(elapsed_seconds // 86400)
                    if elapsed_days == 0:
                        elapsed_hours = max(1, int(elapsed_seconds // 3600))
                        return (
                            False,
                            f"Certificate expired ~{elapsed_hours} hour(s) ago (issued by {issuer}).",
                            issuer,
                            0,
                            "expired",
                        )
                    return (
                        False,
                        f"Certificate expired {elapsed_days} day(s) ago (issued by {issuer}).",
                        issuer,
                        -elapsed_days,
                        "expired",
                    )

                if days_remaining == 0:
                    hours_left = max(1, int(delta.total_seconds() // 3600))
                    return (
                        True,
                        f"Expires in less than 24 hours (~{hours_left}h; issued by {issuer}).",
                        issuer,
                        0,
                        "expiring_soon",
                    )
                if days_remaining < 30:
                    return (
                        True,
                        f"Expires soon in {days_remaining} days (issued by {issuer}).",
                        issuer,
                        days_remaining,
                        "expiring_soon",
                    )
                return (
                    True,
                    f"Expires in {days_remaining} days (issued by {issuer}).",
                    issuer,
                    days_remaining,
                    "valid",
                )
    except ssl.SSLCertVerificationError as exc:
        clean = _clean_ssl_error_text(exc)
        status = "expired" if "expired" in clean.lower() else "invalid"
        return False, f"Verification failed: {clean}", None, None, status
    except ssl.SSLError as exc:
        clean = _clean_ssl_error_text(exc)
        return False, f"TLS handshake failed: {clean}", None, None, "invalid"
    except (socket.gaierror, socket.timeout, TimeoutError, ConnectionRefusedError, OSError):
        return None, "Not checked (host was unreachable).", None, None, "unreachable"


# ---------------------------------------------------------------------------
# HTTP redirect, security header & HTML fetch
# ---------------------------------------------------------------------------

def fetch_redirects_and_headers(
    start_url: str,
    max_redirects: int = MAX_REDIRECTS,
    timeout: int = DEFAULT_TIMEOUT,
    allow_private: bool = False,
    tor_proxy: Optional[Tuple[str, int]] = None,
) -> Dict[str, Any]:
    """
    Follow redirects manually using urljoin, enforcing SSRF checks & IP pinning
    (or Tor SOCKS5 remote DNS) on every hop. Uses a single capped GET (64 KiB)
    to capture headers and static HTML together.
    """
    current_url = start_url
    redirects: List[str] = []
    redirect_error: Optional[str] = None
    status_code: Optional[int] = None
    reason: Optional[str] = None
    http_error: Optional[str] = None
    http_error_is_ssl = False
    http_header_method: Optional[str] = None
    response_headers: Dict[str, str] = {}
    body_bytes = b""
    ssrf_blocked = False
    ssrf_reason: Optional[str] = None

    for _ in range(max_redirects + 1):
        try:
            _check_url_syntax_hygiene(current_url)
        except ValueError as exc:
            redirect_error = str(exc)
            break

        parsed = urlparse(current_url)
        scheme = parsed.scheme.lower()
        port = parsed.port or (443 if scheme == "https" else 80)
        is_safe, reason_msg, pinned_ip = resolve_and_validate_destination(
            parsed.hostname or "", port, allow_private=allow_private, remote_dns=(tor_proxy is not None)
        )
        if not is_safe or not pinned_ip:
            if _is_ssrf_block_message(reason_msg):
                ssrf_blocked = True
                ssrf_reason = reason_msg
            http_error = reason_msg
            break

        try:
            status_code, reason, response_headers, body_bytes = _pinned_http_request(
                "GET",
                current_url,
                pinned_ip=pinned_ip,
                timeout=timeout,
                max_bytes=MAX_RESPONSE_BYTES,
                read_body=True,
                tor_proxy=tor_proxy,
            )
            http_header_method = "GET"
            if status_code in (405, 501):
                status_code, reason, response_headers, body_bytes = _pinned_http_request(
                    "HEAD",
                    current_url,
                    pinned_ip=pinned_ip,
                    timeout=timeout,
                    read_body=False,
                    tor_proxy=tor_proxy,
                )
                http_header_method = "HEAD"
        except ssl.SSLError as exc:
            http_error = f"SSL verification failed: {_clean_ssl_error_text(exc)}"
            http_error_is_ssl = True
            break
        except (TimeoutError, socket.timeout):
            http_error = f"Request timed out after {timeout}s."
            break
        except (ConnectionRefusedError, socket.gaierror, http.client.HTTPException, OSError) as exc:
            http_error = f"Connection failed ({type(exc).__name__}): {exc}"
            break

        if status_code is not None and 300 <= status_code < 400:
            location = response_headers.get("location")
            if not location:
                break
            if len(redirects) >= max_redirects:
                redirect_error = f"Exceeded maximum redirect limit ({max_redirects})."
                break
            next_url = urljoin(current_url, location.strip())
            next_parsed = urlparse(next_url)
            if next_parsed.scheme.lower() not in ("http", "https"):
                redirect_error = f"Redirected to unsupported scheme '{next_parsed.scheme}'."
                break
            redirects.append(next_url)
            current_url = next_url
            continue

        break

    sec_headers: Dict[str, Optional[str]] = {
        hdr_key: response_headers.get(hdr_key) for hdr_key in REQUIRED_SECURITY_HEADERS
    }

    return {
        "final_url": current_url,
        "redirects": redirects,
        "redirect_error": redirect_error,
        "status_code": status_code,
        "reason": reason,
        "http_error": http_error,
        "http_error_is_ssl": http_error_is_ssl,
        "http_header_method": http_header_method,
        "content_type": response_headers.get("content-type"),
        "html_bytes": body_bytes,
        "security_headers": sec_headers,
        "ssrf_blocked": ssrf_blocked,
        "ssrf_reason": ssrf_reason,
    }


# ---------------------------------------------------------------------------
# IANA RDAP bootstrap cache (RFC 9224) + rdap.org + silenced python-whois
# ---------------------------------------------------------------------------

def _load_rdap_bootstrap(
    cache_path: Optional[Path] = None,
    timeout: int = DEFAULT_TIMEOUT,
    tor_proxy: Optional[Tuple[str, int]] = None,
    allow_fetch: bool = True,
) -> Dict[str, str]:
    """
    Return a {tld_a_label: https_base_url} map loaded from the local IANA RDAP
    bootstrap cache (https://data.iana.org/rdap/dns.json), refreshing every 7 days.
    """
    target_path = cache_path or (get_default_cache_dir() / "rdap_dns.json")
    raw_data: Optional[Dict[str, Any]] = None

    if target_path.exists():
        try:
            age = time.time() - target_path.stat().st_mtime
            cached = json.loads(target_path.read_text(encoding="utf-8"))
            if isinstance(cached, dict) and isinstance(cached.get("services"), list):
                raw_data = cached
                if age < RDAP_BOOTSTRAP_TTL_SECONDS:
                    allow_fetch = False
        except Exception:
            raw_data = None

    if allow_fetch:
        fetched, _err = _fetch_rdap_json(
            IANA_RDAP_BOOTSTRAP_URL,
            timeout=timeout,
            tor_proxy=tor_proxy,
            max_bytes=MAX_BOOTSTRAP_BYTES,
        )
        if isinstance(fetched, dict) and isinstance(fetched.get("services"), list):
            raw_data = fetched
            try:
                target_path.parent.mkdir(parents=True, exist_ok=True)
                tmp_path = target_path.with_suffix(".tmp")
                tmp_path.write_text(json.dumps(fetched), encoding="utf-8")
                tmp_path.replace(target_path)
            except OSError:
                pass

    mapping: Dict[str, str] = {}
    if not raw_data:
        return mapping

    for entry in raw_data.get("services", []):
        if not isinstance(entry, list) or len(entry) < 2:
            continue
        tlds, urls = entry[0], entry[1]
        if not isinstance(tlds, list) or not isinstance(urls, list):
            continue
        https_url = next((str(u).strip() for u in urls if str(u).lower().startswith("https://")), None)
        if not https_url:
            continue
        for tld in tlds:
            clean_tld = str(tld).strip().lower().lstrip(".")
            if clean_tld:
                mapping[clean_tld] = https_url.rstrip("/")
    return mapping


def _find_authoritative_rdap_url(ascii_domain: str, bootstrap: Dict[str, str]) -> Optional[str]:
    """Longest-suffix match per RFC 9224 to find the registry RDAP endpoint."""
    labels = ascii_domain.split(".")
    for start in range(len(labels)):
        suffix = ".".join(labels[start:])
        if suffix in bootstrap:
            return f"{bootstrap[suffix]}/domain/{ascii_domain}"
    return None


def _fetch_rdap_json(
    url: str,
    timeout: int = DEFAULT_TIMEOUT,
    tor_proxy: Optional[Tuple[str, int]] = None,
    max_bytes: int = MAX_RDAP_BYTES,
    tld_in_bootstrap: bool = False,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Fetch RDAP JSON via IP-pinned HTTPS (or Tor SOCKS5), following redirects manually."""
    current_url = url
    for _ in range(MAX_RDAP_REDIRECTS + 1):
        try:
            _check_url_syntax_hygiene(current_url)
        except ValueError as exc:
            return None, f"RDAP redirect URL rejected ({exc})."

        parsed = urlparse(current_url)
        if parsed.scheme.lower() != "https":
            return None, f"RDAP refused non-HTTPS redirect scheme '{parsed.scheme}'."

        port = parsed.port or 443
        is_safe, ssrf_msg, pinned_ip = resolve_and_validate_destination(
            parsed.hostname or "", port, allow_private=False, remote_dns=(tor_proxy is not None)
        )
        if not is_safe or not pinned_ip:
            return None, ssrf_msg or "RDAP redirect blocked by SSRF guard."

        try:
            status, _reason, headers, body = _pinned_http_request(
                "GET",
                current_url,
                pinned_ip=pinned_ip,
                timeout=timeout,
                max_bytes=max_bytes,
                accept="application/rdap+json, application/json",
                read_body=True,
                tor_proxy=tor_proxy,
            )
        except Exception as exc:
            return None, f"RDAP unavailable ({type(exc).__name__})."

        if status in (301, 302, 303, 307, 308):
            location = headers.get("location")
            if not location:
                return None, f"RDAP returned redirect HTTP {status} without Location."
            current_url = urljoin(current_url, location.strip())
            continue

        if status == 200:
            try:
                parsed_json = json.loads(body.decode("utf-8", errors="replace"))
            except json.JSONDecodeError:
                return None, "RDAP returned invalid JSON."
            if isinstance(parsed_json, dict):
                return parsed_json, None
            return None, "RDAP returned unexpected JSON format."

        if status == 404:
            if tld_in_bootstrap:
                return None, "Domain not found in registry RDAP (HTTP 404 — may be unregistered, expired, or not listed)."
            return None, "No RDAP record (HTTP 404; TLD may lack an IANA-registered RDAP service)."
        if status == 429:
            retry_after = headers.get("retry-after")
            suffix = f" (Retry-After: {retry_after}s)" if retry_after else ""
            return None, f"RDAP rate-limited (HTTP 429){suffix}."
        return None, f"RDAP returned HTTP {status}."

    return None, "RDAP exceeded redirect limit."


def _parse_rdap_payload(data: Dict[str, Any], source_label: str) -> Optional[Dict[str, Any]]:
    created_dt = None
    expires_dt = None
    for event in data.get("events", []) or []:
        action = (event.get("eventAction") or "").lower()
        date_val = to_utc_datetime(event.get("eventDate"))
        if action in ("registration", "registered") and date_val and not created_dt:
            created_dt = date_val
        elif action in ("expiration", "expired") and date_val and not expires_dt:
            expires_dt = date_val

    registrar_name = None
    for entity in data.get("entities", []) or []:
        roles = [r.lower() for r in (entity.get("roles") or [])]
        if "registrar" in roles:
            vcard = entity.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
                for item in vcard[1]:
                    if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                        registrar_name = str(item[3])
                        break
            if not registrar_name and entity.get("handle"):
                registrar_name = str(entity.get("handle"))
            if registrar_name:
                break

    if not (created_dt or expires_dt or registrar_name):
        return None

    return {
        "source": source_label,
        "creation_date": created_dt.strftime("%Y-%m-%d") if created_dt else None,
        "expiration_date": expires_dt.strftime("%Y-%m-%d") if expires_dt else None,
        "registrar": registrar_name,
        "age_days": (utc_now() - created_dt).days if created_dt else None,
        "note": None,
        "not_found": False,
    }


def _run_silenced_whois(ascii_domain: str) -> Any:
    """Call python-whois while suppressing its direct stdout/stderr/logger error prints."""
    whois_logger = logging.getLogger("whois")
    prev_disabled = whois_logger.disabled
    whois_logger.disabled = True
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return python_whois.whois(ascii_domain)
    finally:
        whois_logger.disabled = prev_disabled


def lookup_domain_registration(
    domain: str,
    timeout: int = DEFAULT_TIMEOUT,
    tor_proxy: Optional[Tuple[str, int]] = None,
    rdap_cache_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Query authoritative registry RDAP via cached IANA dns.json bootstrap,
    falling back to rdap.org and silenced python-whois (skipped in Tor mode).
    Sets info["not_found"] = True when registry RDAP/WHOIS agree the domain is missing.
    """
    info: Dict[str, Any] = {
        "source": None,
        "creation_date": None,
        "expiration_date": None,
        "registrar": None,
        "age_days": None,
        "note": None,
        "not_found": False,
    }

    ascii_domain = to_ascii_hostname(domain)
    if not ascii_domain or is_ip_literal(ascii_domain):
        info["note"] = "Domain registration lookup skipped (IP literal or empty domain)."
        return info

    rdap_err: Optional[str] = None
    authoritative_404 = False
    rdap_404 = False

    # 1. Direct authoritative registry RDAP via IANA bootstrap cache
    bootstrap = _load_rdap_bootstrap(cache_path=rdap_cache_path, timeout=timeout, tor_proxy=tor_proxy)
    auth_url = _find_authoritative_rdap_url(ascii_domain, bootstrap) if bootstrap else None
    if auth_url:
        auth_host = urlparse(auth_url).hostname or "registry-rdap"
        data, err = _fetch_rdap_json(
            auth_url,
            timeout=timeout,
            tor_proxy=tor_proxy,
            tld_in_bootstrap=True,
        )
        if data is not None:
            parsed = _parse_rdap_payload(data, source_label=auth_host)
            if parsed:
                return parsed
            rdap_err = f"RDAP ({auth_host}) omitted registration dates."
        else:
            rdap_err = err
            if err and "HTTP 404" in err:
                authoritative_404 = True
                rdap_404 = True

    # 2. Fallback to rdap.org redirector (skip redundant query on authoritative 404)
    if not authoritative_404:
        rdap_url = f"https://rdap.org/domain/{ascii_domain}"
        data, fallback_err = _fetch_rdap_json(
            rdap_url,
            timeout=timeout,
            tor_proxy=tor_proxy,
            tld_in_bootstrap=bool(auth_url),
        )
        if data is not None:
            parsed = _parse_rdap_payload(data, source_label="rdap.org")
            if parsed:
                return parsed
            rdap_err = "RDAP response omitted registration dates/registrar."
        else:
            if rdap_err is None:
                rdap_err = fallback_err
            if fallback_err and "HTTP 404" in fallback_err:
                rdap_404 = True
                if auth_url:
                    authoritative_404 = True

    # 3. Skip direct port-43 WHOIS in Tor mode (prevents direct IP/DNS leak)
    if tor_proxy is not None:
        info["not_found"] = authoritative_404
        info["note"] = f"{rdap_err or 'RDAP unavailable.'} WHOIS skipped in Tor mode to prevent leaks."
        return info

    # 4. Silenced optional python-whois fallback
    if python_whois is not None:
        try:
            w = _run_silenced_whois(ascii_domain)
            created_dt = to_utc_datetime(getattr(w, "creation_date", None))
            expires_dt = to_utc_datetime(getattr(w, "expiration_date", None))
            registrar_val = getattr(w, "registrar", None)
            if isinstance(registrar_val, list):
                registrar_val = registrar_val[0] if registrar_val else None

            if created_dt or expires_dt or registrar_val:
                info["source"] = "python-whois"
                info["registrar"] = str(registrar_val) if registrar_val else None
                if created_dt:
                    info["creation_date"] = created_dt.strftime("%Y-%m-%d")
                    info["age_days"] = (utc_now() - created_dt).days
                if expires_dt:
                    info["expiration_date"] = expires_dt.strftime("%Y-%m-%d")
                info["note"] = None
                return info
            info["note"] = f"{rdap_err or 'RDAP unavailable.'} WHOIS fallback also returned no dates."
        except Exception as exc:
            if type(exc).__name__ == "WhoisDomainNotFoundError":
                info["not_found"] = rdap_404 or authoritative_404
                info["note"] = (
                    f"{rdap_err or 'RDAP unavailable.'} "
                    "WHOIS also confirms no registration record was found."
                )
            else:
                info["note"] = f"{rdap_err or 'RDAP unavailable.'} WHOIS fallback failed ({type(exc).__name__})."
    else:
        info["not_found"] = authoritative_404
        info["note"] = f"{rdap_err or 'RDAP unavailable.'} (python-whois not installed for fallback.)"

    return info


# ---------------------------------------------------------------------------
# Optional DNS / email trust checks (dnspython; skipped on Tor or NXDOMAIN)
# ---------------------------------------------------------------------------

def _is_null_mx_record(rec: str) -> bool:
    return bool(re.fullmatch(r"0\s+\.", rec.strip()))


def check_dns_trust(
    domain: str,
    timeout: int = DEFAULT_TIMEOUT,
    tor_enabled: bool = False,
) -> Dict[str, Any]:
    """Check MX (incl. Null MX), SPF (split TXT + duplicate warning), DMARC, and CAA."""
    if tor_enabled:
        return {
            "available": False,
            "note": "Skipped in Tor mode to prevent direct DNS leaks.",
        }
    if dns is None:
        return {
            "available": False,
            "note": "Skipped (dnspython not installed). Install with `pip install dnspython` to enable.",
        }

    ascii_domain = to_ascii_hostname(domain)
    if not ascii_domain or is_ip_literal(ascii_domain):
        return {"available": False, "note": "Skipped for IP literal or empty domain."}

    resolver = dns.resolver.Resolver()
    resolver.timeout = min(timeout, 5)
    resolver.lifetime = timeout
    result: Dict[str, Any] = {
        "available": True,
        "mx": [],
        "mx_null": False,
        "spf": None,
        "spf_warning": None,
        "dmarc": None,
        "caa": [],
    }

    def _query_generic(qname: str, rdtype: str) -> List[str]:
        try:
            answers = resolver.resolve(qname, rdtype)
            return [str(r).strip() for r in answers]
        except Exception:
            return []

    def _query_txt(qname: str) -> List[str]:
        try:
            answers = resolver.resolve(qname, "TXT")
            return [b"".join(r.strings).decode("utf-8", errors="replace").strip() for r in answers]
        except Exception:
            return []

    mx_records = _query_generic(ascii_domain, "MX")
    result["mx"] = mx_records
    if mx_records and all(_is_null_mx_record(r) for r in mx_records):
        result["mx_null"] = True

    spf_records = [rec for rec in _query_txt(ascii_domain) if rec.lower().startswith("v=spf1")]
    if spf_records:
        result["spf"] = spf_records[0]
        if len(spf_records) > 1:
            result["spf_warning"] = f"Multiple SPF records detected ({len(spf_records)}); RFC 7208 allows only one."

    dmarc_records = [rec for rec in _query_txt(f"_dmarc.{ascii_domain}") if rec.lower().startswith("v=dmarc1")]
    if dmarc_records:
        result["dmarc"] = dmarc_records[0]

    result["caa"] = _query_generic(ascii_domain, "CAA")
    return result


# ---------------------------------------------------------------------------
# Scoring & risk assessment
# ---------------------------------------------------------------------------

def _build_recommendation(verdict: str, result: CheckResult) -> str:
    if result.ssrf_blocked:
        if result.ssrf_reason and "resolves to non-public IP" in result.ssrf_reason:
            return (
                f"Blocked for safety — {result.ssrf_reason} "
                "(A DNS ad-blocker, hosts file, VPN, or sinkhole can also return a non-public IP.)"
            )
        return "Blocked for safety because the target points to a private, local, or reserved network address."
    if result.blocklist_match:
        return "Do NOT open this link — it matched your local threat blocklist."
    if result.brand_impersonation:
        return (
            f"Do NOT sign in here — this link looks like an imitation of {result.brand_impersonation}. "
            "Open the official site directly from a bookmark or by typing it yourself."
        )
    if result.ssl_status in ("expired", "invalid") and result.final_url.lower().startswith("https://"):
        return "Do NOT enter passwords or payment info — this site's security certificate is expired or invalid."
    if result.ssl_status == "no_https":
        return "This site uses unencrypted HTTP. Avoid entering passwords, personal details, or payment info."
    if verdict == "HIGH RISK":
        return "Avoid opening or entering credentials on this link. Navigate directly to the official site instead."
    if verdict == "NOT FOUND":
        tor_extra = (
            " (WHOIS was skipped in Tor mode; retry without Tor only if you expected an active site.)"
            if result.tor_used
            else ""
        )
        return (
            "This domain does not appear to be registered or active right now — there is no live website "
            "to inspect. It may be a typo, an expired site, or a link that was taken down."
            + tor_extra
        )
    if result.ssl_status == "unreachable" and result.http_status is None:
        if result.domain_age_note and "not found in registry RDAP" in result.domain_age_note:
            return (
                "Could not reach this site, and registry RDAP returned 404 — "
                "the domain may not be registered or active. Double-check the spelling."
            )
        tor_hint = (
            " Retry without Tor only if you expected a live site."
            if result.tor_used
            else " Check the URL spelling or whether the site is offline."
        )
        return f"Could not reach this site to inspect it — no threat was confirmed.{tor_hint}"
    if verdict == "MODERATE RISK":
        return "Proceed with caution — verify the exact domain spelling and avoid signing in until confirmed."
    if result.offline_mode:
        return "No major static red flags found, but live checks (TLS, redirects, domain age) were skipped."
    if result.is_shared_hosting:
        return (
            f"Hosted on shared platform '{result.shared_hosting_platform}'. "
            "No major red flags found, but confirm who sent this link before signing in."
        )
    return "No major automated red flags found; remember that HTTPS alone does not prove legitimacy."


def calculate_score_and_verdict(
    result: CheckResult,
    signal_items: List[Tuple[str, int]],
    html_items: Optional[List[Tuple[str, int]]] = None,
) -> Tuple[int, str, str, List[str], Optional[str]]:
    """
    Compute score (-1 for NOT FOUND, else 0-100), verdict, advice, reasons,
    and optional cap note.
    """
    if result.ssrf_blocked:
        rec = _build_recommendation("HIGH RISK", result)
        return 0, "HIGH RISK", rec, [
            result.ssrf_reason or "Blocked by SSRF guard (private/non-public destination)."
        ], None

    has_strong_signal = bool(
        result.blocklist_match
        or result.brand_impersonation
        or any(penalty >= 15 for _, penalty in signal_items)
    )
    if (
        not result.offline_mode
        and result.domain_not_found
        and result.http_status is None
        and result.ssl_status == "unreachable"
        and not has_strong_signal
    ):
        nf_reasons: List[str] = []
        if result.tor_used:
            nf_reasons.append(
                f"Live probe routed via Tor SOCKS5 ({result.tor_proxy}); direct DNS/WHOIS skipped for privacy."
            )
            nf_reasons.append("Site was unreachable through Tor.")
            nf_reasons.append("Not found in authoritative registry RDAP (HTTP 404).")
        else:
            nf_reasons.append("Domain was not found in DNS (no active address record).")
            if result.domain_age_note and "WHOIS also confirms" in result.domain_age_note:
                nf_reasons.append("Not found in registry RDAP or WHOIS — appears unregistered or expired.")
            else:
                nf_reasons.append("Not found in authoritative registry RDAP (HTTP 404).")
        for msg, _pen in signal_items:
            nf_reasons.append(msg)
        nf_reasons.append("No live webpage, TLS certificate, or email-trust records could be inspected.")
        rec = _build_recommendation("NOT FOUND", result)
        return -1, "NOT FOUND", rec, nf_reasons, None

    score = 100
    reasons: List[str] = []

    if result.tor_used:
        reasons.append(f"Live probe routed via Tor SOCKS5 ({result.tor_proxy}); direct DNS/WHOIS skipped for privacy.")

    if result.blocklist_match:
        score -= 60
        reasons.append(result.blocklist_match)

    if result.scheme_fallback_note:
        reasons.append(result.scheme_fallback_note)

    if result.is_shared_hosting and result.shared_hosting_platform:
        reasons.append(
            f"Hosted on shared platform '{result.shared_hosting_platform}': HTTPS certificate, security headers, "
            "and DNS records belong to the hosting provider rather than the individual page owner."
        )

    for msg, penalty in signal_items:
        score -= penalty
        reasons.append(msg)

    for msg, penalty in (html_items or []):
        score -= penalty
        reasons.append(msg)

    if result.offline_mode:
        if result.final_url.lower().startswith("http://"):
            score -= 20
            reasons.append("URL uses unencrypted HTTP instead of HTTPS.")
        else:
            reasons.append("Offline/static check only; TLS certificate and HTTP headers were not fetched.")
    else:
        if result.ssl_status == "valid":
            msg = result.ssl_message.rstrip(".")
            reasons.append(f"Valid HTTPS/TLS certificate — {msg[0].lower() + msg[1:]}.")
        elif result.ssl_status == "expiring_soon":
            penalty = 15 if (result.ssl_days_remaining or 0) == 0 else 8
            score -= penalty
            reasons.append(f"HTTPS certificate valid now, but expiring soon: {result.ssl_message}")
        elif result.ssl_status in ("expired", "invalid"):
            score -= 52
            reasons.append(f"Broken HTTPS/TLS certificate: {result.ssl_message}")
        elif result.ssl_status == "unreachable":
            reasons.append("HTTPS/TLS certificate could not be checked because the host was unreachable.")
        elif result.ssl_status == "no_https":
            score -= 25
            reasons.append("Site uses unencrypted HTTP instead of HTTPS.")
        elif result.ssl_valid is False:
            score -= 30 if result.final_url.lower().startswith("https://") else 25
            reasons.append(f"TLS/HTTPS issue: {result.ssl_message}")

    if not result.offline_mode:
        if result.http_error:
            if not (result.http_error_is_ssl and result.ssl_valid is False):
                score -= 15 if result.ssl_status == "unreachable" else 10
                if _is_dns_lookup_failure(result.http_error):
                    reasons.append("Domain was not found in DNS (may be unregistered, expired, or misspelled).")
                else:
                    reasons.append(f"HTTP connection issue: {result.http_error}")
        elif result.http_status is not None:
            if 200 <= result.http_status < 300:
                reasons.append(f"HTTP reachable with status {result.http_status} OK.")
            elif 300 <= result.http_status < 400:
                score -= 5
                reasons.append(f"Stopped on redirect status HTTP {result.http_status}.")
            elif 400 <= result.http_status < 500:
                score -= 12
                reasons.append(f"HTTP client error status {result.http_status}.")
            elif 500 <= result.http_status < 600:
                score -= 10
                reasons.append(f"HTTP server error status {result.http_status}.")

        if result.redirect_error:
            score -= 12
            reasons.append(f"Redirect issue: {result.redirect_error}")

        if result.http_status is not None:
            is_plain_http = result.final_url.lower().startswith("http://")
            applicable = [
                (key, label, pts)
                for key, (label, pts) in REQUIRED_SECURITY_HEADERS.items()
                if not (is_plain_http and key == "strict-transport-security")
            ]
            missing_items = [(label, pts) for key, label, pts in applicable if not result.security_headers.get(key)]
            if missing_items:
                penalty = min(sum(pts for _, pts in missing_items), 12)
                score -= penalty
                missing_names = ", ".join(label for label, _ in missing_items)
                suffix = " (HSTS skipped on HTTP)" if is_plain_http else ""
                reasons.append(f"Missing security header(s): {missing_names}{suffix}.")
            else:
                reasons.append(f"All {len(applicable)} applicable HTTP security headers are present.")

    if result.domain_age_days is not None:
        years = result.domain_age_days / 365.25
        if result.domain_age_days < 30:
            score -= 25
            reasons.append(f"Domain is very new ({result.domain_age_days} days old).")
        elif result.domain_age_days < 180:
            score -= 18
            reasons.append(f"Domain is less than 6 months old ({result.domain_age_days} days old).")
        elif result.domain_age_days < 365:
            score -= 10
            reasons.append(f"Domain is less than 1 year old ({result.domain_age_days} days old).")
        else:
            reasons.append(f"Domain is well established ({years:.1f} years old).")
    elif not result.offline_mode and result.domain_age_note:
        reasons.append(f"Domain age unavailable: {result.domain_age_note}")

    if result.dns_checks.get("available"):
        present: List[str] = []
        if result.dns_checks.get("spf"):
            present.append("SPF")
        if result.dns_checks.get("dmarc"):
            present.append("DMARC")
        if result.dns_checks.get("caa"):
            present.append("CAA")
        if result.dns_checks.get("mx_null"):
            present.append("Null MX (anti-spoofing, no mail)")
        elif result.dns_checks.get("mx"):
            present.append("MX")
        if present:
            reasons.append(f"DNS trust records found: {', '.join(present)}.")
        else:
            reasons.append("No SPF, DMARC, MX, or CAA DNS records detected.")
        if result.dns_checks.get("spf_warning"):
            reasons.append(f"DNS warning: {result.dns_checks['spf_warning']}")

    cap_reason: Optional[str] = None
    if not result.offline_mode:
        if result.http_status is None and result.ssl_status == "unreachable" and score > UNREACHABLE_SCORE_CAP:
            score = UNREACHABLE_SCORE_CAP
            cap_reason = f"Score capped at {UNREACHABLE_SCORE_CAP} because the site could not be reached for inspection."
            reasons.append(cap_reason)
        elif result.is_shared_hosting and score > SHARED_HOST_SCORE_CAP:
            score = SHARED_HOST_SCORE_CAP
            cap_reason = f"Score capped at {SHARED_HOST_SCORE_CAP} because the link uses shared hosting."
            reasons.append(cap_reason)
        elif result.domain_age_days is None and score > PARTIAL_CHECK_SCORE_CAP:
            score = PARTIAL_CHECK_SCORE_CAP
            cap_reason = f"Score capped at {PARTIAL_CHECK_SCORE_CAP} because domain age could not be verified."
            reasons.append(cap_reason)

    score = max(0, min(100, score))
    if score >= 80:
        verdict = "LOW RISK"
    elif score >= 50:
        verdict = "MODERATE RISK"
    else:
        verdict = "HIGH RISK"

    recommendation = _build_recommendation(verdict, result)
    return score, verdict, recommendation, reasons, cap_reason


# ---------------------------------------------------------------------------
# Main analysis orchestrator
# ---------------------------------------------------------------------------

def analyze_url(
    raw_url: str,
    offline: bool = False,
    timeout: int = DEFAULT_TIMEOUT,
    status_callback: Optional[Callable[[str], None]] = None,
    _allow_private_ips: bool = False,
    blocklist: Optional[Tuple[set[str], set[str]]] = None,
    extract_text: bool = False,
    tor_enabled: bool = False,
    tor_host: str = DEFAULT_TOR_HOST,
    tor_port: Optional[int] = None,
    rdap_cache_path: Optional[Path] = None,
) -> CheckResult:
    """Run all safety checks for a single URL and return a structured CheckResult."""
    candidate = raw_url
    if extract_text:
        extracted = extract_url_from_text(raw_url)
        if not extracted:
            raise ValueError("No URL or domain found in input text.")
        candidate = extracted

    normalized, scheme_defaulted = normalize_url(candidate, refang=extract_text)
    parsed = urlparse(normalized)
    hostname = parsed.hostname or ""
    eff_domain, base_domain, shared_plat, is_shared = analyze_domain_info(normalized)

    tor_proxy: Optional[Tuple[str, int]] = None
    if tor_enabled and not offline:
        tor_proxy = resolve_tor_proxy(True, tor_host=tor_host, tor_port=tor_port)
        timeout = max(timeout, DEFAULT_TOR_TIMEOUT)

    result = CheckResult(
        input_url=candidate.strip(),
        normalized_url=normalized,
        scheme_defaulted=scheme_defaulted,
        domain=eff_domain,
        base_domain=base_domain,
        shared_hosting_platform=shared_plat,
        is_shared_hosting=is_shared,
        hostname=hostname,
        port=parsed.port,
        final_url=normalized,
        offline_mode=offline,
        tor_used=(tor_proxy is not None),
        tor_proxy=(f"{tor_proxy[0]}:{tor_proxy[1]}" if tor_proxy else None),
        checked_at_utc=utc_now().isoformat(),
    )

    if offline:
        if status_callback:
            status_callback("Running static/offline phishing analysis...")
        result.blocklist_match = check_local_blocklist([normalized], blocklist)
        signal_items, brand_hit = analyze_url_signals(normalized)
        result.brand_impersonation = brand_hit
        result.phishing_signals = [msg for msg, _ in signal_items]
        result.ssl_status = "skipped"
        result.ssl_message = "Skipped (offline mode)."
        result.domain_age_note = "Skipped (offline mode)."
        result.dns_checks = {"available": False, "note": "Skipped (offline mode)."}
        result.score, result.verdict, result.recommendation, result.reasons, result.score_capped_reason = (
            calculate_score_and_verdict(result, signal_items)
        )
        return result

    if status_callback:
        prefix = "via Tor " if tor_proxy else ""
        status_callback(f"Checking redirects, headers & page HTML {prefix}...")

    http_info = fetch_redirects_and_headers(
        normalized, timeout=timeout, allow_private=_allow_private_ips, tor_proxy=tor_proxy
    )

    if (
        scheme_defaulted
        and not http_info["ssrf_blocked"]
        and not http_info["http_error_is_ssl"]
        and not _is_unreachable_error_text(http_info["http_error"])
        and http_info["status_code"] is None
        and normalized.startswith("https://")
    ):
        http_fallback_url = "http://" + normalized[len("https://"):]
        fallback_info = fetch_redirects_and_headers(
            http_fallback_url, timeout=timeout, allow_private=_allow_private_ips, tor_proxy=tor_proxy
        )
        if fallback_info["status_code"] is not None or fallback_info["redirects"]:
            http_info = fallback_info
            result.scheme_fallback_note = (
                "Defaulted to https://, but HTTPS could not connect; fell back to http:// which responded."
            )

    result.redirects = http_info["redirects"]
    result.final_url = http_info["final_url"]
    result.redirect_error = http_info["redirect_error"]
    result.http_status = http_info["status_code"]
    result.http_reason = http_info["reason"]
    result.http_error = http_info["http_error"]
    result.http_error_is_ssl = http_info["http_error_is_ssl"]
    result.http_header_method = http_info["http_header_method"]
    result.content_type = http_info.get("content_type")
    result.security_headers = http_info["security_headers"]
    result.ssrf_blocked = http_info["ssrf_blocked"]
    result.ssrf_reason = http_info["ssrf_reason"]

    if result.ssrf_blocked:
        result.score, result.verdict, result.recommendation, result.reasons, result.score_capped_reason = (
            calculate_score_and_verdict(result, [])
        )
        return result

    final_parsed = urlparse(result.final_url)
    final_eff, final_base, final_plat, final_shared = analyze_domain_info(result.final_url)
    result.hostname = final_parsed.hostname or hostname
    result.port = final_parsed.port
    result.domain = final_eff or eff_domain
    result.base_domain = final_base or base_domain
    result.shared_hosting_platform = final_plat
    result.is_shared_hosting = final_shared

    dns_failed = _is_dns_lookup_failure(result.http_error)

    if result.http_status is None and not result.http_error_is_ssl and result.http_error:
        result.ssl_valid = None
        result.ssl_status = "unreachable"
        result.ssl_message = (
            "Not checked (domain did not resolve in DNS)."
            if dns_failed
            else "Not checked (host was unreachable)."
        )
    else:
        if status_callback:
            status_callback("Checking SSL/TLS certificate...")
        ssl_valid, ssl_msg, ssl_issuer, ssl_days, ssl_status = check_ssl_certificate(
            result.final_url, timeout=timeout, allow_private=_allow_private_ips, tor_proxy=tor_proxy
        )
        result.ssl_valid = ssl_valid
        result.ssl_message = ssl_msg
        result.ssl_issuer = ssl_issuer
        result.ssl_days_remaining = ssl_days
        result.ssl_status = ssl_status

    if status_callback:
        status_callback("Looking up domain registration (RDAP/WHOIS)...")
    reg_info = lookup_domain_registration(
        result.base_domain,
        timeout=timeout,
        tor_proxy=tor_proxy,
        rdap_cache_path=rdap_cache_path,
    )
    result.domain_source = reg_info["source"]
    result.creation_date = reg_info["creation_date"]
    result.expiration_date = reg_info["expiration_date"]
    result.registrar = reg_info["registrar"]
    result.domain_age_days = reg_info["age_days"]
    result.domain_age_note = reg_info["note"]
    result.domain_not_found = bool(reg_info.get("not_found"))

    if dns_failed and not tor_proxy:
        result.dns_checks = {
            "available": False,
            "note": "Skipped (domain did not resolve in DNS).",
        }
    else:
        if status_callback:
            status_callback("Checking DNS email-trust records...")
        result.dns_checks = check_dns_trust(
            result.base_domain, timeout=timeout, tor_enabled=(tor_proxy is not None)
        )

    all_chain_urls = [normalized] + list(result.redirects)
    result.blocklist_match = check_local_blocklist(all_chain_urls, blocklist)

    signal_items, url_brand = analyze_url_signals(normalized, redirects=result.redirects)
    html_items, html_brand = analyze_html_content(
        result.final_url,
        http_info.get("html_bytes") or b"",
        content_type=result.content_type,
        is_shared_hosting=result.is_shared_hosting,
        domain_age_days=result.domain_age_days,
    )

    result.brand_impersonation = url_brand or html_brand
    result.phishing_signals = [msg for msg, _ in signal_items]
    result.html_findings = [msg for msg, _ in html_items]

    result.score, result.verdict, result.recommendation, result.reasons, result.score_capped_reason = (
        calculate_score_and_verdict(result, signal_items, html_items=html_items)
    )
    return result


# ---------------------------------------------------------------------------
# Terminal & HTML output formatting
# ---------------------------------------------------------------------------

def _supports_color(no_color_flag: bool = False) -> bool:
    if no_color_flag or os.environ.get("NO_COLOR") is not None:
        return False
    return sys.stdout.isatty()


def _colorize(text: str, code: str, use_color: bool) -> str:
    return f"\033[{code}m{text}\033[0m" if use_color else text


def _verdict_ansi_code(verdict: str) -> str:
    if verdict == "LOW RISK":
        return "1;32"
    if verdict == "MODERATE RISK":
        return "1;33"
    if verdict == "HIGH RISK":
        return "1;31"
    return "1;37"


def _score_bar(score: int, width: int = 20) -> str:
    if score < 0:
        return "░" * width
    filled = max(0, min(width, round((score / 100) * width)))
    return "█" * filled + "░" * (width - filled)


def _format_score_text(score: int) -> str:
    return "N/A" if score < 0 else f"{score}/100"


def _format_dns_summary(dns_checks: Dict[str, Any]) -> str:
    parts: List[str] = []
    if dns_checks.get("mx_null"):
        parts.append("Null MX (no mail — anti-spoofing)")
    elif dns_checks.get("mx"):
        parts.append("MX")
    for key in ("spf", "dmarc", "caa"):
        if dns_checks.get(key):
            parts.append(key.upper())
    return ", ".join(parts) if parts else "None found"


def format_short(result: CheckResult, defang: bool = False, use_color: bool = False) -> str:
    sc = "N/A" if result.score < 0 else f"{result.score:3d}/100"
    badge = _colorize(f"[{result.verdict:13s} {sc:>7s}]", _verdict_ansi_code(result.verdict), use_color)
    target = defang_url(result.final_url or result.normalized_url) if defang else (result.final_url or result.normalized_url)
    return f"{badge} {target} — {result.recommendation}"


def format_report(
    result: CheckResult,
    label: Optional[str] = None,
    defang: bool = False,
    use_color: bool = False,
    verbose: bool = False,
) -> str:
    def _u(u: str) -> str:
        return defang_url(u) if defang else u

    def _t(text: str) -> str:
        return defang_text(text) if defang else text

    lines: List[str] = []
    header_text = f"=== {label} ===" if label else "=== Website Safety Report ==="
    lines.append(_colorize(header_text, "1", use_color))

    bar = _score_bar(result.score)
    verdict_colored = _colorize(f"[{result.verdict}]", _verdict_ansi_code(result.verdict), use_color)
    lines.append(f"Score       : {bar} {_format_score_text(result.score)}  {verdict_colored}")
    lines.append(f"Advice      : {_t(result.recommendation)}")
    lines.append(f"URL Checked : {_u(result.input_url)}")
    if result.normalized_url != result.input_url:
        note = " (defaulted to https://)" if result.scheme_defaulted else ""
        lines.append(f"Normalized  : {_u(result.normalized_url)}{note}")
    if result.is_shared_hosting and result.shared_hosting_platform:
        lines.append(f"Domain      : {_t(result.domain)} (shared host: {_t(result.shared_hosting_platform)})")
    else:
        lines.append(f"Domain      : {_t(result.domain) if result.domain else 'N/A'}")
    if result.offline_mode:
        lines.append("Mode        : Offline / static analysis only")
    elif result.tor_used:
        lines.append(f"Mode        : Tor SOCKS5 proxy ({result.tor_proxy})")
    if result.redirects:
        lines.append(f"Redirects   : {len(result.redirects)} hop(s) -> {_u(result.final_url)}")
        if verbose:
            for idx, hop in enumerate(result.redirects, start=1):
                lines.append(f"              hop {idx}: {_u(hop)}")
    elif result.final_url and result.final_url != result.normalized_url:
        lines.append(f"Final URL   : {_u(result.final_url)}")

    lines.append(_colorize("Key Findings:", "1", use_color))
    for reason in result.reasons:
        lines.append(f"  - {_t(reason)}")

    if not result.offline_mode and not result.ssrf_blocked:
        lines.append(_colorize("Technical Details:", "2", use_color))
        if result.http_status is not None:
            via = f" via {result.http_header_method}" if (verbose and result.http_header_method) else ""
            status_desc = f"{result.http_status} {result.http_reason or ''}".strip()
            lines.append(f"  HTTP Status : {status_desc}{via}")
        elif result.http_error_is_ssl and result.ssl_valid is False:
            lines.append("  HTTP Status : Not fetched (TLS handshake failed — see SSL / TLS below)")
        elif result.http_error:
            lines.append(f"  HTTP Status : Error ({_t(result.http_error)})")

        lines.append(f"  SSL / TLS   : {_t(result.ssl_message)}")

        if result.http_status is not None:
            is_plain_http = result.final_url.lower().startswith("http://")
            applicable = [
                (key, label_name)
                for key, (label_name, _pts) in REQUIRED_SECURITY_HEADERS.items()
                if not (is_plain_http and key == "strict-transport-security")
            ]
            present_hdrs = [lbl for k, lbl in applicable if result.security_headers.get(k)]
            missing_hdrs = [lbl for k, lbl in applicable if not result.security_headers.get(k)]
            extras = []
            if missing_hdrs:
                extras.append(f"missing: {', '.join(missing_hdrs)}")
            if is_plain_http:
                extras.append("HSTS N/A on HTTP")
            extra_str = f" ({'; '.join(extras)})" if extras else ""
            lines.append(f"  Sec Headers : {len(present_hdrs)}/{len(applicable)} present{extra_str}")

        if result.creation_date:
            src = f" via {result.domain_source}" if result.domain_source else ""
            age_str = f"{result.domain_age_days} days" if result.domain_age_days is not None else "unknown age"
            lines.append(f"  Domain Age  : Created {result.creation_date} ({age_str}){src}")
            if verbose and result.registrar:
                lines.append(f"  Registrar   : {_t(result.registrar)}")
        elif result.domain_age_note:
            lines.append(f"  Domain Age  : {_t(result.domain_age_note)}")

        if result.dns_checks.get("available"):
            lines.append(f"  DNS Trust   : {_format_dns_summary(result.dns_checks)}")
            if verbose:
                if result.dns_checks.get("mx"):
                    lines.append(f"    MX        : {', '.join(_t(x) for x in result.dns_checks['mx'])}")
                if result.dns_checks.get("spf"):
                    lines.append(f"    SPF       : {_t(result.dns_checks['spf'])}")
                if result.dns_checks.get("dmarc"):
                    lines.append(f"    DMARC     : {_t(result.dns_checks['dmarc'])}")
                if result.dns_checks.get("caa"):
                    lines.append(f"    CAA       : {', '.join(_t(x) for x in result.dns_checks['caa'])}")
        elif result.dns_checks.get("note"):
            lines.append(f"  DNS Trust   : {_t(result.dns_checks['note'])}")

    return "\n".join(lines)


def render_html_report(
    items: List[Tuple[Optional[str], CheckResult]],
    defang: bool = False,
) -> str:
    """Render one or more CheckResults as a safe, self-contained HTML report."""
    def _esc(val: Any) -> str:
        return html.escape(str(val), quote=True)

    def _u(u: str) -> str:
        return _esc(defang_url(u) if defang else u)

    def _t(text: str) -> str:
        return _esc(defang_text(text) if defang else text)

    cards_html: List[str] = []
    for label, res in items:
        if res.verdict == "LOW RISK":
            badge_cls = "low"
        elif res.verdict == "MODERATE RISK":
            badge_cls = "mod"
        elif res.verdict == "HIGH RISK":
            badge_cls = "high"
        else:
            badge_cls = "unk"

        score_disp = _format_score_text(res.score)
        bar_width = max(0, min(100, res.score))
        title = _esc(label) if label else _u(res.domain or res.input_url)
        reasons_li = "".join(f"<li>{_t(r)}</li>" for r in res.reasons)

        recovery_html = ""
        if res.verdict == "HIGH RISK" and not res.ssrf_blocked:
            recovery_html = (
                "<div class='recovery'><strong>Already clicked it?</strong> "
                "Close the tab, change your password on the official site (not via the link), "
                "sign out of other sessions, turn on 2FA/passkeys, and call your bank if you entered payment info.</div>"
            )

        tech_rows: List[str] = []
        if not res.offline_mode and not res.ssrf_blocked:
            if res.http_status is not None:
                http_val = _esc(f"{res.http_status} {res.http_reason or ''}".strip())
            elif res.http_error_is_ssl and res.ssl_valid is False:
                http_val = "Not fetched (TLS handshake failed)"
            else:
                http_val = _t(res.http_error or "N/A")
            tech_rows.append(f"<tr><th>HTTP Status</th><td>{http_val}</td></tr>")
            tech_rows.append(f"<tr><th>SSL / TLS</th><td>{_t(res.ssl_message)}</td></tr>")
            if res.tor_used:
                tech_rows.append(f"<tr><th>Privacy Mode</th><td>Tor SOCKS5 ({_esc(res.tor_proxy)})</td></tr>")
            if res.creation_date:
                age_txt = f"Created {res.creation_date} ({res.domain_age_days} days)"
                if res.domain_source:
                    age_txt += f" via {res.domain_source}"
                tech_rows.append(f"<tr><th>Domain Age</th><td>{_esc(age_txt)}</td></tr>")
            elif res.domain_age_note:
                tech_rows.append(f"<tr><th>Domain Age</th><td>{_t(res.domain_age_note)}</td></tr>")
            if res.dns_checks.get("available"):
                tech_rows.append(f"<tr><th>DNS Trust</th><td>{_esc(_format_dns_summary(res.dns_checks))}</td></tr>")
            elif res.dns_checks.get("note"):
                tech_rows.append(f"<tr><th>DNS Trust</th><td>{_t(res.dns_checks['note'])}</td></tr>")
            if res.registrar:
                tech_rows.append(f"<tr><th>Registrar</th><td>{_t(res.registrar)}</td></tr>")

        details_block = (
            f"<details><summary>Technical details</summary><table>{''.join(tech_rows)}</table></details>"
            if tech_rows
            else ""
        )

        redirects_html = ""
        if res.redirects:
            redirects_html = (
                f"<div class='meta'><strong>Redirects:</strong> {len(res.redirects)} hop(s) &rarr; "
                f"<code>{_u(res.final_url)}</code></div>"
            )

        cards_html.append(
            f"""<section class="card">
  <div class="card-head">
    <div>
      <h2>{title}</h2>
      <div class="url"><code>{_u(res.input_url)}</code></div>
    </div>
    <div class="badge {badge_cls}">{_esc(res.verdict)} &middot; {_esc(score_disp)}</div>
  </div>
  <div class="bar-track"><div class="bar-fill {badge_cls}" style="width:{bar_width}%"></div></div>
  <p class="advice">{_t(res.recommendation)}</p>
  {recovery_html}
  {redirects_html}
  <h3>Key findings</h3>
  <ul>{reasons_li}</ul>
  {details_block}
</section>"""
        )

    generated = _esc(utc_now().strftime("%Y-%m-%d %H:%M UTC"))
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Website Safety Report</title>
<style>
  :root {{ color-scheme: light dark; --bg:#f5f7fa; --card:#fff; --text:#18212f; --muted:#5a6677; --border:#dce2ea; --warn-bg:#fef2f2; --warn-bd:#fecaca; }}
  @media (prefers-color-scheme: dark) {{
    :root {{ --bg:#0f141c; --card:#171f2b; --text:#e8edf4; --muted:#9aa7b8; --border:#2a3647; --warn-bg:#2a1418; --warn-bd:#7f1d1d; }}
  }}
  body {{ margin:0; padding:24px 16px; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); }}
  main {{ max-width:760px; margin:0 auto; }}
  header {{ margin-bottom:20px; }}
  header h1 {{ margin:0 0 4px; font-size:1.5rem; }}
  header p {{ margin:0; color:var(--muted); font-size:0.9rem; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:18px 20px; margin-bottom:16px; }}
  .card-head {{ display:flex; justify-content:space-between; gap:12px; align-items:flex-start; flex-wrap:wrap; }}
  .card h2 {{ margin:0 0 4px; font-size:1.1rem; word-break:break-word; }}
  .card h3 {{ margin:14px 0 6px; font-size:0.92rem; color:var(--muted); text-transform:uppercase; letter-spacing:0.04em; }}
  .url, .meta {{ font-size:0.85rem; color:var(--muted); word-break:break-all; }}
  code {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:0.85em; }}
  .badge {{ font-weight:700; font-size:0.85rem; padding:6px 10px; border-radius:999px; white-space:nowrap; }}
  .badge.low {{ background:#dcfce7; color:#166534; }}
  .badge.mod {{ background:#fef3c7; color:#92400e; }}
  .badge.high {{ background:#fee2e2; color:#991b1b; }}
  .badge.unk {{ background:#e2e8f0; color:#334155; }}
  .bar-track {{ height:8px; background:var(--border); border-radius:999px; overflow:hidden; margin:12px 0; }}
  .bar-fill.low {{ background:#16a34a; height:100%; }}
  .bar-fill.mod {{ background:#d97706; height:100%; }}
  .bar-fill.high {{ background:#dc2626; height:100%; }}
  .bar-fill.unk {{ background:#94a3b8; height:100%; }}
  .advice {{ margin:8px 0 12px; font-weight:600; }}
  .recovery {{ background:var(--warn-bg); border:1px solid var(--warn-bd); border-radius:8px; padding:10px 12px; font-size:0.88rem; margin:10px 0; line-height:1.4; }}
  ul {{ margin:0; padding-left:20px; }}
  li {{ margin:4px 0; line-height:1.4; }}
  details {{ margin-top:12px; border-top:1px solid var(--border); padding-top:10px; }}
  summary {{ cursor:pointer; color:var(--muted); font-size:0.9rem; font-weight:600; }}
  table {{ width:100%; border-collapse:collapse; margin-top:8px; font-size:0.88rem; }}
  th, td {{ text-align:left; padding:5px 8px 5px 0; border-bottom:1px solid var(--border); vertical-align:top; word-break:break-word; }}
  th {{ width:130px; color:var(--muted); font-weight:600; }}
</style>
</head>
<body>
<main>
  <header>
    <h1>Website Safety Report</h1>
    <p>Generated by Website Safety Checker v{_esc(VERSION)} &middot; {generated}</p>
  </header>
  {"".join(cards_html)}
</main>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# CLI helpers & entry point
# ---------------------------------------------------------------------------

def _positive_int(value: str) -> int:
    ivalue = int(value)
    if ivalue <= 0:
        raise argparse.ArgumentTypeError("Must be a positive integer.")
    return ivalue


def _non_negative_float(value: str) -> float:
    fvalue = float(value)
    if fvalue < 0:
        raise argparse.ArgumentTypeError("Delay cannot be negative.")
    return fvalue


def _make_status_printer(enabled: bool) -> Tuple[Optional[Callable[[str], None]], Callable[[], None]]:
    if not enabled:
        return None, lambda: None

    def _update(msg: str) -> None:
        sys.stderr.write(f"\r\033[K  ... {msg}")
        sys.stderr.flush()

    def _clear() -> None:
        sys.stderr.write("\r\033[K")
        sys.stderr.flush()

    return _update, _clear


def _emit_results(
    items: List[Tuple[Optional[str], CheckResult]],
    args: argparse.Namespace,
    use_color: bool,
) -> None:
    if args.html:
        html_doc = render_html_report(items, defang=args.defang)
        Path(args.html).write_text(html_doc, encoding="utf-8")
        if not args.json:
            print(f"Saved HTML report to {args.html}", file=sys.stderr)

    if args.json:
        payloads: List[Dict[str, Any]] = []
        for label, res in items:
            payload = asdict(res)
            if payload.get("score", 0) < 0:
                payload["score"] = None
            if label:
                payload["demo_label"] = label
            if args.defang:
                payload["defanged_url"] = defang_url(res.final_url or res.normalized_url)
            payloads.append(payload)
        out_obj: Any = payloads if (args.demo or args.batch or len(payloads) > 1) else payloads[0]
        print(json.dumps(out_obj, indent=2))
        return

    for idx, (label, res) in enumerate(items):
        if args.short:
            print(format_short(res, defang=args.defang, use_color=use_color))
        else:
            if idx > 0:
                print()
            print(
                format_report(
                    res,
                    label=label,
                    defang=args.defang,
                    use_color=use_color,
                    verbose=args.verbose,
                )
            )


def _read_batch_targets(source: str) -> List[str]:
    if source == "-":
        raw_lines = sys.stdin.read().splitlines()
    else:
        raw_lines = Path(source).read_text(encoding="utf-8", errors="replace").splitlines()
    return [ln.strip() for ln in raw_lines if ln.strip() and not ln.strip().startswith("#")]


def _run_interactive_loop(
    args: argparse.Namespace,
    use_color: bool,
    blocklist: Optional[Tuple[set[str], set[str]]],
) -> int:
    tor_note = " [Tor ON]" if args.tor else ""
    print(f"Website Safety Checker v{VERSION}{tor_note} — paste a URL or whole message ('q' to quit).")
    while True:
        try:
            raw = input("\nCheck> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nDone.")
            return 0
        if raw.lower() in ("q", "quit", "exit"):
            print("Done.")
            return 0
        if not raw:
            continue

        cb, clear = _make_status_printer(sys.stderr.isatty() and not args.json and not args.offline)
        try:
            res = analyze_url(
                raw,
                offline=args.offline,
                timeout=args.timeout,
                status_callback=cb,
                _allow_private_ips=args.allow_private,
                blocklist=blocklist,
                extract_text=True,
                tor_enabled=args.tor,
                tor_port=args.tor_port,
            )
        except (ValueError, RuntimeError) as exc:
            clear()
            print(f"Could not check input: {exc}", file=sys.stderr)
            continue
        clear()

        if args.short:
            print(format_short(res, defang=args.defang, use_color=use_color))
        else:
            print(format_report(res, defang=args.defang, use_color=use_color, verbose=args.verbose))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="urlcheck",
        description="Check any link for phishing, brand lookalikes, TLS issues, headers, HTML forms, age, and DNS trust.",
    )
    parser.add_argument("url", nargs="?", help="URL, domain, or (with --extract) copied message text.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    parser.add_argument("--demo", action="store_true", help="Run built-in benign vs. risky URL demo.")
    parser.add_argument("--batch", metavar="FILE", help="Check URLs from a file or '-' for stdin.")
    parser.add_argument(
        "--delay",
        type=_non_negative_float,
        default=DEFAULT_BATCH_DELAY,
        help=f"Pause in seconds between live --batch checks (default: {DEFAULT_BATCH_DELAY}).",
    )
    parser.add_argument("--extract", action="store_true", help="Extract & refang the first link from text.")
    parser.add_argument("--blocklist", metavar="FILE", help="Optional local plain-text blocklist file.")
    parser.add_argument("--tor", action="store_true", help="Route live checks via local Tor SOCKS5 proxy (9050/9150).")
    parser.add_argument("--tor-port", type=_positive_int, help="Explicit local Tor SOCKS5 port (implies --tor).")
    parser.add_argument("--json", action="store_true", help="Output machine-readable JSON.")
    parser.add_argument("--short", action="store_true", help="Compact one-line summary per URL.")
    parser.add_argument("--verbose", action="store_true", help="Show redirect hops, registrar, and raw DNS records.")
    parser.add_argument("--html", metavar="FILE", help="Save a shareable single-file HTML safety report.")
    parser.add_argument("--offline", action="store_true", help="Static analysis only (no network requests).")
    parser.add_argument("--defang", action="store_true", help="Defang URLs/domains everywhere in output.")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI terminal colors.")
    parser.add_argument(
        "--timeout",
        type=_positive_int,
        default=DEFAULT_TIMEOUT,
        help=f"Per-request timeout in seconds (default: {DEFAULT_TIMEOUT}).",
    )
    parser.add_argument(
        "--allow-private",
        action="store_true",
        help="Disable SSRF guard for private/local IPs (trusted internal targets only).",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.tor_port:
        args.tor = True
    use_color = _supports_color(args.no_color)

    blocklist: Optional[Tuple[set[str], set[str]]] = None
    if args.blocklist:
        try:
            blocklist = load_blocklist(args.blocklist)
        except OSError as exc:
            print(f"Error loading blocklist '{args.blocklist}': {exc}", file=sys.stderr)
            return 1

    if args.allow_private:
        print(
            "Warning: --allow-private disables SSRF protection; use only on trusted local targets.",
            file=sys.stderr,
        )

    if args.demo:
        items: List[Tuple[Optional[str], CheckResult]] = []
        show_prog = sys.stderr.isatty() and not args.json
        for target in DEMO_TARGETS:
            use_offline = args.offline or bool(target["offline"])
            cb, clear = _make_status_printer(show_prog and not use_offline)
            try:
                res = analyze_url(
                    target["url"],
                    offline=use_offline,
                    timeout=args.timeout,
                    status_callback=cb,
                    blocklist=blocklist,
                    tor_enabled=args.tor,
                    tor_port=args.tor_port,
                )
            except RuntimeError as exc:
                clear()
                print(f"Error: {exc}", file=sys.stderr)
                return 3
            clear()
            items.append((target["label"], res))
        _emit_results(items, args, use_color)
        return 0

    if args.batch:
        try:
            targets = _read_batch_targets(args.batch)
        except OSError as exc:
            print(f"Error reading batch file '{args.batch}': {exc}", file=sys.stderr)
            return 1
        if not targets:
            print("Error: No URLs found in batch input.", file=sys.stderr)
            return 1
        items = []
        for idx, entry in enumerate(targets):
            if idx > 0 and not args.offline and args.delay > 0:
                time.sleep(args.delay)
            try:
                res = analyze_url(
                    entry,
                    offline=args.offline,
                    timeout=args.timeout,
                    _allow_private_ips=args.allow_private,
                    blocklist=blocklist,
                    extract_text=args.extract,
                    tor_enabled=args.tor,
                    tor_port=args.tor_port,
                )
                items.append((None, res))
            except ValueError as exc:
                print(f"Skipping invalid entry '{entry}': {exc}", file=sys.stderr)
            except RuntimeError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 3
        if not items:
            print("Error: No valid URLs to report.", file=sys.stderr)
            return 2
        _emit_results(items, args, use_color)
        return 0

    target_url = args.url
    if not target_url:
        if sys.stdin.isatty() and not args.json and not args.html:
            return _run_interactive_loop(args, use_color, blocklist)
        try:
            target_url = input().strip()
        except (EOFError, KeyboardInterrupt):
            print("Error: No URL provided.", file=sys.stderr)
            return 1

    if not target_url:
        print("Error: No URL provided.", file=sys.stderr)
        return 1

    cb, clear = _make_status_printer(sys.stderr.isatty() and not args.json and not args.offline)
    try:
        res = analyze_url(
            target_url,
            offline=args.offline,
            timeout=args.timeout,
            status_callback=cb,
            _allow_private_ips=args.allow_private,
            blocklist=blocklist,
            extract_text=args.extract,
            tor_enabled=args.tor,
            tor_port=args.tor_port,
        )
    except ValueError as exc:
        clear()
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except RuntimeError as exc:
        clear()
        print(f"Error: {exc}", file=sys.stderr)
        return 3
    clear()

    _emit_results([(None, res)], args, use_color)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
