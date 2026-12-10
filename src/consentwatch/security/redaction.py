"""Data redaction, URL sanitisation, path safety, CSV injection defence, and anonymisation."""

from __future__ import annotations

import hashlib
import hmac
import re
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

# Parameters explicitly approved to remain unredacted for consent/tracking research
APPROVED_RESEARCH_QUERY_PARAMS = frozenset(
    {
        # Google Analytics 4 / Tag Manager / Consent Mode
        "v",
        "tid",
        "en",
        "gtm",
        "gcs",
        "gcd",
        "npa",
        "dma",
        "dma_cps",
        "pscdl",
        "tag_exp",
        "t",
        "_s",
        "seg",
        "_fv",
        "_nsi",
        "_ss",
        "ep.anonymize_ip",
        # Meta Pixel
        "ev",
        "id",
        "noscript",
        "it",
        "coo",
        "rqm",
        # Hotjar / Clarity
        "hjid",
        "hjsv",
        "sv",
        "pid",
        # CMP scripts
        "cbid",
        "cid",
        "l",
        "cx",
    }
)

# Query keys always redacted due to PII, auth, or user-identifying token risk
SENSITIVE_PARAM_PATTERN = re.compile(
    r"(token|auth|secret|pass|pwd|key|session|sess|jwt|bearer|email|mail|phone|tel|"
    r"user|uid|userid|client_id|cid_pii|gclid|fbclid|msclkid|fbc|fbp|address|name|"
    r"dob|ssn|card|credit|iban|ip|cookie|signature|sig|nonce|code|oauth|api_key)",
    re.IGNORECASE,
)

EMAIL_VALUE_PATTERN = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")
JWT_VALUE_PATTERN = re.compile(r"^[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}$")
SAFE_FILENAME_PATTERN = re.compile(r"[^A-Za-z0-9._-]+")
NUMERIC_PATTERN = re.compile(r"^-?\d+(?:\.\d+)?$")


def sha256_prefix(value: str, length: int = 12) -> str:
    """Return a short deterministic SHA-256 hex prefix."""
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:length]


def redact_cookie_value(value: str, enabled: bool = True) -> tuple[str, int, str | None]:
    """Redact cookie value by default while preserving length and short hash prefix."""
    raw_len = len(value)
    digest = sha256_prefix(value, 10) if value else None
    if not enabled:
        return value, raw_len, digest
    if not value:
        return "", 0, None
    return f"[REDACTED:len={raw_len},sha256={digest}]", raw_len, digest


def sanitise_url(url: str, max_length: int = 1024) -> str:
    """Strip credentials and redact sensitive URL parameters while keeping research params."""
    if not url:
        return ""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "[UNPARSEABLE_URL]"

    # Strip embedded userinfo if ever encountered
    netloc = parts.hostname or ""
    if ":" in netloc and not netloc.startswith("["):
        netloc = f"[{netloc}]"
    if parts.port:
        netloc = f"{netloc}:{parts.port}"

    sanitised_pairs: list[tuple[str, str]] = []
    if parts.query:
        for key, val in parse_qsl(parts.query, keep_blank_values=True):
            key_lower = key.lower()
            if key_lower in APPROVED_RESEARCH_QUERY_PARAMS:
                # Even on approved params, redact obvious emails or JWTs
                if EMAIL_VALUE_PATTERN.search(val) or JWT_VALUE_PATTERN.match(val):
                    sanitised_pairs.append((key, "[REDACTED]"))
                elif len(val) > 128:
                    sanitised_pairs.append((key, f"[TRUNCATED:len={len(val)}]"))
                else:
                    sanitised_pairs.append((key, val))
            elif SENSITIVE_PARAM_PATTERN.search(key_lower) or EMAIL_VALUE_PATTERN.search(val) or JWT_VALUE_PATTERN.match(val):
                sanitised_pairs.append((key, "[REDACTED]"))
            elif len(val) > 40:
                sanitised_pairs.append((key, f"[REDACTED:len={len(val)}]"))
            else:
                # Non-approved unknown parameters are redacted by default to avoid PII leaks
                sanitised_pairs.append((key, "[REDACTED]"))

    rebuilt_query = urlencode(sanitised_pairs, doseq=True)
    rebuilt = urlunsplit((parts.scheme, netloc, parts.path, rebuilt_query, ""))
    if len(rebuilt) > max_length:
        return rebuilt[:max_length] + "...[TRUNCATED]"
    return rebuilt


def extract_approved_consent_params(url: str) -> dict[str, str]:
    """Extract documented Google Consent Mode / analytics query params from a URL."""
    target_keys = {"gcs", "gcd", "npa", "dma", "dma_cps", "pscdl", "tid", "en", "v", "ev", "id"}
    found: dict[str, str] = {}
    try:
        parts = urlsplit(url)
    except ValueError:
        return found
    for key, val in parse_qsl(parts.query, keep_blank_values=False):
        k = key.lower()
        if k in target_keys and len(val) <= 128 and not EMAIL_VALUE_PATTERN.search(val):
            found[k] = val
    return found


def safe_filename(name: str, max_length: int = 80, fallback: str = "item") -> str:
    """Sanitise a filename or path segment, eliminating traversal characters."""
    cleaned = SAFE_FILENAME_PATTERN.sub("_", name.strip()).strip("._-")
    if not cleaned or cleaned in {".", ".."}:
        cleaned = fallback
    return cleaned[:max_length]


def safe_resolve_under(base_dir: Path, relative_path: str | Path) -> Path:
    """Resolve relative_path strictly inside base_dir, raising ValueError on traversal."""
    base_resolved = base_dir.resolve()
    candidate = (base_resolved / relative_path).resolve()
    if candidate != base_resolved and base_resolved not in candidate.parents:
        raise ValueError(f"Path traversal blocked: '{relative_path}' escapes '{base_resolved}'.")
    return candidate


def csv_safe_cell(value: Any) -> str:
    """Format a value for CSV output with spreadsheet formula injection protection."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)

    text = str(value)
    if not text:
        return ""

    # Protect against Excel / Sheets / Calc formula injection (=, +, -, @, tab, CR)
    first_char = text[0]
    if first_char in {"=", "+", "@", "\t", "\r"}:
        return "'" + text
    if first_char == "-" and not NUMERIC_PATTERN.match(text):
        return "'" + text
    return text


def pseudonymise_website_id(website_id: str, url: str, salt: str) -> str:
    """Generate a stable pseudonymous website identifier using HMAC-SHA256."""
    key = salt.encode("utf-8")
    msg = f"{website_id}|{url}".encode()
    digest = hmac.new(key, msg, hashlib.sha256).hexdigest()[:12].upper()
    return f"ANON_{digest}"


def redact_ip(ip_address: str | None) -> str | None:
    """Partially mask an IP address before storing in audit manifests."""
    if not ip_address:
        return None
    if "." in ip_address:
        octets = ip_address.split(".")
        if len(octets) == 4:
            return f"{octets[0]}.{octets[1]}.{octets[2]}.xxx"
    if ":" in ip_address:
        groups = ip_address.split(":")
        return ":".join(groups[:3]) + "::xxxx"
    return "[REDACTED_IP]"
