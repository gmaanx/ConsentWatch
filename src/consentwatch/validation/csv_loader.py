"""CSV input loader, URL normalisation, duplicate detection, and security validation."""

from __future__ import annotations

import csv
import io
import re
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import tldextract

from consentwatch.models import (
    CSVValidationResult,
    InconclusiveReason,
    InvalidRowReport,
    WebsiteInput,
)
from consentwatch.security.network_policy import NetworkSecurityPolicy
from consentwatch.security.redaction import safe_filename, sha256_prefix

# Offline PSL extractor so CSV validation never triggers unexpected network calls
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

URL_COLUMN_CANDIDATES = ("url", "website", "website_url", "site_url", "domain")
ID_COLUMN_CANDIDATES = ("website_id", "site_id", "id", "identifier")
NOTES_COLUMN_CANDIDATES = ("notes", "note", "label", "category")
SCHEME_PREFIX_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
NON_HTTP_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


def extract_registrable_domain(hostname: str) -> str:
    """Return public-suffix-aware registrable domain (e.g., shop.example.co.uk -> example.co.uk)."""
    clean_host = hostname.strip().lower().rstrip(".")
    if not clean_host:
        return ""
    extracted = _TLD_EXTRACTOR(clean_host)
    if extracted.domain and extracted.suffix:
        return f"{extracted.domain}.{extracted.suffix}"
    return clean_host


def normalise_url(raw_url: str) -> tuple[str, str]:
    """Normalise a raw URL string and return (normalised_url, hostname).

    Handles missing http/https schemes while explicitly rejecting unsupported schemes.
    """
    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("URL value is empty.")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError("URL contains whitespace characters.")

    if SCHEME_PREFIX_RE.match(cleaned):
        candidate = cleaned
    elif NON_HTTP_SCHEME_RE.match(cleaned):
        # Distinguish host:port (e.g. example.com:8080) from schemes like javascript:, file:, mailto:
        prefix = cleaned.split(":", 1)[0].lower()
        rest = cleaned.split(":", 1)[1]
        if rest and rest.split("/", 1)[0].isdigit():
            candidate = f"https://{cleaned}"
        else:
            raise ValueError(
                f"Unsupported URL scheme '{prefix}'; only http and https are supported."
            )
    else:
        candidate = f"https://{cleaned}"

    parts = urlsplit(candidate)
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported URL scheme '{scheme}'; only http and https are supported.")

    hostname = (parts.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise ValueError("URL is missing a valid hostname.")

    # Convert internationalized domain names to ASCII punycode safely
    try:
        hostname_ascii = hostname.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"Invalid internationalised hostname '{hostname}': {exc}") from exc

    port = parts.port
    netloc = f"[{hostname_ascii}]" if ":" in hostname_ascii else hostname_ascii
    if port is not None and not (
        (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    ):
        netloc = f"{netloc}:{port}"

    if parts.username or parts.password:
        raise ValueError("URLs containing embedded credentials are not allowed.")

    path = parts.path or "/"
    # Drop URL fragments since they are client-side only
    normalised = urlunsplit((scheme, netloc, path, parts.query, ""))
    return normalised, hostname_ascii


def build_stable_website_id(
    normalised_url: str,
    hostname: str,
    provided_id: str | None = None,
    used_ids: set[str] | None = None,
) -> str:
    """Create a deterministic, filesystem-safe website identifier."""
    used = used_ids if used_ids is not None else set()
    if provided_id and provided_id.strip():
        base = safe_filename(provided_id.strip(), max_length=48, fallback="site")
        candidate = base
        if candidate in used:
            candidate = f"{base}_{sha256_prefix(normalised_url, 6)}"
        return candidate

    slug = safe_filename(hostname.replace(".", "_"), max_length=32, fallback="site")
    digest = sha256_prefix(normalised_url, 8)
    return f"site_{slug}_{digest}"


def _find_column(fieldnames: list[str], candidates: tuple[str, ...]) -> str | None:
    lower_map = {name.strip().lower(): name for name in fieldnames if name}
    for cand in candidates:
        if cand in lower_map:
            return lower_map[cand]
    return None


def load_websites_from_csv_text(
    csv_text: str,
    source_label: str,
    policy: NetworkSecurityPolicy,
) -> CSVValidationResult:
    """Parse and validate CSV text (UTF-8 / UTF-8 BOM safe) without crashing on bad rows."""
    # Strip BOM if passed raw text with BOM
    text = csv_text.lstrip("\ufeff")
    if not text.strip():
        return CSVValidationResult(
            source_path=source_label,
            total_rows=0,
            warnings=["Input CSV is empty."],
        )

    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        return CSVValidationResult(
            source_path=source_label,
            total_rows=0,
            warnings=["Input CSV has no header row."],
        )

    url_col = _find_column(list(reader.fieldnames), URL_COLUMN_CANDIDATES)
    if url_col is None:
        raise ValueError(
            "Input CSV must include a 'url' column (accepted aliases: "
            f"{', '.join(URL_COLUMN_CANDIDATES)}). Found columns: {reader.fieldnames}"
        )

    id_col = _find_column(list(reader.fieldnames), ID_COLUMN_CANDIDATES)
    notes_col = _find_column(list(reader.fieldnames), NOTES_COLUMN_CANDIDATES)

    result = CSVValidationResult(source_path=source_label, total_rows=0)
    seen_urls: dict[str, int] = {}
    used_ids: set[str] = set()

    for idx, row in enumerate(reader, start=2):  # Row 1 is header
        # Skip completely blank lines silently
        if not any((v or "").strip() for v in row.values() if isinstance(v, str)):
            continue

        result.total_rows += 1
        raw_url = (row.get(url_col) or "").strip()
        provided_id = (row.get(id_col) or "").strip() if id_col else None
        notes = (row.get(notes_col) or "").strip() if notes_col else None

        try:
            norm_url, hostname = normalise_url(raw_url)
        except ValueError as exc:
            result.invalid_rows.append(
                InvalidRowReport(
                    row_number=idx,
                    raw_url=raw_url,
                    provided_id=provided_id or None,
                    reason=InconclusiveReason.INVALID_URL,
                    error_message=str(exc),
                )
            )
            continue

        policy_check = policy.validate_url_sync(norm_url)
        if not policy_check.allowed:
            result.invalid_rows.append(
                InvalidRowReport(
                    row_number=idx,
                    raw_url=raw_url,
                    provided_id=provided_id or None,
                    reason=InconclusiveReason.NETWORK_POLICY_BLOCKED,
                    error_message=policy_check.reason or "Blocked by network security policy.",
                )
            )
            continue

        if norm_url in seen_urls:
            result.duplicate_rows.append(
                InvalidRowReport(
                    row_number=idx,
                    raw_url=raw_url,
                    provided_id=provided_id or None,
                    reason=InconclusiveReason.INVALID_URL,
                    error_message=(
                        f"Duplicate normalised URL '{norm_url}' (first seen at row {seen_urls[norm_url]})."
                    ),
                )
            )
            continue

        seen_urls[norm_url] = idx
        website_id = build_stable_website_id(norm_url, hostname, provided_id, used_ids)
        used_ids.add(website_id)
        registrable_domain = extract_registrable_domain(hostname)

        result.valid_websites.append(
            WebsiteInput(
                website_id=website_id,
                original_url=raw_url,
                normalised_url=norm_url,
                registrable_domain=registrable_domain,
                row_number=idx,
                provided_id=provided_id or None,
                notes=notes or None,
            )
        )

    if not result.valid_websites and result.total_rows > 0:
        result.warnings.append("No valid target websites remained after validation.")

    return result


def load_websites_from_csv(
    csv_path: Path,
    policy: NetworkSecurityPolicy,
) -> CSVValidationResult:
    """Read a CSV file with UTF-8 / UTF-8 BOM support and validate all rows."""
    if not csv_path.exists():
        raise FileNotFoundError(f"Input CSV file not found: {csv_path}")
    raw_text = csv_path.read_text(encoding="utf-8-sig")
    return load_websites_from_csv_text(raw_text, str(csv_path), policy)
