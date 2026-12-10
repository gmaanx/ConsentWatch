"""Playwright cookie collection, public-suffix party classification, redaction, and diffing."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from playwright.async_api import BrowserContext

from consentwatch.models import (
    CookieDiffSummary,
    CookieParty,
    CookieRecord,
    ScenarioType,
    format_utc_iso,
    utc_now,
)
from consentwatch.security.redaction import redact_cookie_value
from consentwatch.validation.csv_loader import extract_registrable_domain

KNOWN_CMP_CONSENT_COOKIE_PREFIXES = (
    "cookieyes-consent",
    "cookieconsent",
    "optanonconsent",
    "optanonalertboxclosed",
    "cmplz_",
    "eupubconsent",
    "euconsent",
)


def classify_cookie_party(cookie_domain: str, site_registrable_domain: str) -> CookieParty:
    """Classify first-party vs third-party using public-suffix-aware registrable domains."""
    clean_cookie_domain = cookie_domain.strip().lstrip(".").lower()
    clean_site_domain = site_registrable_domain.strip().lstrip(".").lower()
    if not clean_cookie_domain or not clean_site_domain:
        return CookieParty.UNKNOWN
    cookie_reg = extract_registrable_domain(clean_cookie_domain)
    site_reg = extract_registrable_domain(clean_site_domain)
    if not cookie_reg or not site_reg:
        return CookieParty.UNKNOWN
    return CookieParty.FIRST_PARTY if cookie_reg == site_reg else CookieParty.THIRD_PARTY


def classify_cookie_purpose_conservative(cookie_name: str) -> str:
    """Conservatively classify only clearly documented consent cookies; leave others UNKNOWN.

    Never assumes every first-party cookie is essential or every third-party cookie is non-essential.
    """
    lower = cookie_name.strip().lower()
    if any(lower.startswith(prefix) for prefix in KNOWN_CMP_CONSENT_COOKIE_PREFIXES):
        return "OBSERVED_CONSENT_PREFERENCE"
    return "UNKNOWN"


def _format_cookie_expiry(expires: float | int | None) -> tuple[str | None, bool]:
    if expires is None or expires <= 0:
        return None, True
    try:
        dt = datetime.fromtimestamp(float(expires), tz=UTC)
        return format_utc_iso(dt), False
    except (OverflowError, OSError, ValueError):
        return None, False


async def capture_cookie_snapshot(
    context: BrowserContext,
    *,
    run_id: str,
    website_id: str,
    scenario: ScenarioType,
    snapshot_label: str,
    site_registrable_domain: str,
    redact_values: bool = True,
) -> tuple[list[CookieRecord], dict[str, str]]:
    """Capture all context cookies as redacted CookieRecords plus transient raw map for verification."""
    raw_cookies: list[dict[str, Any]] = list(await context.cookies())  # type: ignore[arg-type]
    collected_at = utc_now()
    records: list[CookieRecord] = []
    raw_value_map: dict[str, str] = {}

    for ck in raw_cookies:
        name = str(ck.get("name", ""))
        raw_val = str(ck.get("value", ""))
        domain = str(ck.get("domain", ""))
        path = str(ck.get("path", "/"))
        redacted_val, val_len, val_hash = redact_cookie_value(raw_val, enabled=redact_values)
        expires_utc, is_session = _format_cookie_expiry(ck.get("expires"))
        partition_key_raw = ck.get("partitionKey")
        partition_key = str(partition_key_raw) if partition_key_raw is not None else None

        raw_value_map[name] = raw_val
        records.append(
            CookieRecord(
                run_id=run_id,
                website_id=website_id,
                scenario=scenario,
                snapshot_label=snapshot_label,
                name=name,
                value_redacted=redacted_val,
                value_length=val_len,
                value_sha256_prefix=val_hash,
                domain=domain,
                path=path,
                expires_utc=expires_utc,
                is_session=is_session,
                secure=bool(ck.get("secure", False)),
                http_only=bool(ck.get("httpOnly", False)),
                same_site=str(ck["sameSite"]) if ck.get("sameSite") else None,
                partition_key=partition_key,
                party=classify_cookie_party(domain, site_registrable_domain),
                classification=classify_cookie_purpose_conservative(name),
                collected_at=collected_at,
            )
        )

    return records, raw_value_map


def diff_cookie_snapshots(
    before: list[CookieRecord],
    after: list[CookieRecord],
) -> CookieDiffSummary:
    """Compare two cookie snapshots by (name, domain, path) key."""

    def _key(c: CookieRecord) -> str:
        return f"{c.name}@{c.domain}{c.path}"

    before_map = {_key(c): c for c in before}
    after_map = {_key(c): c for c in after}

    added = sorted(k for k in after_map if k not in before_map)
    removed = sorted(k for k in before_map if k not in after_map)
    changed: list[str] = []
    persisting: list[str] = []

    for k in sorted(before_map.keys() & after_map.keys()):
        b = before_map[k]
        a = after_map[k]
        attrs_changed = (
            b.value_sha256_prefix != a.value_sha256_prefix
            or b.expires_utc != a.expires_utc
            or b.secure != a.secure
            or b.http_only != a.http_only
            or b.same_site != a.same_site
        )
        if attrs_changed:
            changed.append(k)
        else:
            persisting.append(k)

    return CookieDiffSummary(
        added=added,
        removed=removed,
        changed=changed,
        persisting=persisting,
    )
