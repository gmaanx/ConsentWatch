"""Explicit UK browsing environment preflight verification via IP geolocation."""

from __future__ import annotations

import logging
from typing import Any

import httpx

from consentwatch.config.settings import AuditSettings
from consentwatch.models import UKEnvironmentCheck, UKVerificationStatus, utc_now
from consentwatch.security.redaction import redact_ip

logger = logging.getLogger("consentwatch.uk_verifier")

UK_COUNTRY_CODES = frozenset({"GB", "UK"})


def _extract_geo_fields(
    data: dict[str, Any],
) -> tuple[str | None, str | None, str | None, str | None, str | None]:
    """Extract (country_code, country_name, region, city, ip) across common geolocation API schemas."""
    country_code = (
        data.get("country_code")
        or data.get("countryCode")
        or (
            data.get("country")
            if isinstance(data.get("country"), str) and len(data["country"]) == 2
            else None
        )
    )
    country_name = data.get("country_name") or data.get("country")
    if country_name and len(str(country_name)) == 2 and country_code == country_name:
        country_name = None
    region = data.get("region") or data.get("regionName")
    city = data.get("city")
    ip_addr = data.get("ip") or data.get("query")
    return (
        str(country_code).upper() if country_code else None,
        str(country_name) if country_name else None,
        str(region) if region else None,
        str(city) if city else None,
        str(ip_addr) if ip_addr else None,
    )


async def verify_uk_environment(
    settings: AuditSettings,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> UKEnvironmentCheck:
    """Verify actual network exit country via configurable IP geolocation service.

    Locale (en-GB) and timezone (Europe/London) alone do NOT verify UK browsing.
    """
    provider = settings.uk_geo_provider_url
    via_proxy = bool(settings.proxy_server)

    if settings.skip_uk_preflight:
        return UKEnvironmentCheck(
            status=UKVerificationStatus.UK_LOCATION_UNVERIFIED,
            provider=provider,
            verified_at=utc_now(),
            via_proxy=via_proxy,
            locale_configured=settings.locale,
            timezone_configured=settings.timezone,
            error_detail="UK IP geolocation preflight was explicitly skipped; exit location is unverified.",
        )

    client_kwargs: dict[str, Any] = {
        "timeout": settings.uk_geo_timeout_s,
        "follow_redirects": True,
        "headers": {"User-Agent": "ConsentWatch-Preflight/1.0"},
    }
    proxy_url = settings.httpx_proxy_url()
    if proxy_url and transport is None:
        client_kwargs["proxy"] = proxy_url
    if transport is not None:
        client_kwargs["transport"] = transport

    try:
        async with httpx.AsyncClient(**client_kwargs) as client:
            resp = await client.get(provider)
            resp.raise_for_status()
            payload = resp.json()
    except Exception as exc:  # noqa: BLE001
        logger.warning("UK preflight check failed via %s: %s", provider, exc)
        return UKEnvironmentCheck(
            status=UKVerificationStatus.UK_LOCATION_UNVERIFIED,
            provider=provider,
            verified_at=utc_now(),
            via_proxy=via_proxy,
            locale_configured=settings.locale,
            timezone_configured=settings.timezone,
            error_detail=f"Geolocation lookup failed: {exc}",
        )

    if not isinstance(payload, dict):
        return UKEnvironmentCheck(
            status=UKVerificationStatus.UK_LOCATION_UNVERIFIED,
            provider=provider,
            verified_at=utc_now(),
            via_proxy=via_proxy,
            locale_configured=settings.locale,
            timezone_configured=settings.timezone,
            error_detail="Geolocation provider returned non-JSON-object response.",
        )

    if payload.get("success") is False:
        return UKEnvironmentCheck(
            status=UKVerificationStatus.UK_LOCATION_UNVERIFIED,
            provider=provider,
            verified_at=utc_now(),
            via_proxy=via_proxy,
            locale_configured=settings.locale,
            timezone_configured=settings.timezone,
            error_detail=f"Geolocation provider error: {payload.get('message', 'unknown error')}",
        )

    cc, cname, region, city, ip_addr = _extract_geo_fields(payload)
    if not cc:
        return UKEnvironmentCheck(
            status=UKVerificationStatus.UK_LOCATION_UNVERIFIED,
            provider=provider,
            verified_at=utc_now(),
            via_proxy=via_proxy,
            observed_ip_redacted=redact_ip(ip_addr),
            locale_configured=settings.locale,
            timezone_configured=settings.timezone,
            error_detail="Geolocation response did not contain an identifiable country code.",
        )

    is_uk = cc in UK_COUNTRY_CODES
    return UKEnvironmentCheck(
        status=UKVerificationStatus.VERIFIED_UK
        if is_uk
        else UKVerificationStatus.UK_LOCATION_UNVERIFIED,
        observed_country_code=cc,
        observed_country_name=cname,
        observed_region=region,
        observed_city=city,
        observed_ip_redacted=redact_ip(ip_addr),
        provider=provider,
        verified_at=utc_now(),
        via_proxy=via_proxy,
        locale_configured=settings.locale,
        timezone_configured=settings.timezone,
        error_detail=(
            None
            if is_uk
            else f"Observed network exit country is '{cc}' ({cname or 'unknown'}), not GB/UK."
        ),
    )
