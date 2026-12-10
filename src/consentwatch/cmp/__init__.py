"""Pluggable CMP adapters and independent Consent Verification Engine."""

from consentwatch.cmp.base import (
    AdapterVerificationEvidence,
    BannerLocation,
    CMPAdapter,
    read_consent_storage_snapshot,
)
from consentwatch.cmp.complianz import ComplianzAdapter
from consentwatch.cmp.cookiebot import CookiebotAdapter, parse_cookiebot_cookie
from consentwatch.cmp.cookieyes import CookieYesAdapter, parse_cookieyes_cookie
from consentwatch.cmp.generic import GenericFallbackAdapter
from consentwatch.cmp.onetrust import OneTrustAdapter, parse_onetrust_groups
from consentwatch.cmp.registry import CMPRegistry
from consentwatch.cmp.verifier import ConsentVerificationEngine

__all__ = [
    "AdapterVerificationEvidence",
    "BannerLocation",
    "CMPAdapter",
    "CMPRegistry",
    "ComplianzAdapter",
    "ConsentVerificationEngine",
    "CookieYesAdapter",
    "CookiebotAdapter",
    "GenericFallbackAdapter",
    "OneTrustAdapter",
    "parse_cookiebot_cookie",
    "parse_cookieyes_cookie",
    "parse_onetrust_groups",
    "read_consent_storage_snapshot",
]
