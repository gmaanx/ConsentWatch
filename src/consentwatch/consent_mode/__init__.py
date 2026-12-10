"""Google Consent Mode v1/v2 observation package."""

from consentwatch.consent_mode.observer import (
    CONSENT_MODE_INIT_SCRIPT,
    STORAGE_KEYS,
    ConsentModeObserver,
    decode_gcd_param,
    decode_gcs_param,
)

__all__ = [
    "CONSENT_MODE_INIT_SCRIPT",
    "STORAGE_KEYS",
    "ConsentModeObserver",
    "decode_gcd_param",
    "decode_gcs_param",
]
