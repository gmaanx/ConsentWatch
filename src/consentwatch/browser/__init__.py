"""Browser orchestration, cookie capture, network capture, and UK verification."""

from consentwatch.browser.cookies import (
    capture_cookie_snapshot,
    classify_cookie_party,
    diff_cookie_snapshots,
)
from consentwatch.browser.manager import BrowserSessionManager, IsolatedBrowserSession
from consentwatch.browser.network import (
    STANDARD_VISIBILITY_LIMITATIONS,
    CapturedRawRequest,
    NetworkCollector,
)
from consentwatch.browser.uk_verifier import verify_uk_environment

__all__ = [
    "BrowserSessionManager",
    "CapturedRawRequest",
    "IsolatedBrowserSession",
    "NetworkCollector",
    "STANDARD_VISIBILITY_LIMITATIONS",
    "capture_cookie_snapshot",
    "classify_cookie_party",
    "diff_cookie_snapshots",
    "verify_uk_environment",
]
