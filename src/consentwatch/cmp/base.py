"""Base interface and shared DOM/frame/Shadow-DOM utilities for pluggable CMP adapters."""

from __future__ import annotations

import abc
import logging
import re
from dataclasses import dataclass, field
from typing import Any

from playwright.async_api import Frame, Locator, Page

from consentwatch.models import (
    CMPDetectionResult,
    CMPInteractionResult,
    ConfidenceLevel,
    InconclusiveReason,
    utc_now,
)
from consentwatch.security.redaction import sanitise_url, sha256_prefix

logger = logging.getLogger("consentwatch.cmp")

CONSENT_STORAGE_KEY_PATTERN = re.compile(
    r"(consent|cookie|cmp|onetrust|optanon|cookieyes|cky|cookiebot|cmplz|gdpr|euconsent|tcf)",
    re.IGNORECASE,
)

ESSENTIAL_LABEL_PATTERN = re.compile(
    r"(strictly\s+necessary|essential|necessary|required|always\s+active|functional\s+only)",
    re.IGNORECASE,
)

CLOSE_LABEL_PATTERN = re.compile(
    r"^(\s*[x×✕✖]\s*|close|dismiss|hide|continue\s+without\s+saving)$",
    re.IGNORECASE,
)


@dataclass
class BannerLocation:
    """Reference to a discovered visible consent banner across main DOM, Shadow DOM, or iframe."""

    frame: Frame
    locator: Locator
    selector: str
    in_iframe: bool = False
    in_shadow_dom: bool = False
    frame_url: str | None = None


@dataclass
class AdapterVerificationEvidence:
    """Platform-specific consent state evaluation returned by a CMP adapter."""

    methods: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    contradictions: list[str] = field(default_factory=list)
    verified_match: bool | None = None  # True=confirmed, False=contradicted, None=insufficient
    partial_match: bool = False
    raw_state_summary: str | None = None


def iter_accessible_frames(page: Page) -> list[Frame]:
    """Return main frame followed by all non-detached child frames."""
    frames: list[Frame] = []
    if not page.main_frame.is_detached():
        frames.append(page.main_frame)
    for frame in page.frames:
        if frame is not page.main_frame and not frame.is_detached():
            frames.append(frame)
    return frames


async def is_element_in_shadow_dom(locator: Locator) -> bool:
    """Return True if the resolved element lives inside an open ShadowRoot."""
    try:
        return bool(
            await locator.evaluate("el => el.getRootNode && el.getRootNode() instanceof ShadowRoot")
        )
    except Exception:  # noqa: BLE001
        return False


async def find_visible_in_frames(
    page: Page,
    selectors: list[str],
) -> BannerLocation | None:
    """Find the first visible element matching any selector across main DOM, Shadow DOM, and iframes."""
    for frame in iter_accessible_frames(page):
        in_iframe = frame is not page.main_frame
        for selector in selectors:
            try:
                loc = frame.locator(selector).first
                if await loc.count() > 0 and await loc.is_visible():
                    box = await loc.bounding_box()
                    if box and box["width"] > 10 and box["height"] > 10:
                        in_shadow = await is_element_in_shadow_dom(loc)
                        return BannerLocation(
                            frame=frame,
                            locator=loc,
                            selector=selector,
                            in_iframe=in_iframe,
                            in_shadow_dom=in_shadow,
                            frame_url=sanitise_url(frame.url, 300) if in_iframe else None,
                        )
            except Exception:  # noqa: BLE001
                continue
    return None


async def read_element_label(locator: Locator) -> str:
    """Extract accessible label or concise inner text of a button/control."""
    try:
        label: str = await locator.evaluate(
            """el => {
                const aria = el.getAttribute('aria-label') || el.getAttribute('title') || '';
                const text = (el.innerText || el.textContent || el.value || '').trim();
                return (text || aria).replace(/\\s+/g, ' ').trim().slice(0, 120);
            }"""
        )
        return label
    except Exception:  # noqa: BLE001
        return ""


async def click_first_visible_selector(
    page: Page,
    selectors: list[str],
    timeout_ms: int = 4000,
    scope_frame: Frame | None = None,
) -> tuple[bool, str | None, str | None]:
    """Click the first visible element matching selectors, returning (clicked, selector, label)."""
    frames = (
        [scope_frame]
        if scope_frame is not None and not scope_frame.is_detached()
        else iter_accessible_frames(page)
    )
    for frame in frames:
        for selector in selectors:
            try:
                loc = frame.locator(selector).first
                if await loc.count() == 0 or not await loc.is_visible():
                    continue
                label = await read_element_label(loc)
                await loc.click(timeout=timeout_ms)
                return True, selector, label
            except Exception:  # noqa: BLE001
                continue
    return False, None, None


async def is_banner_still_visible(page: Page, selectors: list[str]) -> bool:
    """Check whether any banner selector remains visible on the page or frames."""
    found = await find_visible_in_frames(page, selectors)
    return found is not None


async def read_consent_storage_snapshot(page: Page) -> dict[str, str]:
    """Read hashed summaries of consent-related localStorage and sessionStorage keys only."""
    try:
        raw: dict[str, str] = await page.evaluate(
            """() => {
                const out = {};
                const regex = /(consent|cookie|cmp|onetrust|optanon|cookieyes|cky|cookiebot|cmplz|gdpr|euconsent|tcf)/i;
                try {
                    for (let i = 0; i < window.localStorage.length; i++) {
                        const k = window.localStorage.key(i);
                        if (k && regex.test(k)) {
                            out['local:' + k] = String(window.localStorage.getItem(k) || '');
                        }
                    }
                } catch (e) {}
                try {
                    for (let i = 0; i < window.sessionStorage.length; i++) {
                        const k = window.sessionStorage.key(i);
                        if (k && regex.test(k)) {
                            out['session:' + k] = String(window.sessionStorage.getItem(k) || '');
                        }
                    }
                } catch (e) {}
                return out;
            }"""
        )
    except Exception:  # noqa: BLE001
        return {}

    return {
        k: f"len={len(v)},sha256={sha256_prefix(v, 10)}"
        for k, v in raw.items()
        if CONSENT_STORAGE_KEY_PATTERN.search(k)
    }


async def collect_script_urls(page: Page) -> list[str]:
    """Collect script src URLs across accessible frames for CMP identification."""
    urls: list[str] = []
    for frame in iter_accessible_frames(page):
        try:
            frame_urls: list[str] = await frame.evaluate(
                "() => Array.from(document.querySelectorAll('script[src]')).map(s => s.src)"
            )
            urls.extend(frame_urls)
        except Exception:  # noqa: BLE001
            continue
    return urls


async def disable_non_essential_checkboxes_in(
    container: Locator,
) -> tuple[int, list[str]]:
    """Uncheck checked non-essential checkboxes/switches inside a preference container.

    Never disables inputs that are disabled/readonly or labelled as essential/necessary/required.
    """
    toggled_count = 0
    preserved_essential: list[str] = []
    try:
        inputs = container.locator('input[type="checkbox"], [role="switch"]')
        count = await inputs.count()
    except Exception:  # noqa: BLE001
        return 0, []

    for idx in range(min(count, 25)):
        item = inputs.nth(idx)
        try:
            if not await item.is_visible():
                continue
            meta: dict[str, Any] = await item.evaluate(
                """el => {
                    const disabled = el.disabled || el.getAttribute('aria-disabled') === 'true' || el.readOnly;
                    const isCheckbox = el.tagName.toLowerCase() === 'input';
                    const checked = isCheckbox ? !!el.checked : el.getAttribute('aria-checked') === 'true';
                    const labelEl = el.id ? document.querySelector(`label[for="${CSS.escape(el.id)}"]`) : null;
                    const parentText = (el.closest('label, li, tr, section, div') || el).innerText || '';
                    const aria = el.getAttribute('aria-label') || el.getAttribute('name') || el.id || '';
                    const combined = `${aria} ${labelEl ? labelEl.innerText : ''} ${parentText.slice(0, 140)}`.replace(/\\s+/g, ' ').trim();
                    return { disabled, isCheckbox, checked, label: combined };
                }"""
            )
            label = str(meta.get("label", ""))
            if meta.get("disabled") or ESSENTIAL_LABEL_PATTERN.search(label):
                preserved_essential.append(label[:80])
                continue
            if meta.get("checked"):
                if meta.get("isCheckbox"):
                    await item.uncheck(force=False, timeout=2000)
                else:
                    await item.click(timeout=2000)
                toggled_count += 1
        except Exception:  # noqa: BLE001
            continue
    return toggled_count, preserved_essential


class CMPAdapter(abc.ABC):
    """Abstract interface implemented by every Consent Management Platform adapter."""

    name: str = "UNKNOWN"
    adapter_id: str = "base"
    banner_selectors: list[str] = []

    @abc.abstractmethod
    async def detect(
        self,
        page: Page,
        raw_cookies: dict[str, str],
        script_urls: list[str],
    ) -> CMPDetectionResult | None:
        """Detect this CMP using multi-signal evidence; return None if not detected."""

    @abc.abstractmethod
    async def find_banner(self, page: Page) -> BannerLocation | None:
        """Locate the visible banner element for screenshots and scoped interaction."""

    @abc.abstractmethod
    async def reject(
        self,
        page: Page,
        timeout_ms: int = 8000,
    ) -> CMPInteractionResult:
        """Execute Reject All or preference-panel non-essential disablement."""

    @abc.abstractmethod
    async def accept(
        self,
        page: Page,
        timeout_ms: int = 8000,
    ) -> CMPInteractionResult:
        """Execute Accept All consent action."""

    @abc.abstractmethod
    async def verify_state(
        self,
        page: Page,
        requested_action: str,
        pre_cookies: dict[str, str],
        post_cookies: dict[str, str],
    ) -> AdapterVerificationEvidence:
        """Inspect CMP-specific APIs, consent cookies, and preference state post-interaction."""

    def _build_interaction_result(
        self,
        *,
        requested_action: str,
        action_performed: str,
        clicked: bool,
        used_preference_panel: bool = False,
        selector_used: str | None = None,
        element_label: str | None = None,
        banner_hidden_after: bool | None = None,
        failure_reason: InconclusiveReason | None = None,
        details: str | None = None,
        started_at: Any = None,
    ) -> CMPInteractionResult:
        return CMPInteractionResult(
            requested_action=requested_action,
            action_performed=action_performed,
            clicked=clicked,
            used_preference_panel=used_preference_panel,
            selector_used=selector_used,
            element_label=element_label,
            started_at=started_at or utc_now(),
            completed_at=utc_now(),
            banner_hidden_after=banner_hidden_after,
            failure_reason=failure_reason,
            details=details,
        )

    @staticmethod
    def _confidence_from_signals(signal_count: int) -> ConfidenceLevel:
        if signal_count >= 2:
            return ConfidenceLevel.HIGH
        if signal_count == 1:
            return ConfidenceLevel.MEDIUM
        return ConfidenceLevel.UNKNOWN
