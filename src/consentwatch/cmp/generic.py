"""Generic fallback CMP adapter for unidentified cookie banners (reports cmp_name=UNKNOWN)."""

from __future__ import annotations

import asyncio
import re

from playwright.async_api import Locator, Page

from consentwatch.cmp.base import (
    CLOSE_LABEL_PATTERN,
    AdapterVerificationEvidence,
    BannerLocation,
    CMPAdapter,
    disable_non_essential_checkboxes_in,
    is_element_in_shadow_dom,
    iter_accessible_frames,
    read_element_label,
)
from consentwatch.models import (
    CMPDetectionResult,
    CMPInteractionResult,
    ConfidenceLevel,
    InconclusiveReason,
    utc_now,
)
from consentwatch.security.redaction import sanitise_url

BANNER_CONTAINER_SELECTORS = [
    '[role="dialog"]',
    '[role="alertdialog"]',
    '[aria-modal="true"]',
    '[id*="cookie" i]',
    '[class*="cookie" i]',
    '[id*="consent" i]',
    '[class*="consent" i]',
    '[id*="gdpr" i]',
    '[class*="gdpr" i]',
    '[id*="privacy-banner" i]',
    '[class*="privacy-banner" i]',
    'section[aria-label*="cookie" i]',
    'aside[aria-label*="cookie" i]',
    'div[aria-label*="cookie" i]',
]

BANNER_TEXT_REQUIRED_RE = re.compile(
    r"\b(cookie|cookies|consent|privacy\s+preferences|tracking\s+technologies)\b",
    re.IGNORECASE,
)

# Strict allowlisted button phrases (matched against full normalised button label)
REJECT_EXACT_RE = re.compile(
    r"^(reject(\s+all)?(\s+(non-essential\s+)?cookies)?|"
    r"decline(\s+all)?(\s+cookies)?|"
    r"deny(\s+all)?(\s+cookies)?|"
    r"refuse(\s+all)?(\s+cookies)?|"
    r"only\s+(essential|necessary)(\s+cookies)?|"
    r"(essential|necessary|strictly\s+necessary)\s+(cookies\s+)?only|"
    r"reject\s+non-essential(\s+cookies)?|"
    r"do\s+not\s+accept)$",
    re.IGNORECASE,
)

ACCEPT_EXACT_RE = re.compile(
    r"^(accept(\s+all)?(\s+cookies)?|"
    r"allow(\s+all)?(\s+cookies)?|"
    r"agree(\s+and\s+accept|\s*&\s*accept|\s+to\s+all)?|"
    r"i\s+accept(\s+all\s+cookies)?|"
    r"yes,?\s+i\s+accept)$",
    re.IGNORECASE,
)

PREFERENCES_EXACT_RE = re.compile(
    r"^(manage(\s+cookie)?\s+preferences|manage\s+cookies|cookie\s+settings|"
    r"privacy\s+settings|customi[sz]e(\s+cookies|\s+settings)?|"
    r"preferences|set\s+preferences|more\s+options|settings)$",
    re.IGNORECASE,
)

SAVE_PREFERENCES_EXACT_RE = re.compile(
    r"^(save(\s+my)?\s+(preferences|settings|choices)|"
    r"confirm(\s+my)?\s+(preferences|settings|choices)|"
    r"save\s*(&|and)\s*(exit|close|continue)|"
    r"apply\s+preferences|save\s+selection)$",
    re.IGNORECASE,
)


async def _find_button_by_regex(
    container: Locator,
    pattern: re.Pattern[str],
) -> tuple[Locator | None, str]:
    """Find a visible button/clickable control strictly inside container matching pattern."""
    candidates = container.locator(
        'button, [role="button"], input[type="button"], input[type="submit"], a'
    )
    try:
        count = await candidates.count()
    except Exception:  # noqa: BLE001
        return None, ""

    for idx in range(min(count, 40)):
        btn = candidates.nth(idx)
        try:
            if not await btn.is_visible():
                continue
            label = await read_element_label(btn)
            norm = re.sub(r"\s+", " ", label).strip()
            if not norm or len(norm) > 60:
                continue
            if CLOSE_LABEL_PATTERN.match(norm):
                continue
            if pattern.match(norm):
                return btn, norm
        except Exception:  # noqa: BLE001
            continue
    return None, ""


class GenericFallbackAdapter(CMPAdapter):
    """Fallback adapter for unrecognised banners; never fabricates a CMP platform name."""

    name = "UNKNOWN"
    adapter_id = "generic"
    banner_selectors = BANNER_CONTAINER_SELECTORS

    async def find_banner(self, page: Page) -> BannerLocation | None:
        for frame in iter_accessible_frames(page):
            in_iframe = frame is not page.main_frame
            for selector in BANNER_CONTAINER_SELECTORS:
                try:
                    locs = frame.locator(selector)
                    count = min(await locs.count(), 6)
                except Exception:  # noqa: BLE001
                    continue

                for idx in range(count):
                    loc = locs.nth(idx)
                    try:
                        if not await loc.is_visible():
                            continue
                        box = await loc.bounding_box()
                        if not box or box["width"] < 140 or box["height"] < 40:
                            continue
                        text: str = await loc.inner_text(timeout=1000)
                        if not text or not BANNER_TEXT_REQUIRED_RE.search(text):
                            continue
                        # Avoid accidentally selecting the entire <body> or huge main wrapper
                        if len(text) > 5000:
                            continue
                        # Must contain at least one actionable consent control
                        btn_count = await loc.locator(
                            'button, [role="button"], input[type="button"], a'
                        ).count()
                        if btn_count == 0:
                            continue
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

    async def detect(
        self,
        page: Page,
        raw_cookies: dict[str, str],
        script_urls: list[str],
    ) -> CMPDetectionResult | None:
        banner = await self.find_banner(page)
        if banner is None:
            return None
        evidence = [
            f"Visible consent-like container matched '{banner.selector}' with cookie/consent wording",
            "Platform did not match CookieYes, Cookiebot, OneTrust, or Complianz; reported as UNKNOWN",
        ]
        if banner.in_iframe:
            evidence.append(f"Banner located inside accessible iframe ({banner.frame_url})")
        if banner.in_shadow_dom:
            evidence.append("Banner located inside open Shadow DOM")

        return CMPDetectionResult(
            cmp_name="UNKNOWN",
            adapter_name=self.adapter_id,
            confidence=ConfidenceLevel.LOW,
            banner_observed=True,
            banner_selector=banner.selector,
            banner_frame_url=banner.frame_url,
            in_iframe=banner.in_iframe,
            in_shadow_dom=banner.in_shadow_dom,
            evidence=evidence,
        )

    async def reject(self, page: Page, timeout_ms: int = 8000) -> CMPInteractionResult:
        started = utc_now()
        banner = await self.find_banner(page)
        if banner is None:
            return self._build_interaction_result(
                requested_action="REJECT",
                action_performed="none",
                clicked=False,
                failure_reason=InconclusiveReason.NO_BANNER_OBSERVED,
                details="No visible consent banner container located for generic reject.",
                started_at=started,
            )

        btn, label = await _find_button_by_regex(banner.locator, REJECT_EXACT_RE)
        if btn is not None:
            try:
                await btn.click(timeout=min(timeout_ms, 4000))
                await asyncio.sleep(0.6)
                still_vis = await self.find_banner(page) is not None
                return self._build_interaction_result(
                    requested_action="REJECT",
                    action_performed="direct_reject_button",
                    clicked=True,
                    selector_used=f"{banner.selector} >> button({label})",
                    element_label=label,
                    banner_hidden_after=not still_vis,
                    started_at=started,
                )
            except Exception as exc:  # noqa: BLE001
                return self._build_interaction_result(
                    requested_action="REJECT",
                    action_performed="none",
                    clicked=False,
                    failure_reason=InconclusiveReason.REJECT_OPTION_NOT_FOUND,
                    details=f"Failed clicking generic reject button '{label}': {exc}",
                    started_at=started,
                )

        # Fallback: preference panel workflow
        pref_btn, pref_label = await _find_button_by_regex(banner.locator, PREFERENCES_EXACT_RE)
        if pref_btn is not None:
            try:
                await pref_btn.click(timeout=min(timeout_ms, 3000))
                await asyncio.sleep(0.5)
                panel = await self.find_banner(page)
                if panel is not None:
                    # Check if a direct reject button appeared inside the panel
                    modal_rej, modal_rej_label = await _find_button_by_regex(
                        panel.locator, REJECT_EXACT_RE
                    )
                    if modal_rej is not None:
                        await modal_rej.click(timeout=3000)
                        await asyncio.sleep(0.6)
                        still_vis = await self.find_banner(page) is not None
                        return self._build_interaction_result(
                            requested_action="REJECT",
                            action_performed="preference_panel_reject_all",
                            clicked=True,
                            used_preference_panel=True,
                            selector_used=f"{panel.selector} >> button({modal_rej_label})",
                            element_label=modal_rej_label,
                            banner_hidden_after=not still_vis,
                            started_at=started,
                        )

                    toggled, preserved = await disable_non_essential_checkboxes_in(panel.locator)
                    save_btn, save_label = await _find_button_by_regex(
                        panel.locator, SAVE_PREFERENCES_EXACT_RE
                    )
                    if save_btn is not None:
                        await save_btn.click(timeout=3000)
                        await asyncio.sleep(0.6)
                        still_vis = await self.find_banner(page) is not None
                        return self._build_interaction_result(
                            requested_action="REJECT",
                            action_performed="preference_panel_disable_and_save",
                            clicked=True,
                            used_preference_panel=True,
                            selector_used=f"{panel.selector} >> button({save_label})",
                            element_label=save_label,
                            banner_hidden_after=not still_vis,
                            details=(
                                f"Opened '{pref_label}', disabled {toggled} non-essential toggles "
                                f"(preserved {len(preserved)} essential), saved via '{save_label}'."
                            ),
                            started_at=started,
                        )
            except Exception as exc:  # noqa: BLE001
                return self._build_interaction_result(
                    requested_action="REJECT",
                    action_performed="none",
                    clicked=False,
                    used_preference_panel=True,
                    failure_reason=InconclusiveReason.REJECT_OPTION_NOT_FOUND,
                    details=f"Preference workflow failed after '{pref_label}': {exc}",
                    started_at=started,
                )

        return self._build_interaction_result(
            requested_action="REJECT",
            action_performed="none",
            clicked=False,
            failure_reason=InconclusiveReason.REJECT_OPTION_NOT_FOUND,
            details=(
                "No allowlisted Reject button or Preference Panel Save control found inside banner; "
                "refused to treat banner close/dismiss icons as cookie rejection."
            ),
            started_at=started,
        )

    async def accept(self, page: Page, timeout_ms: int = 8000) -> CMPInteractionResult:
        started = utc_now()
        banner = await self.find_banner(page)
        if banner is None:
            return self._build_interaction_result(
                requested_action="ACCEPT",
                action_performed="none",
                clicked=False,
                failure_reason=InconclusiveReason.NO_BANNER_OBSERVED,
                details="No visible consent banner container located for generic accept.",
                started_at=started,
            )

        btn, label = await _find_button_by_regex(banner.locator, ACCEPT_EXACT_RE)
        if btn is not None:
            try:
                await btn.click(timeout=min(timeout_ms, 4000))
                await asyncio.sleep(0.6)
                still_vis = await self.find_banner(page) is not None
                return self._build_interaction_result(
                    requested_action="ACCEPT",
                    action_performed="direct_accept_button",
                    clicked=True,
                    selector_used=f"{banner.selector} >> button({label})",
                    element_label=label,
                    banner_hidden_after=not still_vis,
                    started_at=started,
                )
            except Exception as exc:  # noqa: BLE001
                return self._build_interaction_result(
                    requested_action="ACCEPT",
                    action_performed="none",
                    clicked=False,
                    failure_reason=InconclusiveReason.ACCEPT_OPTION_NOT_FOUND,
                    details=f"Failed clicking generic accept button '{label}': {exc}",
                    started_at=started,
                )

        return self._build_interaction_result(
            requested_action="ACCEPT",
            action_performed="none",
            clicked=False,
            failure_reason=InconclusiveReason.ACCEPT_OPTION_NOT_FOUND,
            details="No allowlisted Accept button found inside consent banner.",
            started_at=started,
        )

    async def verify_state(
        self,
        page: Page,
        requested_action: str,
        pre_cookies: dict[str, str],
        post_cookies: dict[str, str],
    ) -> AdapterVerificationEvidence:
        """Generic adapter inspects documented generic consent cookie keywords without guessing."""
        ev = AdapterVerificationEvidence()
        consent_key_re = re.compile(
            r"(consent|cookie_pref|cookie_choice|gdpr|privacy)", re.IGNORECASE
        )
        reject_val_re = re.compile(
            r"\b(reject|rejected|deny|denied|necessary|essential|false|0)\b", re.IGNORECASE
        )
        accept_val_re = re.compile(
            r"\b(accept|accepted|allow|allowed|all|true|1|granted)\b", re.IGNORECASE
        )

        for name, val in post_cookies.items():
            if not consent_key_re.search(name):
                continue
            changed = pre_cookies.get(name) != val
            if not changed:
                continue
            ev.methods.append(f"generic_consent_cookie:{name}")
            # Never log raw arbitrary cookie value; record matched boolean intent only
            has_reject_token = bool(reject_val_re.search(val))
            has_accept_token = bool(accept_val_re.search(val))
            if requested_action == "REJECT":
                if has_reject_token and not has_accept_token:
                    ev.evidence.append(
                        f"Consent-named cookie '{name}' changed with reject-consistent tokens"
                    )
                    ev.partial_match = True
                elif has_accept_token and not has_reject_token:
                    ev.contradictions.append(
                        f"Consent-named cookie '{name}' changed with accept-like tokens after REJECT"
                    )
                    ev.verified_match = False
                else:
                    ev.evidence.append(
                        f"Consent-named cookie '{name}' changed (ambiguous value structure)"
                    )
                    ev.partial_match = True
            elif requested_action == "ACCEPT":
                if has_accept_token and not has_reject_token:
                    ev.evidence.append(
                        f"Consent-named cookie '{name}' changed with accept-consistent tokens"
                    )
                    ev.partial_match = True
                elif has_reject_token and not has_accept_token:
                    ev.contradictions.append(
                        f"Consent-named cookie '{name}' changed with reject-like tokens after ACCEPT"
                    )
                    ev.verified_match = False
                else:
                    ev.evidence.append(
                        f"Consent-named cookie '{name}' changed (ambiguous value structure)"
                    )
                    ev.partial_match = True

        return ev
