"""Cookiebot CMP adapter."""

from __future__ import annotations

import asyncio
import re
from urllib.parse import unquote

from playwright.async_api import Page

from consentwatch.cmp.base import (
    AdapterVerificationEvidence,
    BannerLocation,
    CMPAdapter,
    click_first_visible_selector,
    disable_non_essential_checkboxes_in,
    find_visible_in_frames,
    is_banner_still_visible,
)
from consentwatch.models import (
    CMPDetectionResult,
    CMPInteractionResult,
    InconclusiveReason,
    utc_now,
)


def parse_cookiebot_cookie(raw_value: str) -> dict[str, str]:
    """Extract documented boolean flags from Cookiebot's CookieConsent cookie."""
    decoded = unquote(raw_value or "")
    parsed: dict[str, str] = {}
    for key in ("necessary", "preferences", "statistics", "marketing", "method", "stamp"):
        match = re.search(rf"{key}\s*:\s*['\"]?([a-zA-Z0-9+/=_-]+)['\"]?", decoded, re.IGNORECASE)
        if match:
            parsed[key] = match.group(1).lower()
    return parsed


class CookiebotAdapter(CMPAdapter):
    name = "Cookiebot"
    adapter_id = "cookiebot"

    banner_selectors = [
        "#CybotCookiebotDialog",
        ".CybotCookiebotDialogActive",
        '[aria-labelledby="CybotCookiebotDialogTitle"]',
    ]
    reject_selectors = [
        "#CybotCookiebotDialogBodyButtonDecline",
        "#CybotCookiebotDialogBodyLevelButtonDecline",
        'button[id*="CookiebotDialog"][id*="Decline"]',
    ]
    accept_selectors = [
        "#CybotCookiebotDialogBodyLevelButtonLevelOptinAllowAll",
        "#CybotCookiebotDialogBodyButtonAccept",
        'button[id*="CookiebotDialog"][id*="AllowAll"]',
    ]
    customize_selectors = [
        "#CybotCookiebotDialogBodyLevelButtonCustomize",
        "#CybotCookiebotDialogBodyEdgeMoreDetailsLink",
        "#CybotCookiebotDialogNavDetails",
    ]
    save_selection_selectors = [
        "#CybotCookiebotDialogBodyLevelButtonLevelOptinAllowallSelection",
        "#CybotCookiebotDialogBodyButtonAcceptSelected",
    ]
    non_essential_checkboxes = [
        "#CybotCookiebotDialogBodyLevelButtonPreferences",
        "#CybotCookiebotDialogBodyLevelButtonStatistics",
        "#CybotCookiebotDialogBodyLevelButtonMarketing",
    ]

    async def detect(
        self,
        page: Page,
        raw_cookies: dict[str, str],
        script_urls: list[str],
    ) -> CMPDetectionResult | None:
        evidence: list[str] = []
        banner = await self.find_banner(page)
        if banner is not None:
            evidence.append(f"DOM banner matched selector '{banner.selector}'")

        if any("cookiebot.com" in u.lower() for u in script_urls):
            evidence.append("Script URL matched consent.cookiebot.com")

        if "CookieConsent" in raw_cookies:
            evidence.append("Observed 'CookieConsent' cookie")

        try:
            has_obj: bool = await page.evaluate(
                "() => Boolean(window.Cookiebot || window.CookieConsent || document.querySelector('#CybotCookiebotDialog'))"
            )
            if has_obj:
                evidence.append("Observed window.Cookiebot / CybotCookiebotDialog runtime object")
        except Exception:  # noqa: BLE001
            pass

        if not evidence:
            return None

        return CMPDetectionResult(
            cmp_name=self.name,
            adapter_name=self.adapter_id,
            confidence=self._confidence_from_signals(len(evidence)),
            banner_observed=banner is not None,
            banner_selector=banner.selector if banner else None,
            banner_frame_url=banner.frame_url if banner else None,
            in_iframe=banner.in_iframe if banner else False,
            in_shadow_dom=banner.in_shadow_dom if banner else False,
            evidence=evidence,
        )

    async def find_banner(self, page: Page) -> BannerLocation | None:
        return await find_visible_in_frames(page, self.banner_selectors)

    async def reject(self, page: Page, timeout_ms: int = 8000) -> CMPInteractionResult:
        started = utc_now()
        clicked, selector, label = await click_first_visible_selector(
            page, self.reject_selectors, timeout_ms=min(timeout_ms, 4000)
        )
        if clicked:
            await asyncio.sleep(0.6)
            hidden = not await is_banner_still_visible(page, self.banner_selectors)
            return self._build_interaction_result(
                requested_action="REJECT",
                action_performed="direct_reject_button",
                clicked=True,
                selector_used=selector,
                element_label=label,
                banner_hidden_after=hidden,
                started_at=started,
            )

        # Preference workflow: open customize panel, uncheck Preferences/Statistics/Marketing, save selection
        await click_first_visible_selector(page, self.customize_selectors, timeout_ms=2500)
        await asyncio.sleep(0.4)
        toggled = 0
        for cb_sel in self.non_essential_checkboxes:
            try:
                loc = page.locator(cb_sel).first
                if await loc.count() > 0 and await loc.is_visible() and await loc.is_checked():
                    await loc.uncheck(timeout=2000)
                    toggled += 1
            except Exception:  # noqa: BLE001
                continue

        banner = await self.find_banner(page)
        if banner is not None and toggled == 0:
            extra_toggled, _ = await disable_non_essential_checkboxes_in(banner.locator)
            toggled += extra_toggled

        saved, save_sel, save_label = await click_first_visible_selector(
            page, self.save_selection_selectors, timeout_ms=3000
        )
        if saved:
            await asyncio.sleep(0.6)
            hidden = not await is_banner_still_visible(page, self.banner_selectors)
            return self._build_interaction_result(
                requested_action="REJECT",
                action_performed="preference_panel_disable_and_save",
                clicked=True,
                used_preference_panel=True,
                selector_used=save_sel,
                element_label=save_label,
                banner_hidden_after=hidden,
                details=f"Unchecked {toggled} Cookiebot non-essential categories and saved selection.",
                started_at=started,
            )

        return self._build_interaction_result(
            requested_action="REJECT",
            action_performed="none",
            clicked=False,
            failure_reason=InconclusiveReason.REJECT_OPTION_NOT_FOUND,
            details="No visible Cookiebot Decline or Customize+Save Selection workflow found.",
            started_at=started,
        )

    async def accept(self, page: Page, timeout_ms: int = 8000) -> CMPInteractionResult:
        started = utc_now()
        clicked, selector, label = await click_first_visible_selector(
            page, self.accept_selectors, timeout_ms=min(timeout_ms, 4000)
        )
        if clicked:
            await asyncio.sleep(0.6)
            hidden = not await is_banner_still_visible(page, self.banner_selectors)
            return self._build_interaction_result(
                requested_action="ACCEPT",
                action_performed="direct_accept_button",
                clicked=True,
                selector_used=selector,
                element_label=label,
                banner_hidden_after=hidden,
                started_at=started,
            )

        return self._build_interaction_result(
            requested_action="ACCEPT",
            action_performed="none",
            clicked=False,
            failure_reason=InconclusiveReason.ACCEPT_OPTION_NOT_FOUND,
            details="No visible Cookiebot Allow All button found.",
            started_at=started,
        )

    async def verify_state(
        self,
        page: Page,
        requested_action: str,
        pre_cookies: dict[str, str],
        post_cookies: dict[str, str],
    ) -> AdapterVerificationEvidence:
        ev = AdapterVerificationEvidence()
        non_ess_keys = ("preferences", "statistics", "marketing")

        try:
            cb_state = await page.evaluate(
                """() => {
                    if (!window.Cookiebot || !window.Cookiebot.consent) return null;
                    const c = window.Cookiebot.consent;
                    return {
                        necessary: Boolean(c.necessary),
                        preferences: Boolean(c.preferences),
                        statistics: Boolean(c.statistics),
                        marketing: Boolean(c.marketing),
                        hasResponse: Boolean(window.Cookiebot.hasResponse),
                    };
                }"""
            )
            if isinstance(cb_state, dict):
                ev.methods.append("cmp_api:window.Cookiebot.consent")
                ev.evidence.append(f"window.Cookiebot.consent={cb_state}")
                ev.raw_state_summary = str(cb_state)
                non_ess = {k: bool(cb_state[k]) for k in non_ess_keys}
                if requested_action == "REJECT":
                    if all(v is False for v in non_ess.values()):
                        ev.verified_match = True
                    else:
                        ev.contradictions.append(
                            f"Cookiebot.consent still true for non-essential categories after REJECT: {non_ess}"
                        )
                        ev.verified_match = False
                elif requested_action == "ACCEPT":
                    if all(v is True for v in non_ess.values()):
                        ev.verified_match = True
                    elif any(v is True for v in non_ess.values()):
                        ev.partial_match = True
                    else:
                        ev.contradictions.append(
                            f"Cookiebot.consent non-essential categories remain false after ACCEPT: {non_ess}"
                        )
                        ev.verified_match = False
        except Exception:  # noqa: BLE001
            pass

        raw_ck = post_cookies.get("CookieConsent")
        if raw_ck:
            parsed = parse_cookiebot_cookie(raw_ck)
            ev.methods.append("cmp_cookie:CookieConsent")
            safe_flags = {
                k: parsed[k] for k in ("necessary", *non_ess_keys, "method") if k in parsed
            }
            ev.evidence.append(f"CookieConsent cookie flags={safe_flags}")
            non_ess_cookie = {k: parsed[k] for k in non_ess_keys if k in parsed}
            if non_ess_cookie:
                if requested_action == "REJECT":
                    if all(v == "false" for v in non_ess_cookie.values()):
                        if ev.verified_match is not False:
                            ev.verified_match = True
                    elif any(v == "true" for v in non_ess_cookie.values()):
                        ev.contradictions.append(
                            f"CookieConsent cookie shows true non-essential flags after REJECT: {non_ess_cookie}"
                        )
                        ev.verified_match = False
                elif requested_action == "ACCEPT":
                    if all(v == "true" for v in non_ess_cookie.values()):
                        if ev.verified_match is not False:
                            ev.verified_match = True
                    elif all(v == "false" for v in non_ess_cookie.values()):
                        ev.contradictions.append(
                            f"CookieConsent cookie shows false non-essential flags after ACCEPT: {non_ess_cookie}"
                        )
                        ev.verified_match = False

        return ev
