"""CookieYes CMP adapter."""

from __future__ import annotations

import asyncio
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


def parse_cookieyes_cookie(raw_value: str) -> dict[str, str]:
    """Parse key:value comma-separated flags from cookieyes-consent cookie."""
    parsed: dict[str, str] = {}
    decoded = unquote(raw_value or "")
    for part in decoded.split(","):
        if ":" in part:
            k, v = part.split(":", 1)
            parsed[k.strip().lower()] = v.strip().lower()
    return parsed


class CookieYesAdapter(CMPAdapter):
    name = "CookieYes"
    adapter_id = "cookieyes"

    banner_selectors = [
        ".cky-consent-container",
        ".cky-consent-bar",
        '[data-cky-tag="notice"]',
        "#cky-consent",
        ".cky-modal",
    ]
    reject_selectors = [
        'button[data-cky-tag="reject-button"]',
        ".cky-btn-reject",
        'button[data-cky-tag="detail-reject-button"]',
    ]
    accept_selectors = [
        'button[data-cky-tag="accept-button"]',
        ".cky-btn-accept",
        'button[data-cky-tag="detail-accept-button"]',
    ]
    settings_selectors = [
        'button[data-cky-tag="settings-button"]',
        ".cky-btn-customize",
    ]
    save_pref_selectors = [
        'button[data-cky-tag="detail-save-button"]',
        ".cky-btn-preferences",
    ]
    pref_container_selectors = [
        ".cky-preference-center",
        ".cky-modal",
        '[data-cky-tag="detail"]',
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

        if any("cookieyes" in u.lower() for u in script_urls):
            evidence.append("Script URL matched CookieYes CDN/client script")

        if "cookieyes-consent" in raw_cookies:
            evidence.append("Observed 'cookieyes-consent' cookie")

        try:
            has_obj: bool = await page.evaluate(
                "() => Boolean(window.getCkyConsent || window._ckyConfig || window.ckySettings || document.querySelector('[data-cky-tag]'))"
            )
            if has_obj:
                evidence.append("Observed CookieYes JS API or data-cky-tag DOM attributes")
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

        # Fallback to CookieYes preference center
        opened, _, _ = await click_first_visible_selector(
            page, self.settings_selectors, timeout_ms=min(timeout_ms, 3000)
        )
        if opened:
            await asyncio.sleep(0.5)
            # Check if a direct reject button appeared inside preference modal
            clicked_modal_rej, rej_sel, rej_label = await click_first_visible_selector(
                page, self.reject_selectors, timeout_ms=2500
            )
            if clicked_modal_rej:
                await asyncio.sleep(0.6)
                hidden = not await is_banner_still_visible(page, self.banner_selectors)
                return self._build_interaction_result(
                    requested_action="REJECT",
                    action_performed="preference_panel_reject_all",
                    clicked=True,
                    used_preference_panel=True,
                    selector_used=rej_sel,
                    element_label=rej_label,
                    banner_hidden_after=hidden,
                    started_at=started,
                )

            panel = await find_visible_in_frames(page, self.pref_container_selectors)
            toggled = 0
            if panel is not None:
                toggled, _ = await disable_non_essential_checkboxes_in(panel.locator)
            saved, save_sel, save_label = await click_first_visible_selector(
                page, self.save_pref_selectors, timeout_ms=3000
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
                    details=f"Disabled {toggled} non-essential toggles before saving preferences.",
                    started_at=started,
                )

        return self._build_interaction_result(
            requested_action="REJECT",
            action_performed="none",
            clicked=False,
            failure_reason=InconclusiveReason.REJECT_OPTION_NOT_FOUND,
            details="No visible CookieYes reject button or preference save workflow found.",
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
            details="No visible CookieYes accept button found.",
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
        non_essential_keys = ("analytics", "advertisement", "functional", "performance")

        # 1. Inspect CookieYes JS API if available
        try:
            api_data = await page.evaluate(
                "() => (typeof window.getCkyConsent === 'function' ? window.getCkyConsent() : null)"
            )
            if isinstance(api_data, dict):
                ev.methods.append("cmp_api:getCkyConsent")
                cats = api_data.get("categories") or api_data
                if isinstance(cats, dict):
                    non_ess_vals = {k: bool(cats[k]) for k in non_essential_keys if k in cats}
                    ev.evidence.append(f"getCkyConsent categories={non_ess_vals}")
                    if non_ess_vals:
                        if requested_action == "REJECT":
                            if all(v is False for v in non_ess_vals.values()):
                                ev.verified_match = True
                            else:
                                ev.contradictions.append(
                                    f"CookieYes API still shows granted non-essential categories after REJECT: {non_ess_vals}"
                                )
                                ev.verified_match = False
                        elif requested_action == "ACCEPT":
                            if any(v is True for v in non_ess_vals.values()):
                                ev.verified_match = True
                            else:
                                ev.contradictions.append(
                                    f"CookieYes API shows no granted non-essential categories after ACCEPT: {non_ess_vals}"
                                )
                                ev.verified_match = False
        except Exception:  # noqa: BLE001
            pass

        # 2. Inspect cookieyes-consent cookie
        raw_ck = post_cookies.get("cookieyes-consent")
        if raw_ck:
            parsed = parse_cookieyes_cookie(raw_ck)
            ev.methods.append("cmp_cookie:cookieyes-consent")
            tracked = {
                k: parsed[k] for k in ("action", "consent", *non_essential_keys) if k in parsed
            }
            ev.evidence.append(f"cookieyes-consent flags={tracked}")
            ev.raw_state_summary = str(tracked)

            non_ess = {k: parsed[k] for k in non_essential_keys if k in parsed}
            action_done = parsed.get("action") == "yes"
            if requested_action == "REJECT":
                if non_ess and all(v == "no" for v in non_ess.values()):
                    if ev.verified_match is not False:
                        ev.verified_match = True
                elif non_ess and any(v == "yes" for v in non_ess.values()):
                    ev.contradictions.append(
                        f"cookieyes-consent cookie shows non-essential=yes after REJECT: {non_ess}"
                    )
                    ev.verified_match = False
                elif action_done and parsed.get("consent") == "no":
                    ev.partial_match = True
            elif requested_action == "ACCEPT":
                if non_ess and all(v == "yes" for v in non_ess.values()):
                    if ev.verified_match is not False:
                        ev.verified_match = True
                elif non_ess and any(v == "yes" for v in non_ess.values()):
                    ev.partial_match = True
                elif non_ess and all(v == "no" for v in non_ess.values()):
                    ev.contradictions.append(
                        f"cookieyes-consent cookie shows non-essential=no after ACCEPT: {non_ess}"
                    )
                    ev.verified_match = False
                elif action_done and parsed.get("consent") == "yes":
                    ev.partial_match = True

        return ev
