"""Complianz GDPR/CCPA CMP adapter."""

from __future__ import annotations

import asyncio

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


class ComplianzAdapter(CMPAdapter):
    name = "Complianz"
    adapter_id = "complianz"

    banner_selectors = [
        ".cmplz-cookiebanner",
        "#cmplz-cookiebanner-container .cmplz-cookiebanner",
        '[aria-describedby="cmplz-message-1-optin"]',
    ]
    reject_selectors = [
        "button.cmplz-deny",
        ".cmplz-btn.cmplz-deny",
        '[data-cmplz-action="deny"]',
    ]
    accept_selectors = [
        "button.cmplz-accept",
        ".cmplz-btn.cmplz-accept",
        '[data-cmplz-action="accept"]',
    ]
    settings_selectors = [
        "button.cmplz-view-preferences",
        ".cmplz-btn.cmplz-view-preferences",
    ]
    save_pref_selectors = [
        "button.cmplz-save-preferences",
        ".cmplz-btn.cmplz-save-preferences",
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

        if any("complianz" in u.lower() or "cmplz" in u.lower() for u in script_urls):
            evidence.append("Script URL matched Complianz plugin asset")

        cmplz_cookies = sorted(k for k in raw_cookies if k.lower().startswith("cmplz_"))
        if cmplz_cookies:
            evidence.append(f"Observed Complianz cookies: {cmplz_cookies}")

        try:
            has_obj: bool = await page.evaluate(
                "() => Boolean(window.complianz || window.cmplz_has_consent || document.querySelector('.cmplz-cookiebanner'))"
            )
            if has_obj:
                evidence.append("Observed Complianz JS API or .cmplz-cookiebanner element")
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

        opened, _, _ = await click_first_visible_selector(
            page, self.settings_selectors, timeout_ms=3000
        )
        if opened:
            await asyncio.sleep(0.4)
            banner = await self.find_banner(page)
            toggled = 0
            if banner is not None:
                toggled, _ = await disable_non_essential_checkboxes_in(banner.locator)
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
                    details=f"Disabled {toggled} non-essential Complianz categories and saved.",
                    started_at=started,
                )

        return self._build_interaction_result(
            requested_action="REJECT",
            action_performed="none",
            clicked=False,
            failure_reason=InconclusiveReason.REJECT_OPTION_NOT_FOUND,
            details="No visible Complianz Deny or Preferences+Save workflow found.",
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
            details="No visible Complianz Accept button found.",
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
        category_cookies = ("cmplz_preferences", "cmplz_statistics", "cmplz_marketing")
        observed = {
            k: post_cookies[k].strip().lower() for k in category_cookies if k in post_cookies
        }

        if observed:
            ev.methods.append("cmp_cookie:cmplz_categories")
            ev.evidence.append(f"Complianz category cookies={observed}")
            ev.raw_state_summary = str(observed)
            if requested_action == "REJECT":
                if all(v == "deny" for v in observed.values()):
                    ev.verified_match = True
                elif any(v == "allow" for v in observed.values()):
                    ev.contradictions.append(
                        f"Complianz category cookies show allow after REJECT: {observed}"
                    )
                    ev.verified_match = False
            elif requested_action == "ACCEPT":
                if all(v == "allow" for v in observed.values()):
                    ev.verified_match = True
                elif any(v == "allow" for v in observed.values()):
                    ev.partial_match = True
                elif all(v == "deny" for v in observed.values()):
                    ev.contradictions.append(
                        f"Complianz category cookies show deny after ACCEPT: {observed}"
                    )
                    ev.verified_match = False

        if post_cookies.get("cmplz_banner-status", "").lower() == "dismissed":
            ev.methods.append("cmp_cookie:cmplz_banner-status")
            ev.evidence.append("cmplz_banner-status=dismissed")
            if ev.verified_match is None:
                ev.partial_match = True

        try:
            api_check = await page.evaluate(
                """() => {
                    if (typeof window.cmplz_has_consent !== 'function') return null;
                    return {
                        preferences: Boolean(window.cmplz_has_consent('preferences')),
                        statistics: Boolean(window.cmplz_has_consent('statistics')),
                        marketing: Boolean(window.cmplz_has_consent('marketing')),
                    };
                }"""
            )
            if isinstance(api_check, dict):
                ev.methods.append("cmp_api:cmplz_has_consent")
                ev.evidence.append(f"cmplz_has_consent={api_check}")
                if requested_action == "REJECT":
                    if all(v is False for v in api_check.values()):
                        if ev.verified_match is not False:
                            ev.verified_match = True
                    else:
                        ev.contradictions.append(
                            f"cmplz_has_consent reports granted categories after REJECT: {api_check}"
                        )
                        ev.verified_match = False
                elif requested_action == "ACCEPT":
                    if any(v is True for v in api_check.values()):
                        if ev.verified_match is not False:
                            ev.verified_match = True
                    else:
                        ev.contradictions.append(
                            f"cmplz_has_consent reports all false after ACCEPT: {api_check}"
                        )
                        ev.verified_match = False
        except Exception:  # noqa: BLE001
            pass

        return ev
