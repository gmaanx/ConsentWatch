"""OneTrust CMP adapter."""

from __future__ import annotations

import asyncio
from urllib.parse import parse_qsl, unquote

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


def parse_onetrust_groups(optanon_cookie: str) -> dict[str, int]:
    """Parse group flags (e.g., C0001:1,C0002:0,C0004:0) from OptanonConsent cookie."""
    decoded = unquote(optanon_cookie or "")
    params = dict(parse_qsl(decoded, keep_blank_values=True))
    groups_str = params.get("groups", "")
    groups: dict[str, int] = {}
    for pair in groups_str.split(","):
        if ":" in pair:
            gid, val = pair.split(":", 1)
            gid = gid.strip().upper()
            if gid and val.strip() in {"0", "1"}:
                groups[gid] = int(val.strip())
    return groups


class OneTrustAdapter(CMPAdapter):
    name = "OneTrust"
    adapter_id = "onetrust"

    banner_selectors = [
        "#onetrust-banner-sdk",
        "#onetrust-pc-sdk",
        "#onetrust-consent-sdk .ot-sdk-container",
    ]
    reject_selectors = [
        "#onetrust-reject-all-handler",
        ".ot-pc-refuse-all-handler",
        "button.onetrust-reject-all-handler",
    ]
    accept_selectors = [
        "#onetrust-accept-btn-handler",
        "#accept-recommended-btn-handler",
    ]
    settings_selectors = [
        "#onetrust-pc-btn-handler",
        ".cookie-setting-link",
    ]
    save_pref_selectors = [
        ".save-preference-btn-handler",
        'button[class*="save-preference-btn"]',
    ]
    pref_container_selectors = [
        "#onetrust-pc-sdk",
        "#ot-pc-content",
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

        if any(
            token in u.lower()
            for u in script_urls
            for token in ("cdn.cookielaw.org", "otsdkstub.js", "onetrust", "optanon")
        ):
            evidence.append("Script URL matched OneTrust / cookielaw.org")

        if "OptanonConsent" in raw_cookies or "OptanonAlertBoxClosed" in raw_cookies:
            evidence.append("Observed OneTrust cookie (OptanonConsent / OptanonAlertBoxClosed)")

        try:
            has_obj: bool = await page.evaluate(
                "() => Boolean(window.OneTrust || window.OnetrustActiveGroups || window.Optanon || document.querySelector('#onetrust-consent-sdk'))"
            )
            if has_obj:
                evidence.append("Observed window.OneTrust / OnetrustActiveGroups runtime object")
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
            page, self.settings_selectors, timeout_ms=min(timeout_ms, 3000)
        )
        if opened:
            await asyncio.sleep(0.5)
            # Check if preference center exposes a Reject All button
            clicked_pc_rej, pc_sel, pc_label = await click_first_visible_selector(
                page, self.reject_selectors, timeout_ms=2500
            )
            if clicked_pc_rej:
                await asyncio.sleep(0.6)
                hidden = not await is_banner_still_visible(page, self.banner_selectors)
                return self._build_interaction_result(
                    requested_action="REJECT",
                    action_performed="preference_panel_reject_all",
                    clicked=True,
                    used_preference_panel=True,
                    selector_used=pc_sel,
                    element_label=pc_label,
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
                    details=f"Disabled {toggled} non-essential OneTrust switches and clicked Confirm/Save.",
                    started_at=started,
                )

        return self._build_interaction_result(
            requested_action="REJECT",
            action_performed="none",
            clicked=False,
            failure_reason=InconclusiveReason.REJECT_OPTION_NOT_FOUND,
            details="No visible OneTrust Reject All or Preference Center save workflow found.",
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
            details="No visible OneTrust Accept All button found.",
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
        # Standard OneTrust non-essential group IDs (C0001 is Strictly Necessary)
        standard_non_essential = {"C0002", "C0003", "C0004", "C0005"}

        # 1. OptanonConsent cookie groups
        optanon = post_cookies.get("OptanonConsent")
        if optanon:
            groups = parse_onetrust_groups(optanon)
            ev.methods.append("cmp_cookie:OptanonConsent")
            ev.evidence.append(f"OptanonConsent groups={groups}")
            ev.raw_state_summary = f"groups={groups}"
            non_ess = {k: v for k, v in groups.items() if k != "C0001"}
            if non_ess:
                if requested_action == "REJECT":
                    if all(v == 0 for v in non_ess.values()):
                        ev.verified_match = True
                    else:
                        ev.contradictions.append(
                            f"OptanonConsent still has active non-essential groups after REJECT: {non_ess}"
                        )
                        ev.verified_match = False
                elif requested_action == "ACCEPT":
                    if all(v == 1 for v in non_ess.values()):
                        ev.verified_match = True
                    elif any(v == 1 for v in non_ess.values()):
                        ev.partial_match = True
                    else:
                        ev.contradictions.append(
                            f"OptanonConsent shows all non-essential groups disabled after ACCEPT: {non_ess}"
                        )
                        ev.verified_match = False

        # 2. window.OnetrustActiveGroups runtime string
        try:
            active_str = await page.evaluate(
                "() => (typeof window.OnetrustActiveGroups === 'string' ? window.OnetrustActiveGroups : null)"
            )
            if isinstance(active_str, str) and active_str.strip():
                active_ids = {g.strip().upper() for g in active_str.split(",") if g.strip()}
                ev.methods.append("cmp_api:OnetrustActiveGroups")
                ev.evidence.append(f"OnetrustActiveGroups={sorted(active_ids)}")
                active_non_ess = active_ids & standard_non_essential
                if requested_action == "REJECT":
                    if not active_non_ess:
                        if ev.verified_match is not False:
                            ev.verified_match = True
                    else:
                        ev.contradictions.append(
                            f"OnetrustActiveGroups still includes {sorted(active_non_ess)} after REJECT"
                        )
                        ev.verified_match = False
                elif requested_action == "ACCEPT":
                    if active_non_ess:
                        if ev.verified_match is not False:
                            ev.verified_match = True
                    elif active_ids == {"C0001"}:
                        ev.contradictions.append(
                            "OnetrustActiveGroups contains only C0001 after ACCEPT"
                        )
                        ev.verified_match = False
        except Exception:  # noqa: BLE001
            pass

        if "OptanonAlertBoxClosed" in post_cookies and "OptanonAlertBoxClosed" not in pre_cookies:
            ev.methods.append("cmp_cookie:OptanonAlertBoxClosed")
            ev.evidence.append("OptanonAlertBoxClosed timestamp cookie recorded after interaction")
            if ev.verified_match is None:
                ev.partial_match = True

        return ev
