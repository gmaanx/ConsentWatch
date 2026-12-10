# CMP Adapter Extension Guide

ConsentWatch uses a pluggable Consent Management Platform (CMP) adapter architecture under `src/consentwatch/cmp/`.

Built-in adapters:
- `CookieYesAdapter` (`cookieyes.py`)
- `CookiebotAdapter` (`cookiebot.py`)
- `OneTrustAdapter` (`onetrust.py`)
- `ComplianzAdapter` (`complianz.py`)
- `GenericFallbackAdapter` (`generic.py` — always reports `cmp_name="UNKNOWN"`)

## Adding a New CMP Adapter (Example: Didomi or Usercentrics)

### 1. Subclass `CMPAdapter`

Create `src/consentwatch/cmp/my_cmp.py` inheriting from `CMPAdapter` (`src/consentwatch/cmp/base.py`):

```python
from playwright.async_api import Page
from consentwatch.cmp.base import (
    AdapterVerificationEvidence,
    BannerLocation,
    CMPAdapter,
    click_first_visible_selector,
    find_visible_in_frames,
    is_banner_still_visible,
)
from consentwatch.models import CMPDetectionResult, CMPInteractionResult, InconclusiveReason, utc_now


class ExampleCMPAdapter(CMPAdapter):
    name = "ExampleCMP"
    adapter_id = "example_cmp"
    banner_selectors = ["#example-cmp-banner"]
    reject_selectors = ["#example-cmp-reject"]
    accept_selectors = ["#example-cmp-accept"]

    async def find_banner(self, page: Page) -> BannerLocation | None:
        return await find_visible_in_frames(page, self.banner_selectors)

    async def detect(
        self, page: Page, raw_cookies: dict[str, str], script_urls: list[str]
    ) -> CMPDetectionResult | None:
        evidence: list[str] = []
        banner = await self.find_banner(page)
        if banner:
            evidence.append(f"DOM banner matched '{banner.selector}'")
        if any("example-cmp.net" in u.lower() for u in script_urls):
            evidence.append("Script URL matched example-cmp.net")
        if "example_cmp_consent" in raw_cookies:
            evidence.append("Observed example_cmp_consent cookie")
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

    async def reject(self, page: Page, timeout_ms: int = 8000) -> CMPInteractionResult:
        started = utc_now()
        clicked, sel, label = await click_first_visible_selector(
            page, self.reject_selectors, timeout_ms=min(timeout_ms, 4000)
        )
        if not clicked:
            return self._build_interaction_result(
                requested_action="REJECT",
                action_performed="none",
                clicked=False,
                failure_reason=InconclusiveReason.REJECT_OPTION_NOT_FOUND,
                started_at=started,
            )
        hidden = not await is_banner_still_visible(page, self.banner_selectors)
        return self._build_interaction_result(
            requested_action="REJECT",
            action_performed="direct_reject_button",
            clicked=True,
            selector_used=sel,
            element_label=label,
            banner_hidden_after=hidden,
            started_at=started,
        )

    async def accept(self, page: Page, timeout_ms: int = 8000) -> CMPInteractionResult:
        started = utc_now()
        clicked, sel, label = await click_first_visible_selector(
            page, self.accept_selectors, timeout_ms=min(timeout_ms, 4000)
        )
        if not clicked:
            return self._build_interaction_result(
                requested_action="ACCEPT",
                action_performed="none",
                clicked=False,
                failure_reason=InconclusiveReason.ACCEPT_OPTION_NOT_FOUND,
                started_at=started,
            )
        hidden = not await is_banner_still_visible(page, self.banner_selectors)
        return self._build_interaction_result(
            requested_action="ACCEPT",
            action_performed="direct_accept_button",
            clicked=True,
            selector_used=sel,
            element_label=label,
            banner_hidden_after=hidden,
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
        # Inspect CMP JS API and documented consent cookie flags here
        return ev
```

### 2. Register in `CMPRegistry`

Add `ExampleCMPAdapter()` to `CMPRegistry.__init__` in `src/consentwatch/cmp/registry.py` (or call `registry.register(ExampleCMPAdapter())` at runtime).

### 3. Adapter Engineering Rules

- **Never** treat clicking a banner close icon (`×`, `Close`, `Dismiss`) as rejecting cookies.
- **Never** disable strictly necessary / essential switches when automating a preference panel; use `disable_non_essential_checkboxes_in(container)`.
- **Never** set `verified_match = True` solely because the banner disappeared. Always inspect documented CMP APIs or consent cookies.
- Use `find_visible_in_frames` and `click_first_visible_selector` so open Shadow DOM and accessible child iframes work automatically.
- Add both unit tests for cookie parsing and a controlled fixture page under `tests/fixtures/local_test_server.py`.
