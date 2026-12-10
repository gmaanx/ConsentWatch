"""Pluggable CMP adapter registry with delayed banner polling."""

from __future__ import annotations

import asyncio
import time

from playwright.async_api import Page

from consentwatch.cmp.base import CMPAdapter, collect_script_urls
from consentwatch.cmp.complianz import ComplianzAdapter
from consentwatch.cmp.cookiebot import CookiebotAdapter
from consentwatch.cmp.cookieyes import CookieYesAdapter
from consentwatch.cmp.generic import GenericFallbackAdapter
from consentwatch.cmp.onetrust import OneTrustAdapter
from consentwatch.models import CMPDetectionResult, ConfidenceLevel


class CMPRegistry:
    """Runs specific CMP adapters in priority order, falling back to generic banner detection."""

    def __init__(self, adapters: list[CMPAdapter] | None = None) -> None:
        self.specific_adapters: list[CMPAdapter] = adapters or [
            CookieYesAdapter(),
            CookiebotAdapter(),
            OneTrustAdapter(),
            ComplianzAdapter(),
        ]
        self.fallback_adapter: CMPAdapter = GenericFallbackAdapter()

    def register(self, adapter: CMPAdapter) -> None:
        """Register an additional third-party CMP adapter."""
        self.specific_adapters.append(adapter)

    async def detect_with_wait(
        self,
        page: Page,
        *,
        get_raw_cookies: object,
        wait_ms: int = 6000,
        poll_interval_s: float = 0.5,
    ) -> tuple[CMPDetectionResult, CMPAdapter | None]:
        """Poll up to wait_ms for delayed banners and return best (detection, adapter)."""
        deadline = time.monotonic() + (wait_ms / 1000.0)
        best_result: CMPDetectionResult | None = None
        best_adapter: CMPAdapter | None = None

        while True:
            raw_cookies: dict[str, str] = await get_raw_cookies()  # type: ignore[operator]
            script_urls = await collect_script_urls(page)

            # 1. Check specific CMP adapters
            for adapter in self.specific_adapters:
                det = await adapter.detect(page, raw_cookies, script_urls)
                if det is not None:
                    # Prefer detection that actually has a visible banner
                    if det.banner_observed:
                        return det, adapter
                    if best_result is None or (
                        det.confidence == ConfidenceLevel.HIGH
                        and best_result.confidence != ConfidenceLevel.HIGH
                    ):
                        best_result = det
                        best_adapter = adapter

            # 2. If no specific adapter found a visible banner, check generic banner fallback
            generic_det = await self.fallback_adapter.detect(page, raw_cookies, script_urls)
            if generic_det is not None and generic_det.banner_observed and best_result is None:
                return generic_det, self.fallback_adapter

            if time.monotonic() >= deadline:
                break
            await asyncio.sleep(poll_interval_s)

        if best_result is not None:
            return best_result, best_adapter

        generic_final = await self.fallback_adapter.detect(
            page,
            await get_raw_cookies(),  # type: ignore[operator]
            await collect_script_urls(page),
        )
        if generic_final is not None:
            return generic_final, self.fallback_adapter

        return (
            CMPDetectionResult(
                cmp_name="UNKNOWN",
                adapter_name="none",
                confidence=ConfidenceLevel.UNKNOWN,
                banner_observed=False,
                evidence=["No supported CMP or visible cookie banner observed within wait window."],
            ),
            None,
        )
