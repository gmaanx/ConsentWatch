"""Playwright browser process lifecycle and strictly isolated scenario contexts."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any

from playwright.async_api import (
    Browser,
    BrowserContext,
    Page,
    Playwright,
    Route,
    async_playwright,
)

from consentwatch.config.settings import AuditSettings
from consentwatch.security.network_policy import NetworkSecurityPolicy

logger = logging.getLogger("consentwatch.browser")


@dataclass
class IsolatedBrowserSession:
    """Handle to a fresh, isolated Playwright browser context and page."""

    context: BrowserContext
    page: Page
    browser_version: str
    blocked_navigations: list[dict[str, str]] = field(default_factory=list)


class BrowserSessionManager:
    """Manages a reusable Chromium browser process with isolated per-scenario contexts."""

    def __init__(
        self,
        settings: AuditSettings,
        policy: NetworkSecurityPolicy,
    ) -> None:
        self.settings = settings
        self.policy = policy
        self._playwright: Playwright | None = None
        self._browser: Browser | None = None

    async def start(self) -> None:
        """Launch Playwright and Chromium."""
        if self._browser is not None and self._browser.is_connected():
            return
        self._playwright = await async_playwright().start()
        launch_kwargs: dict[str, Any] = {
            "headless": self.settings.headless,
            "args": [
                "--disable-blink-features=AutomationControlled",
                "--no-default-browser-check",
                "--disable-background-networking",
            ],
        }
        if self.settings.browser_channel:
            launch_kwargs["channel"] = self.settings.browser_channel
        proxy_cfg = self.settings.playwright_proxy_config()
        if proxy_cfg:
            launch_kwargs["proxy"] = proxy_cfg

        self._browser = await self._playwright.chromium.launch(**launch_kwargs)
        logger.info(
            "Launched Chromium browser version=%s headless=%s",
            self._browser.version,
            self.settings.headless,
        )

    async def close(self) -> None:
        """Cleanly shut down browser process and Playwright runtime."""
        if self._browser is not None:
            try:
                await self._browser.close()
            except Exception as exc:  # noqa: BLE001
                logger.warning("Error closing Chromium browser: %s", exc)
            self._browser = None
        if self._playwright is not None:
            try:
                await self._playwright.stop()
            except Exception as exc:  # noqa: BLE001
                logger.warning("Error stopping Playwright: %s", exc)
            self._playwright = None

    async def __aenter__(self) -> BrowserSessionManager:
        await self.start()
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.close()

    @property
    def browser_version(self) -> str:
        if self._browser is None:
            return "unknown"
        return self._browser.version

    async def _ensure_browser(self) -> Browser:
        if self._browser is None or not self._browser.is_connected():
            await self.close()
            await self.start()
        assert self._browser is not None
        return self._browser

    @asynccontextmanager
    async def isolated_session(
        self,
        init_scripts: list[str] | None = None,
    ) -> AsyncIterator[IsolatedBrowserSession]:
        """Yield a brand-new BrowserContext & Page guaranteed to close on exit or error.

        Every scenario gets a fresh context with zero shared cookies, localStorage,
        sessionStorage, IndexedDB, service worker state, or browser cache.
        """
        browser = await self._ensure_browser()
        context_kwargs: dict[str, Any] = {
            "viewport": {
                "width": self.settings.viewport_width,
                "height": self.settings.viewport_height,
            },
            "user_agent": self.settings.user_agent,
            "locale": self.settings.locale,
            "timezone_id": self.settings.timezone,
            "extra_http_headers": {
                "Accept-Language": self.settings.accept_language,
            },
            "ignore_https_errors": False,
            "java_script_enabled": True,
            "accept_downloads": False,
        }
        proxy_cfg = self.settings.playwright_proxy_config()
        if proxy_cfg:
            context_kwargs["proxy"] = proxy_cfg

        context = await browser.new_context(**context_kwargs)
        blocked_navigations: list[dict[str, str]] = []
        page: Page | None = None

        try:
            # Enforce redirect & navigation security policy when private targets are disallowed
            if not self.settings.allow_private_targets:

                async def _guard_route(route: Route) -> None:
                    req = route.request
                    url = req.url
                    # Allow harmless browser-internal blank/data subresources only for non-navigation
                    if not req.is_navigation_request() and url.startswith(
                        ("data:", "blob:", "about:")
                    ):
                        await route.continue_()
                        return
                    if req.is_navigation_request() and url == "about:blank":
                        await route.continue_()
                        return

                    check = await self.policy.validate_url_async(url)
                    if not check.allowed:
                        reason = check.reason or "Blocked by network security policy"
                        if req.is_navigation_request():
                            blocked_navigations.append({"url": url, "reason": reason})
                        logger.warning("Blocked request to %s: %s", url, reason)
                        await route.abort("blockedbyclient")
                        return
                    await route.continue_()

                await context.route("**/*", _guard_route)

            if init_scripts:
                for script in init_scripts:
                    await context.add_init_script(script)

            page = await context.new_page()
            page.set_default_timeout(self.settings.interaction_timeout_ms)
            page.set_default_navigation_timeout(self.settings.navigation_timeout_ms)

            yield IsolatedBrowserSession(
                context=context,
                page=page,
                browser_version=browser.version,
                blocked_navigations=blocked_navigations,
            )
        finally:
            if page is not None:
                try:
                    await page.close()
                except Exception as exc:  # noqa: BLE001
                    logger.debug("Error closing page: %s", exc)
            try:
                await context.close()
            except Exception as exc:  # noqa: BLE001
                logger.warning("Error closing isolated browser context: %s", exc)
