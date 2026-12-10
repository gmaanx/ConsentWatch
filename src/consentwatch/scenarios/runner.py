"""Isolated scenario execution engine (Scenario A BEFORE, Scenario B REJECT, Scenario C ACCEPT)."""

from __future__ import annotations

import asyncio
import logging
import re
import time
from urllib.parse import urlsplit

from playwright.async_api import Error as PlaywrightError
from playwright.async_api import Page, Response
from playwright.async_api import TimeoutError as PlaywrightTimeoutError

from consentwatch.browser.cookies import capture_cookie_snapshot, diff_cookie_snapshots
from consentwatch.browser.manager import BrowserSessionManager
from consentwatch.browser.network import STANDARD_VISIBILITY_LIMITATIONS, NetworkCollector
from consentwatch.cmp.base import AdapterVerificationEvidence, read_consent_storage_snapshot
from consentwatch.cmp.registry import CMPRegistry
from consentwatch.cmp.verifier import ConsentVerificationEngine
from consentwatch.config.settings import AuditSettings
from consentwatch.consent_mode.observer import CONSENT_MODE_INIT_SCRIPT, ConsentModeObserver
from consentwatch.evidence.manager import EvidenceManager
from consentwatch.models import (
    CMPDetectionResult,
    ConsentModeSummary,
    EvidenceType,
    InconclusiveReason,
    RequestPhase,
    ResultStatus,
    ScenarioAuditResult,
    ScenarioType,
    UKVerificationStatus,
    VerificationStatus,
    WebsiteInput,
    utc_now,
)
from consentwatch.trackers.detector import TrackerDetector
from consentwatch.validation.csv_loader import extract_registrable_domain

logger = logging.getLogger("consentwatch.scenarios")

CAPTCHA_TITLE_OR_BODY_RE = re.compile(
    r"(just a moment\.\.\.|verify you are human|attention required! \| cloudflare|"
    r"checking your browser before accessing|please complete the security check|"
    r"are you a robot|human verification|bot verification|access to this page has been denied)",
    re.IGNORECASE,
)

CAPTCHA_SELECTORS = [
    "#challenge-running",
    "#challenge-form",
    'iframe[src*="challenges.cloudflare.com"]',
    'iframe[src*="hcaptcha.com/captcha"]',
    'iframe[src*="google.com/recaptcha/api2/bframe"]',
    ".cf-turnstile",
    "#cf-challenge-running",
    "#px-captcha",
]

ACCESS_RESTRICTED_HTTP_STATUSES = frozenset({401, 403, 429, 451})


def classify_navigation_error(exc: Exception) -> InconclusiveReason:
    """Map Playwright/network exceptions to structured machine-readable reasons."""
    if isinstance(exc, PlaywrightTimeoutError):
        return InconclusiveReason.NAVIGATION_TIMEOUT
    msg = str(exc).lower()
    if any(tok in msg for tok in ("err_name_not_resolved", "nxdomain", "dns")):
        return InconclusiveReason.DNS_ERROR
    if any(tok in msg for tok in ("err_cert_", "err_ssl_", "ssl", "tls", "certificate")):
        return InconclusiveReason.TLS_ERROR
    if "err_blocked_by_client" in msg:
        return InconclusiveReason.NETWORK_POLICY_BLOCKED
    if "timeout" in msg:
        return InconclusiveReason.NAVIGATION_TIMEOUT
    return InconclusiveReason.BROWSER_ERROR


async def detect_captcha_or_access_block(
    page: Page,
    response: Response | None,
) -> tuple[InconclusiveReason | None, str | None]:
    """Detect CAPTCHA challenges or access restrictions without ever attempting to bypass them."""
    if response is not None and response.status in ACCESS_RESTRICTED_HTTP_STATUSES:
        # Check whether the 403/429 page is specifically a CAPTCHA challenge
        try:
            title = (await page.title()) or ""
            body_text = await page.evaluate(
                "() => (document.body ? document.body.innerText.slice(0, 1500) : '')"
            )
            if CAPTCHA_TITLE_OR_BODY_RE.search(f"{title} {body_text}"):
                return (
                    InconclusiveReason.CAPTCHA_DETECTED,
                    f"Anti-bot/CAPTCHA challenge observed (HTTP {response.status}); stopped without bypassing.",
                )
        except Exception:  # noqa: BLE001
            pass
        return (
            InconclusiveReason.ACCESS_RESTRICTED,
            f"HTTP {response.status} access restriction returned by target website.",
        )

    for selector in CAPTCHA_SELECTORS:
        try:
            loc = page.locator(selector).first
            if await loc.count() > 0 and await loc.is_visible():
                return (
                    InconclusiveReason.CAPTCHA_DETECTED,
                    f"Visible CAPTCHA/challenge widget detected ('{selector}'); stopped without bypassing.",
                )
        except Exception:  # noqa: BLE001
            continue

    try:
        title = (await page.title()) or ""
        body_snippet: str = await page.evaluate(
            "() => (document.body ? document.body.innerText.slice(0, 1200) : '')"
        )
        # Flag only when challenge text dominates a short gate page, avoiding false positives on articles mentioning CAPTCHA
        if len(body_snippet.strip()) < 2500 and CAPTCHA_TITLE_OR_BODY_RE.search(
            f"{title}\n{body_snippet}"
        ):
            return (
                InconclusiveReason.CAPTCHA_DETECTED,
                f"Anti-bot verification interstitial detected (title='{title[:80]}'); stopped without bypassing.",
            )
    except Exception:  # noqa: BLE001
        pass

    return None, None


class ScenarioRunner:
    """Executes Scenario A (BEFORE), B (REJECT), or C (ACCEPT) in a strictly isolated context."""

    def __init__(
        self,
        *,
        settings: AuditSettings,
        browser_manager: BrowserSessionManager,
        cmp_registry: CMPRegistry,
        tracker_detector: TrackerDetector,
        consent_mode_observer: ConsentModeObserver,
        verification_engine: ConsentVerificationEngine,
    ) -> None:
        self.settings = settings
        self.browser_manager = browser_manager
        self.cmp_registry = cmp_registry
        self.tracker_detector = tracker_detector
        self.consent_mode_observer = consent_mode_observer
        self.verification_engine = verification_engine

    async def execute_scenario(
        self,
        *,
        run_id: str,
        website: WebsiteInput,
        scenario: ScenarioType,
        evidence_manager: EvidenceManager,
        uk_status: UKVerificationStatus,
        retry_count: int = 0,
    ) -> ScenarioAuditResult:
        started_monotonic = time.monotonic()
        started_at = utc_now()
        initial_phase = (
            RequestPhase.INITIAL_OBSERVATION
            if scenario == ScenarioType.BEFORE
            else RequestPhase.BEFORE_CONSENT
        )

        result = ScenarioAuditResult(
            run_id=run_id,
            website_id=website.website_id,
            original_url=website.normalised_url,
            scenario=scenario,
            started_at=started_at,
            uk_verification_status=uk_status,
            visibility_limitations=list(STANDARD_VISIBILITY_LIMITATIONS),
            retry_count=retry_count,
        )

        network_collector = NetworkCollector(
            run_id=run_id,
            website_id=website.website_id,
            scenario=scenario,
            initial_phase=initial_phase,
        )

        try:
            async with self.browser_manager.isolated_session(
                init_scripts=[CONSENT_MODE_INIT_SCRIPT]
            ) as session:
                result.browser_version = session.browser_version
                page = session.page
                context = session.context

                # Register network listeners BEFORE navigating
                network_collector.attach(page)
                result.navigation_timestamp = utc_now()

                response: Response | None = None
                try:
                    response = await page.goto(
                        website.normalised_url,
                        wait_until="domcontentloaded",
                        timeout=self.settings.navigation_timeout_ms,
                    )
                except (PlaywrightTimeoutError, PlaywrightError) as nav_exc:
                    if session.blocked_navigations:
                        blk = session.blocked_navigations[0]
                        result.result_status = ResultStatus.FAILED
                        result.inconclusive_reason = InconclusiveReason.NETWORK_POLICY_BLOCKED
                        result.error_message = f"Redirect/navigation blocked: {blk['reason']}"
                    else:
                        reason = classify_navigation_error(nav_exc)
                        result.result_status = ResultStatus.FAILED
                        result.inconclusive_reason = reason
                        result.error_message = str(nav_exc)[:400]

                    err_shot = await evidence_manager.capture_screenshot(
                        page,
                        website_id=website.website_id,
                        scenario=scenario,
                        evidence_type=EvidenceType.ERROR,
                    )
                    if err_shot:
                        result.screenshots.append(err_shot)
                    result.network_requests = network_collector.records()
                    result.completed_at = utc_now()
                    result.duration_seconds = time.monotonic() - started_monotonic
                    return result

                # Post-navigation redirect policy verification
                if session.blocked_navigations:
                    blk = session.blocked_navigations[0]
                    result.final_url = page.url
                    result.result_status = ResultStatus.FAILED
                    result.inconclusive_reason = InconclusiveReason.NETWORK_POLICY_BLOCKED
                    result.error_message = f"Redirect blocked by security policy: {blk['reason']}"
                    err_shot = await evidence_manager.capture_screenshot(
                        page,
                        website_id=website.website_id,
                        scenario=scenario,
                        evidence_type=EvidenceType.ERROR,
                    )
                    if err_shot:
                        result.screenshots.append(err_shot)
                    result.network_requests = network_collector.records()
                    result.completed_at = utc_now()
                    result.duration_seconds = time.monotonic() - started_monotonic
                    return result

                result.final_url = page.url or website.normalised_url
                final_host = (urlsplit(result.final_url).hostname or "").lower()
                site_reg_domain = (
                    extract_registrable_domain(final_host)
                    if final_host
                    else website.registrable_domain
                )

                # Short settle so initial DOM / anti-bot interstitials render
                await asyncio.sleep(0.8)

                # Detect CAPTCHA or HTTP 401/403/429 without bypassing
                block_reason, block_detail = await detect_captcha_or_access_block(page, response)
                if block_reason is not None:
                    result.result_status = ResultStatus.INCONCLUSIVE
                    result.inconclusive_reason = block_reason
                    result.error_message = block_detail
                    shot = await evidence_manager.capture_screenshot(
                        page,
                        website_id=website.website_id,
                        scenario=scenario,
                        evidence_type=EvidenceType.ERROR,
                    )
                    if shot:
                        result.screenshots.append(shot)
                    final_cookies, _ = await capture_cookie_snapshot(
                        context,
                        run_id=run_id,
                        website_id=website.website_id,
                        scenario=scenario,
                        snapshot_label="final",
                        site_registrable_domain=site_reg_domain,
                        redact_values=self.settings.redact_cookie_values,
                    )
                    result.cookies = final_cookies
                    result.network_requests = network_collector.records()
                    result.completed_at = utc_now()
                    result.duration_seconds = time.monotonic() - started_monotonic
                    return result

                # Helper to read raw cookies transiently during CMP detection
                async def _get_raw_cookies() -> dict[str, str]:
                    _, raw_map = await capture_cookie_snapshot(
                        context,
                        run_id=run_id,
                        website_id=website.website_id,
                        scenario=scenario,
                        snapshot_label="_probe",
                        site_registrable_domain=site_reg_domain,
                        redact_values=self.settings.redact_cookie_values,
                    )
                    return raw_map

                # Detect CMP and wait for delayed banner rendering
                cmp_det, adapter = await self.cmp_registry.detect_with_wait(
                    page,
                    get_raw_cookies=_get_raw_cookies,
                    wait_ms=self.settings.banner_wait_ms,
                )
                result.cmp_detection = cmp_det
                banner_loc = await adapter.find_banner(page) if adapter is not None else None

                # Capture initial page & banner screenshots
                init_shot = await evidence_manager.capture_screenshot(
                    page,
                    website_id=website.website_id,
                    scenario=scenario,
                    evidence_type=EvidenceType.INITIAL_PAGE,
                )
                if init_shot:
                    result.screenshots.append(init_shot)

                if banner_loc is not None:
                    banner_shot = await evidence_manager.capture_screenshot(
                        page,
                        website_id=website.website_id,
                        scenario=scenario,
                        evidence_type=EvidenceType.COOKIE_BANNER,
                        element_locator=banner_loc.locator,
                    )
                    if banner_shot:
                        result.screenshots.append(banner_shot)

                # --- SCENARIO A: BEFORE ---
                if scenario == ScenarioType.BEFORE:
                    obs_start = time.monotonic()
                    # Wait remaining observation window (bounded, never relying on networkidle)
                    await asyncio.sleep(self.settings.before_observation_s)
                    result.observation_window_seconds = round(time.monotonic() - obs_start, 3)

                    final_cookies, _ = await capture_cookie_snapshot(
                        context,
                        run_id=run_id,
                        website_id=website.website_id,
                        scenario=scenario,
                        snapshot_label="final",
                        site_registrable_domain=site_reg_domain,
                        redact_values=self.settings.redact_cookie_values,
                    )
                    result.cookies = final_cookies

                    await self._finalise_observations(
                        page=page,
                        result=result,
                        network_collector=network_collector,
                        final_phase=RequestPhase.INITIAL_OBSERVATION,
                    )

                    result.verification = self.verification_engine.evaluate(
                        requested_action="BEFORE",
                        interaction=None,
                        adapter_evidence=None,
                        cookie_diff=None,
                        pre_storage={},
                        post_storage={},
                        consent_mode=result.consent_mode,
                    )

                    if not cmp_det.banner_observed:
                        result.result_status = ResultStatus.INCONCLUSIVE
                        result.inconclusive_reason = InconclusiveReason.NO_BANNER_OBSERVED
                        result.error_message = (
                            "No visible cookie banner was observed during BEFORE window; "
                            "preserved all baseline cookies, requests, and signals."
                        )
                    else:
                        result.result_status = ResultStatus.COMPLETED

                    result.completed_at = utc_now()
                    result.duration_seconds = time.monotonic() - started_monotonic
                    return result

                # --- SCENARIO B (REJECT) & SCENARIO C (ACCEPT) ---
                pre_cookies, pre_raw_cookies = await capture_cookie_snapshot(
                    context,
                    run_id=run_id,
                    website_id=website.website_id,
                    scenario=scenario,
                    snapshot_label="pre_interaction",
                    site_registrable_domain=site_reg_domain,
                    redact_values=self.settings.redact_cookie_values,
                )
                pre_storage = await read_consent_storage_snapshot(page)

                if adapter is None or not cmp_det.banner_observed:
                    # Cannot perform consent interaction when no banner appeared
                    await asyncio.sleep(min(self.settings.post_consent_observation_s, 2.0))
                    final_cookies, _ = await capture_cookie_snapshot(
                        context,
                        run_id=run_id,
                        website_id=website.website_id,
                        scenario=scenario,
                        snapshot_label="final",
                        site_registrable_domain=site_reg_domain,
                        redact_values=self.settings.redact_cookie_values,
                    )
                    result.cookies = pre_cookies + final_cookies
                    result.cookie_diff = diff_cookie_snapshots(pre_cookies, final_cookies)
                    await self._finalise_observations(
                        page=page,
                        result=result,
                        network_collector=network_collector,
                        final_phase=RequestPhase.BEFORE_CONSENT,
                    )
                    result.result_status = ResultStatus.INCONCLUSIVE
                    result.inconclusive_reason = InconclusiveReason.NO_BANNER_OBSERVED
                    result.error_message = (
                        f"Cannot execute {scenario.value}: no visible cookie banner was observed."
                    )
                    result.completed_at = utc_now()
                    result.duration_seconds = time.monotonic() - started_monotonic
                    return result

                pre_shot = await evidence_manager.capture_screenshot(
                    page,
                    website_id=website.website_id,
                    scenario=scenario,
                    evidence_type=EvidenceType.PRE_INTERACTION,
                )
                if pre_shot:
                    result.screenshots.append(pre_shot)

                # Execute consent action under DURING_CONSENT phase
                network_collector.set_phase(RequestPhase.DURING_CONSENT)
                result.interaction_timestamp = utc_now()

                if scenario == ScenarioType.REJECT:
                    interaction = await adapter.reject(
                        page, timeout_ms=self.settings.interaction_timeout_ms
                    )
                else:
                    interaction = await adapter.accept(
                        page, timeout_ms=self.settings.interaction_timeout_ms
                    )
                result.interaction = interaction

                # Switch to AFTER_CONSENT observation window
                network_collector.set_phase(RequestPhase.AFTER_CONSENT)
                post_shot = await evidence_manager.capture_screenshot(
                    page,
                    website_id=website.website_id,
                    scenario=scenario,
                    evidence_type=EvidenceType.POST_INTERACTION,
                )
                if post_shot:
                    result.screenshots.append(post_shot)

                obs_start = time.monotonic()
                await asyncio.sleep(self.settings.post_consent_observation_s)
                result.observation_window_seconds = round(time.monotonic() - obs_start, 3)

                # Capture final cookies & consent storage snapshot
                final_cookies, post_raw_cookies = await capture_cookie_snapshot(
                    context,
                    run_id=run_id,
                    website_id=website.website_id,
                    scenario=scenario,
                    snapshot_label="final",
                    site_registrable_domain=site_reg_domain,
                    redact_values=self.settings.redact_cookie_values,
                )
                post_storage = await read_consent_storage_snapshot(page)

                result.cookies = pre_cookies + final_cookies
                result.cookie_diff = diff_cookie_snapshots(pre_cookies, final_cookies)

                await self._finalise_observations(
                    page=page,
                    result=result,
                    network_collector=network_collector,
                    final_phase=RequestPhase.AFTER_CONSENT,
                )

                # Independent multi-signal consent verification
                adapter_ev: AdapterVerificationEvidence | None = None
                if interaction.clicked:
                    adapter_ev = await adapter.verify_state(
                        page,
                        scenario.value,
                        pre_raw_cookies,
                        post_raw_cookies,
                    )

                verification = self.verification_engine.evaluate(
                    requested_action=scenario.value,
                    interaction=interaction,
                    adapter_evidence=adapter_ev,
                    cookie_diff=result.cookie_diff,
                    pre_storage=pre_storage,
                    post_storage=post_storage,
                    consent_mode=result.consent_mode,
                )
                result.verification = verification

                if not interaction.clicked:
                    result.result_status = ResultStatus.INCONCLUSIVE
                    result.inconclusive_reason = (
                        interaction.failure_reason or verification.inconclusive_reason
                    )
                    result.error_message = interaction.details
                elif verification.status == VerificationStatus.VERIFIED:
                    result.result_status = ResultStatus.COMPLETED
                elif verification.status == VerificationStatus.CONTRADICTORY:
                    result.result_status = ResultStatus.INCONCLUSIVE
                    result.inconclusive_reason = InconclusiveReason.CONSENT_CONTRADICTORY
                    result.error_message = verification.uncertainty_reason
                else:
                    result.result_status = ResultStatus.INCONCLUSIVE
                    result.inconclusive_reason = (
                        verification.inconclusive_reason or InconclusiveReason.CONSENT_NOT_VERIFIED
                    )
                    result.error_message = verification.uncertainty_reason

        except asyncio.CancelledError:
            result.result_status = ResultStatus.CANCELLED
            result.inconclusive_reason = InconclusiveReason.OBSERVATION_INCOMPLETE
            result.error_message = "Scenario cancelled gracefully before completion."
            raise
        except Exception as exc:  # noqa: BLE001
            logger.exception(
                "Unexpected error during %s/%s: %s", website.website_id, scenario.value, exc
            )
            result.result_status = ResultStatus.FAILED
            result.inconclusive_reason = classify_navigation_error(exc)
            result.error_message = str(exc)[:400]
            result.network_requests = network_collector.records()
        finally:
            result.completed_at = utc_now()
            result.duration_seconds = round(time.monotonic() - started_monotonic, 3)

        return result

    async def _finalise_observations(
        self,
        *,
        page: Page,
        result: ScenarioAuditResult,
        network_collector: NetworkCollector,
        final_phase: RequestPhase,
    ) -> None:
        """Run tracker detection and Google Consent Mode synthesis over collected scenario data."""
        raw_entries = network_collector.entries()
        net_detections = self.tracker_detector.detect_from_network(
            raw_entries,
            run_id=result.run_id,
            website_id=result.website_id,
            scenario=result.scenario,
        )
        cookie_detections = self.tracker_detector.detect_from_cookies(
            result.cookies,
            run_id=result.run_id,
            website_id=result.website_id,
            scenario=result.scenario,
        )
        page_detections = await self.tracker_detector.detect_from_page_objects(
            page,
            run_id=result.run_id,
            website_id=result.website_id,
            scenario=result.scenario,
            phase=final_phase,
        )

        # Persist ONLY sanitised NetworkRequestRecords (discarding transient raw URLs)
        result.network_requests = network_collector.records()
        result.tracker_detections = net_detections + cookie_detections + page_detections

        datalayer_events = await self.consent_mode_observer.read_datalayer_events(page)
        result.consent_mode = self.consent_mode_observer.build_summary(
            run_id=result.run_id,
            website_id=result.website_id,
            scenario=result.scenario,
            datalayer_events=datalayer_events,
            network_requests=result.network_requests,
            interaction_timestamp=result.interaction_timestamp,
        )
        # Ensure non-null default summary
        if result.consent_mode is None:
            result.consent_mode = ConsentModeSummary()
        if not result.cmp_detection:
            result.cmp_detection = CMPDetectionResult()
