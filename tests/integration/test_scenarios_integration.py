"""Controlled Playwright integration tests across CMP adapters, isolation, and edge cases.

All targets are served from the local engineering fixture server (tests/fixtures/local_test_server.py)
and explicitly labelled as engineering validation fixtures — not client acceptance runs.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from tests.fixtures.local_test_server import LocalFixtureServer

from consentwatch.browser.manager import BrowserSessionManager
from consentwatch.cmp.registry import CMPRegistry
from consentwatch.cmp.verifier import ConsentVerificationEngine
from consentwatch.config.settings import AuditSettings
from consentwatch.consent_mode.observer import ConsentModeObserver
from consentwatch.evidence.manager import EvidenceManager
from consentwatch.models import (
    ConsentSignalState,
    InconclusiveReason,
    ResultStatus,
    ScenarioType,
    UKVerificationStatus,
    VerificationStatus,
    WebsiteInput,
)
from consentwatch.scenarios.runner import ScenarioRunner
from consentwatch.security.network_policy import NetworkSecurityPolicy
from consentwatch.trackers.detector import TrackerDetector

pytestmark = [pytest.mark.integration, pytest.mark.asyncio]


@pytest.fixture(scope="module")
def fixture_server() -> Iterator[LocalFixtureServer]:
    with LocalFixtureServer() as srv:
        yield srv


def _make_settings(output_dir: Path) -> AuditSettings:
    return AuditSettings(
        output_dir=output_dir,
        headless=True,
        allow_private_targets=True,
        skip_uk_preflight=True,
        banner_wait_ms=3500,
        before_observation_s=0.6,
        post_consent_observation_s=0.6,
        interaction_timeout_ms=5000,
        navigation_timeout_ms=15000,
    )


def _site(base_url: str, path: str, wid: str) -> WebsiteInput:
    full = f"{base_url}{path}"
    return WebsiteInput(
        website_id=wid,
        original_url=full,
        normalised_url=full,
        registrable_domain="127.0.0.1",
        row_number=2,
    )


async def _run_three(
    tmp_path: Path,
    base_url: str,
    path: str,
    wid: str,
) -> dict[ScenarioType, object]:
    settings = _make_settings(tmp_path)
    policy = NetworkSecurityPolicy(allow_private_targets=True)
    ev_mgr = EvidenceManager(tmp_path, f"run_{wid}")
    async with BrowserSessionManager(settings, policy) as mgr:
        runner = ScenarioRunner(
            settings=settings,
            browser_manager=mgr,
            cmp_registry=CMPRegistry(),
            tracker_detector=TrackerDetector(),
            consent_mode_observer=ConsentModeObserver(),
            verification_engine=ConsentVerificationEngine(),
        )
        out = {}
        for sc in (ScenarioType.BEFORE, ScenarioType.REJECT, ScenarioType.ACCEPT):
            out[sc] = await runner.execute_scenario(
                run_id=f"run_{wid}",
                website=_site(base_url, path, wid),
                scenario=sc,
                evidence_manager=ev_mgr,
                uk_status=UKVerificationStatus.UK_LOCATION_UNVERIFIED,
            )
    return out


async def test_cookieyes_three_scenarios_with_consent_mode_and_screenshots(
    fixture_server: LocalFixtureServer, tmp_path: Path
) -> None:
    res = await _run_three(tmp_path, fixture_server.base_url, "/cookieyes", "cky")
    before, reject, accept = (
        res[ScenarioType.BEFORE],
        res[ScenarioType.REJECT],
        res[ScenarioType.ACCEPT],
    )

    # BEFORE
    assert before.result_status == ResultStatus.COMPLETED  # type: ignore[attr-defined]
    assert before.cmp_detection.cmp_name == "CookieYes"  # type: ignore[attr-defined]
    assert before.cmp_detection.banner_observed is True  # type: ignore[attr-defined]
    assert before.consent_mode.default_observed is True  # type: ignore[attr-defined]
    assert before.consent_mode.initial_states["analytics_storage"] == ConsentSignalState.DENIED  # type: ignore[attr-defined]
    assert any(s.evidence_type.value == "COOKIE_BANNER" for s in before.screenshots)  # type: ignore[attr-defined]

    # REJECT
    assert reject.result_status == ResultStatus.COMPLETED  # type: ignore[attr-defined]
    assert reject.verification.status == VerificationStatus.VERIFIED  # type: ignore[attr-defined]
    assert reject.consent_mode.update_observed is True  # type: ignore[attr-defined]
    reject_cookie_names = {c.name for c in reject.cookies if c.snapshot_label == "final"}  # type: ignore[attr-defined]
    assert "_ga" not in reject_cookie_names
    assert "_fbp" not in reject_cookie_names
    # Values must be redacted by default
    assert all("[REDACTED:" in c.value_redacted for c in reject.cookies if c.value_length > 0)  # type: ignore[attr-defined]

    # ACCEPT
    assert accept.result_status == ResultStatus.COMPLETED  # type: ignore[attr-defined]
    assert accept.verification.status == VerificationStatus.VERIFIED  # type: ignore[attr-defined]
    assert (
        accept.consent_mode.post_interaction_states["analytics_storage"]
        == ConsentSignalState.GRANTED
    )  # type: ignore[attr-defined]
    accept_techs = {d.technology_name for d in accept.tracker_detections}  # type: ignore[attr-defined]
    assert {"Google Analytics 4", "Meta Pixel", "Microsoft Clarity", "Hotjar"}.issubset(
        accept_techs
    )


async def test_cookiebot_preference_panel_workflow(
    fixture_server: LocalFixtureServer, tmp_path: Path
) -> None:
    res = await _run_three(tmp_path, fixture_server.base_url, "/cookiebot", "cb")
    reject = res[ScenarioType.REJECT]
    accept = res[ScenarioType.ACCEPT]

    assert reject.cmp_detection.cmp_name == "Cookiebot"  # type: ignore[attr-defined]
    assert reject.interaction.used_preference_panel is True  # type: ignore[attr-defined]
    assert reject.verification.status == VerificationStatus.VERIFIED  # type: ignore[attr-defined]
    assert reject.result_status == ResultStatus.COMPLETED  # type: ignore[attr-defined]
    assert "_ga" not in {c.name for c in reject.cookies if c.snapshot_label == "final"}  # type: ignore[attr-defined]

    assert accept.verification.status == VerificationStatus.VERIFIED  # type: ignore[attr-defined]
    assert "_ga" in {c.name for c in accept.cookies if c.snapshot_label == "final"}  # type: ignore[attr-defined]


async def test_onetrust_preference_center_preserves_essential(
    fixture_server: LocalFixtureServer, tmp_path: Path
) -> None:
    res = await _run_three(tmp_path, fixture_server.base_url, "/onetrust", "ot")
    reject = res[ScenarioType.REJECT]
    accept = res[ScenarioType.ACCEPT]

    assert reject.cmp_detection.cmp_name == "OneTrust"  # type: ignore[attr-defined]
    assert reject.interaction.used_preference_panel is True  # type: ignore[attr-defined]
    assert reject.verification.status == VerificationStatus.VERIFIED  # type: ignore[attr-defined]
    assert any("C0001" in ev for ev in reject.verification.observed_evidence)  # type: ignore[attr-defined]

    assert accept.verification.status == VerificationStatus.VERIFIED  # type: ignore[attr-defined]
    assert any(d.technology_name == "Google Ads" for d in accept.tracker_detections)  # type: ignore[attr-defined]


async def test_complianz_reject_and_accept(
    fixture_server: LocalFixtureServer, tmp_path: Path
) -> None:
    res = await _run_three(tmp_path, fixture_server.base_url, "/complianz", "cmplz")
    assert res[ScenarioType.REJECT].cmp_detection.cmp_name == "Complianz"  # type: ignore[attr-defined]
    assert res[ScenarioType.REJECT].verification.status == VerificationStatus.VERIFIED  # type: ignore[attr-defined]
    assert res[ScenarioType.ACCEPT].verification.status == VerificationStatus.VERIFIED  # type: ignore[attr-defined]
    assert any(
        d.technology_name == "Microsoft Clarity"
        for d in res[ScenarioType.ACCEPT].tracker_detections
    )  # type: ignore[attr-defined]


async def test_delayed_iframe_shadow_and_generic_preference_banners(
    fixture_server: LocalFixtureServer, tmp_path: Path
) -> None:
    for path, wid in (
        ("/delayed-banner", "delayed"),
        ("/iframe-banner", "iframe"),
        ("/shadow-banner", "shadow"),
        ("/preference-panel-only", "prefpanel"),
    ):
        res = await _run_three(tmp_path, fixture_server.base_url, path, wid)
        before = res[ScenarioType.BEFORE]
        reject = res[ScenarioType.REJECT]
        accept = res[ScenarioType.ACCEPT]

        assert before.cmp_detection.cmp_name == "UNKNOWN", f"{wid} should report UNKNOWN CMP"  # type: ignore[attr-defined]
        assert before.cmp_detection.banner_observed is True, f"{wid} banner should be observed"  # type: ignore[attr-defined]
        assert reject.result_status == ResultStatus.COMPLETED, (
            f"{wid} REJECT failed: {reject.error_message}"
        )  # type: ignore[attr-defined]
        assert reject.verification.status == VerificationStatus.VERIFIED  # type: ignore[attr-defined]
        assert accept.result_status == ResultStatus.COMPLETED, (
            f"{wid} ACCEPT failed: {accept.error_message}"
        )  # type: ignore[attr-defined]
        if wid == "iframe":
            assert before.cmp_detection.in_iframe is True  # type: ignore[attr-defined]
        if wid == "shadow":
            assert before.cmp_detection.in_shadow_dom is True  # type: ignore[attr-defined]
        if wid == "prefpanel":
            assert reject.interaction.used_preference_panel is True  # type: ignore[attr-defined]


async def test_close_only_unverifiable_contradictory_missing_captcha_and_403(
    fixture_server: LocalFixtureServer, tmp_path: Path
) -> None:
    # Close-only banner: must NEVER treat X button as Reject
    close_res = await _run_three(
        tmp_path, fixture_server.base_url, "/close-only-banner", "closeonly"
    )
    assert close_res[ScenarioType.REJECT].result_status == ResultStatus.INCONCLUSIVE  # type: ignore[attr-defined]
    assert (
        close_res[ScenarioType.REJECT].inconclusive_reason
        == InconclusiveReason.REJECT_OPTION_NOT_FOUND
    )  # type: ignore[attr-defined]

    # Unverifiable banner: hides on click without persisting state -> UNVERIFIED / CONSENT_NOT_VERIFIED
    unv_res = await _run_three(tmp_path, fixture_server.base_url, "/unverifiable-banner", "unver")
    assert unv_res[ScenarioType.REJECT].result_status == ResultStatus.INCONCLUSIVE  # type: ignore[attr-defined]
    assert unv_res[ScenarioType.REJECT].verification.status == VerificationStatus.UNVERIFIED  # type: ignore[attr-defined]
    assert (
        unv_res[ScenarioType.REJECT].inconclusive_reason == InconclusiveReason.CONSENT_NOT_VERIFIED
    )  # type: ignore[attr-defined]

    # Contradictory banner: Reject sets granted flags -> CONTRADICTORY / CONSENT_CONTRADICTORY
    con_res = await _run_three(tmp_path, fixture_server.base_url, "/contradictory-banner", "contra")
    assert con_res[ScenarioType.REJECT].result_status == ResultStatus.INCONCLUSIVE  # type: ignore[attr-defined]
    assert con_res[ScenarioType.REJECT].verification.status == VerificationStatus.CONTRADICTORY  # type: ignore[attr-defined]
    assert (
        con_res[ScenarioType.REJECT].inconclusive_reason == InconclusiveReason.CONSENT_CONTRADICTORY
    )  # type: ignore[attr-defined]

    # No banner: INCONCLUSIVE / NO_BANNER_OBSERVED while preserving baseline cookies
    nob_res = await _run_three(tmp_path, fixture_server.base_url, "/no-banner", "noban")
    assert nob_res[ScenarioType.BEFORE].result_status == ResultStatus.INCONCLUSIVE  # type: ignore[attr-defined]
    assert nob_res[ScenarioType.BEFORE].inconclusive_reason == InconclusiveReason.NO_BANNER_OBSERVED  # type: ignore[attr-defined]
    assert any(c.name == "plain_site_cookie" for c in nob_res[ScenarioType.BEFORE].cookies)  # type: ignore[attr-defined]

    # CAPTCHA page: stops immediately without bypass -> CAPTCHA_DETECTED
    cap_res = await _run_three(tmp_path, fixture_server.base_url, "/captcha-page", "captcha")
    assert cap_res[ScenarioType.BEFORE].result_status == ResultStatus.INCONCLUSIVE  # type: ignore[attr-defined]
    assert cap_res[ScenarioType.BEFORE].inconclusive_reason == InconclusiveReason.CAPTCHA_DETECTED  # type: ignore[attr-defined]

    # 403 Forbidden: stops immediately -> ACCESS_RESTRICTED
    forb_res = await _run_three(tmp_path, fixture_server.base_url, "/forbidden-page", "forb")
    assert forb_res[ScenarioType.BEFORE].result_status == ResultStatus.INCONCLUSIVE  # type: ignore[attr-defined]
    assert forb_res[ScenarioType.BEFORE].inconclusive_reason == InconclusiveReason.ACCESS_RESTRICTED  # type: ignore[attr-defined]


async def test_independent_browser_contexts_have_zero_state_leakage(
    fixture_server: LocalFixtureServer, tmp_path: Path
) -> None:
    res = await _run_three(tmp_path, fixture_server.base_url, "/isolation-check", "iso")
    for sc in (ScenarioType.BEFORE, ScenarioType.REJECT, ScenarioType.ACCEPT):
        cookie_names = {c.name for c in res[sc].cookies}  # type: ignore[attr-defined]
        assert "LEAK_DETECTED" not in cookie_names, f"State leaked into {sc.value} scenario!"


async def test_network_request_phase_separation_and_redirect_ssrf_guard(
    fixture_server: LocalFixtureServer, tmp_path: Path
) -> None:
    # 1. Verify BEFORE_CONSENT, DURING_CONSENT, and AFTER_CONSENT phase separation on CookieYes fixture
    settings_phase = AuditSettings(
        output_dir=tmp_path / "phase_run",
        headless=True,
        allow_private_targets=True,
        skip_uk_preflight=True,
        banner_wait_ms=2500,
        before_observation_s=0.6,
        post_consent_observation_s=1.2,
    )
    ev_phase = EvidenceManager(tmp_path / "phase_run", "run_phases")
    async with BrowserSessionManager(settings_phase, NetworkSecurityPolicy(True)) as mgr:
        runner = ScenarioRunner(
            settings=settings_phase,
            browser_manager=mgr,
            cmp_registry=CMPRegistry(),
            tracker_detector=TrackerDetector(),
            consent_mode_observer=ConsentModeObserver(),
            verification_engine=ConsentVerificationEngine(),
        )
        accept_res = await runner.execute_scenario(
            run_id="run_phases",
            website=_site(fixture_server.base_url, "/cookieyes", "phases"),
            scenario=ScenarioType.ACCEPT,
            evidence_manager=ev_phase,
            uk_status=UKVerificationStatus.UK_LOCATION_UNVERIFIED,
        )
    accept_reqs = accept_res.network_requests
    before_ga = [
        r
        for r in accept_reqs
        if "/mock-ga/g/collect" in r.path and r.phase.value == "BEFORE_CONSENT"
    ]
    during_ga = [
        r
        for r in accept_reqs
        if "/mock-ga/g/collect" in r.path and r.phase.value == "DURING_CONSENT"
    ]
    after_ga = [
        r
        for r in accept_reqs
        if "/mock-ga/g/collect" in r.path and r.phase.value == "AFTER_CONSENT"
    ]
    assert len(before_ga) >= 1, "Expected initial /mock-ga/g/collect in BEFORE_CONSENT phase"
    assert len(during_ga) >= 1, (
        "Expected immediate click-triggered /mock-ga/g/collect in DURING_CONSENT phase"
    )
    assert len(after_ga) >= 1, "Expected post-accept /mock-ga/g/collect in AFTER_CONSENT phase"
    assert any(r.consent_params_observed.get("gcs") == "G100" for r in before_ga)
    assert any(r.consent_params_observed.get("gcs") == "G111" for r in after_ga)

    # 2. Verify Playwright route guard blocks navigation to private IP when allow_private_targets=False
    strict_settings = AuditSettings(
        output_dir=tmp_path / "strict",
        headless=True,
        allow_private_targets=False,
        skip_uk_preflight=True,
        navigation_timeout_ms=8000,
    )
    strict_policy = NetworkSecurityPolicy(allow_private_targets=False, resolve_dns=False)
    ev_mgr = EvidenceManager(tmp_path / "strict", "run_ssrf")
    async with BrowserSessionManager(strict_settings, strict_policy) as mgr:
        runner = ScenarioRunner(
            settings=strict_settings,
            browser_manager=mgr,
            cmp_registry=CMPRegistry(),
            tracker_detector=TrackerDetector(),
            consent_mode_observer=ConsentModeObserver(),
            verification_engine=ConsentVerificationEngine(),
        )
        blocked_res = await runner.execute_scenario(
            run_id="run_ssrf",
            website=_site(fixture_server.base_url, "/cookieyes", "blocked_local"),
            scenario=ScenarioType.BEFORE,
            evidence_manager=ev_mgr,
            uk_status=UKVerificationStatus.UK_LOCATION_UNVERIFIED,
        )
        assert blocked_res.result_status == ResultStatus.FAILED
        assert blocked_res.inconclusive_reason == InconclusiveReason.NETWORK_POLICY_BLOCKED
