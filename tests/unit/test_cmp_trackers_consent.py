"""Unit tests for CMP parsers, tracker rules, Consent Mode decoding, verification, UK check, and CSV export."""

from __future__ import annotations

import csv
import json
from pathlib import Path

import httpx
import pytest

from consentwatch.browser.network import CapturedRawRequest
from consentwatch.browser.uk_verifier import verify_uk_environment
from consentwatch.cmp.base import AdapterVerificationEvidence
from consentwatch.cmp.cookiebot import parse_cookiebot_cookie
from consentwatch.cmp.cookieyes import parse_cookieyes_cookie
from consentwatch.cmp.onetrust import parse_onetrust_groups
from consentwatch.cmp.verifier import ConsentVerificationEngine
from consentwatch.config.settings import AuditSettings
from consentwatch.consent_mode.observer import (
    ConsentModeObserver,
    decode_gcd_param,
    decode_gcs_param,
)
from consentwatch.models import (
    AuditRunRecord,
    CMPDetectionResult,
    CMPInteractionResult,
    ConfidenceLevel,
    ConsentModeSummary,
    ConsentSignalState,
    CookieRecord,
    InconclusiveReason,
    NetworkRequestRecord,
    ObservationCategory,
    RequestPhase,
    ResultStatus,
    ScenarioAuditResult,
    ScenarioType,
    UKVerificationStatus,
    VerificationStatus,
    WebsiteInput,
    utc_now,
)
from consentwatch.reporting.exporter import SUMMARY_COLUMNS, CSVReportExporter
from consentwatch.scenarios.runner import classify_navigation_error
from consentwatch.storage.repository import AuditRepository
from consentwatch.trackers.detector import TrackerDetector

pytestmark = pytest.mark.unit


def test_cmp_cookie_parsers() -> None:
    cky = parse_cookieyes_cookie(
        "consent:no,action:yes,necessary:yes,analytics:no,advertisement:no"
    )
    assert cky["action"] == "yes"
    assert cky["analytics"] == "no"
    assert cky["advertisement"] == "no"

    cb = parse_cookiebot_cookie(
        "{stamp:'abc',necessary:true,preferences:false,statistics:false,marketing:true}"
    )
    assert cb["necessary"] == "true"
    assert cb["statistics"] == "false"
    assert cb["marketing"] == "true"

    ot = parse_onetrust_groups("isGpcEnabled=0&groups=C0001%3A1%2CC0002%3A0%2CC0004%3A1")
    assert ot == {"C0001": 1, "C0002": 0, "C0004": 1}


def test_tracker_detector_distinguishes_script_event_cookie_and_avoids_false_positives() -> None:
    detector = TrackerDetector()
    raw_urls = [
        # GA4 script vs event
        ("https://www.googletagmanager.com/gtag/js?id=G-ABC12345", None),
        (
            "https://region1.google-analytics.com/g/collect?v=2&tid=G-ABC12345&en=page_view&gcs=G100",
            None,
        ),
        # Google Ads
        ("https://www.googleadservices.com/pagead/conversion/987654/", None),
        # Meta Pixel script + event
        ("https://connect.facebook.net/en_US/fbevents.js", None),
        ("https://www.facebook.com/tr/?id=111222&ev=PageView", None),
        # Microsoft Clarity
        ("https://www.clarity.ms/tag/xyz123", None),
        ("https://d.clarity.ms/collect", None),
        # Hotjar
        ("https://static.hotjar.com/c/hotjar-12345.js?sv=6", None),
        # Failed request
        ("https://www.facebook.com/tr/?id=111222&ev=Lead", "net::ERR_BLOCKED_BY_CLIENT"),
        # False-positive traps (must NOT match any tracker)
        ("https://fonts.googleapis.com/css2?family=Inter", None),
        ("https://maps.google.com/maps/api/js", None),
    ]

    entries: list[CapturedRawRequest] = []
    for i, (u, failed) in enumerate(raw_urls):
        from urllib.parse import urlsplit

        p = urlsplit(u)
        rec = NetworkRequestRecord(
            request_id=f"req_{i}",
            run_id="r1",
            website_id="w1",
            scenario=ScenarioType.ACCEPT,
            sanitised_url=u,
            hostname=(p.hostname or "").lower(),
            path=p.path or "/",
            method="GET",
            resource_type="script",
            response_status=None if failed else 200,
            failed_reason=failed,
            phase=RequestPhase.AFTER_CONSENT,
        )
        entries.append(CapturedRawRequest(record=rec, raw_url=u))

    dets = detector.detect_from_network(
        entries, run_id="r1", website_id="w1", scenario=ScenarioType.ACCEPT
    )
    techs = {d.technology_name for d in dets}
    assert {
        "Google Analytics 4",
        "Google Ads",
        "Meta Pixel",
        "Microsoft Clarity",
        "Hotjar",
    }.issubset(techs)

    # Check GA4 distinguishes SCRIPT_LOADED vs EVENT_OBSERVED
    ga4_cats = {d.observation_category for d in dets if d.technology_name == "Google Analytics 4"}
    assert ObservationCategory.SCRIPT_LOADED in ga4_cats
    assert ObservationCategory.EVENT_OBSERVED in ga4_cats

    # Failed Meta request classified as REQUEST_FAILED_OR_BLOCKED
    assert any(
        d.observation_category == ObservationCategory.REQUEST_FAILED_OR_BLOCKED for d in dets
    )

    # False-positive traps remain unmatched
    assert entries[-1].record.tracker_name is None
    assert entries[-2].record.tracker_name is None

    # Test custom client YAML rules extension
    custom_path = Path("examples/custom_tracker_rules.example.yaml")
    custom_det = TrackerDetector(custom_rules_path=custom_path)
    assert any(r.technology == "HubSpot Analytics" for r in custom_det.rules)


def test_consent_mode_decoding_and_contradiction_detection() -> None:
    gcs_states, _ = decode_gcs_param("G101")
    assert gcs_states["ad_storage"] == ConsentSignalState.DENIED
    assert gcs_states["analytics_storage"] == ConsentSignalState.GRANTED

    gcd_states, status, _ = decode_gcd_param("13p3p3p2p5")
    assert status == "INFERRED"
    assert gcd_states["ad_storage"] == ConsentSignalState.DENIED
    assert gcd_states["analytics_storage"] == ConsentSignalState.DENIED

    unk_states, unk_status, _ = decode_gcd_param("opaque-custom-format")
    assert unk_status == "UNSUPPORTED"
    assert unk_states["analytics_storage"] == ConsentSignalState.NOT_OBSERVED

    observer = ConsentModeObserver()
    now_ms = utc_now().timestamp() * 1000
    events = [
        {
            "source": "dataLayer_default",
            "command": "default",
            "ts_ms": now_ms - 3000,
            "payload": {"analytics_storage": "denied", "ad_storage": "denied"},
        },
        {
            "source": "dataLayer_update",
            "command": "update",
            "ts_ms": now_ms + 500,
            "payload": {"analytics_storage": "denied", "ad_storage": "denied"},
        },
    ]
    net_reqs = [
        NetworkRequestRecord(
            request_id="req_1",
            run_id="r1",
            website_id="w1",
            scenario=ScenarioType.REJECT,
            sanitised_url="https://region1.google-analytics.com/g/collect?gcs=G100",
            hostname="region1.google-analytics.com",
            path="/g/collect",
            method="POST",
            resource_type="fetch",
            phase=RequestPhase.AFTER_CONSENT,
            consent_params_observed={"gcs": "G100"},
        )
    ]
    summary = observer.build_summary(
        run_id="r1",
        website_id="w1",
        scenario=ScenarioType.REJECT,
        datalayer_events=events,
        network_requests=net_reqs,
        interaction_timestamp=utc_now(),
    )
    assert summary.observation_status == "OBSERVED"
    assert summary.default_observed is True
    assert summary.update_observed is True
    assert summary.cookieless_ping_note is not None
    assert "NOT a consent violation" in summary.cookieless_ping_note


def test_verification_engine_never_verifies_banner_disappearance_alone() -> None:
    engine = ConsentVerificationEngine()
    click_only = CMPInteractionResult(
        requested_action="REJECT",
        action_performed="direct_reject_button",
        clicked=True,
        banner_hidden_after=True,
    )
    res_unverified = engine.evaluate(
        requested_action="REJECT",
        interaction=click_only,
        adapter_evidence=AdapterVerificationEvidence(),
        cookie_diff=None,
        pre_storage={},
        post_storage={},
        consent_mode=ConsentModeSummary(),
    )
    assert res_unverified.status == VerificationStatus.UNVERIFIED
    assert res_unverified.inconclusive_reason == InconclusiveReason.CONSENT_NOT_VERIFIED

    # Now with authoritative adapter verification
    res_verified = engine.evaluate(
        requested_action="REJECT",
        interaction=click_only,
        adapter_evidence=AdapterVerificationEvidence(
            methods=["cmp_cookie:cookieyes-consent"],
            evidence=["analytics=no, advertisement=no"],
            verified_match=True,
        ),
        cookie_diff=None,
        pre_storage={},
        post_storage={},
        consent_mode=ConsentModeSummary(),
    )
    assert res_verified.status == VerificationStatus.VERIFIED

    # Contradictory adapter state
    res_contra = engine.evaluate(
        requested_action="REJECT",
        interaction=click_only,
        adapter_evidence=AdapterVerificationEvidence(
            methods=["cmp_cookie:cookieyes-consent"],
            contradictions=["analytics=yes after REJECT"],
            verified_match=False,
        ),
        cookie_diff=None,
        pre_storage={},
        post_storage={},
        consent_mode=ConsentModeSummary(),
    )
    assert res_contra.status == VerificationStatus.CONTRADICTORY
    assert res_contra.inconclusive_reason == InconclusiveReason.CONSENT_CONTRADICTORY


@pytest.mark.asyncio
async def test_uk_verifier_statuses_with_mock_transport() -> None:
    def _gb_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "success": True,
                "ip": "81.2.69.142",
                "country_code": "GB",
                "country": "United Kingdom",
                "region": "England",
                "city": "London",
            },
        )

    settings = AuditSettings(skip_uk_preflight=False)
    gb_res = await verify_uk_environment(settings, transport=httpx.MockTransport(_gb_handler))
    assert gb_res.status == UKVerificationStatus.VERIFIED_UK
    assert gb_res.observed_country_code == "GB"
    assert gb_res.observed_ip_redacted == "81.2.69.xxx"

    def _us_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "success": True,
                "ip": "8.8.8.8",
                "country_code": "US",
                "country": "United States",
            },
        )

    us_res = await verify_uk_environment(settings, transport=httpx.MockTransport(_us_handler))
    assert us_res.status == UKVerificationStatus.UK_LOCATION_UNVERIFIED
    assert us_res.observed_country_code == "US"


def test_csv_exporter_and_anonymised_export(tmp_path: Path) -> None:
    repo = AuditRepository(tmp_path / "test.db")
    try:
        run_id = "run_unit_export"
        site = WebsiteInput(
            website_id="site_uk_client",
            original_url="https://client-site.co.uk/",
            normalised_url="https://client-site.co.uk/",
            registrable_domain="client-site.co.uk",
            row_number=2,
        )
        repo.create_run(
            AuditRunRecord(
                run_id=run_id,
                status=ResultStatus.COMPLETED,
                input_csv_path="sites.csv",
                output_dir=str(tmp_path / run_id),
                total_websites=1,
            )
        )
        repo.save_run_websites(run_id, [site])
        repo.save_scenario_result(
            ScenarioAuditResult(
                run_id=run_id,
                website_id=site.website_id,
                original_url=site.normalised_url,
                final_url=site.normalised_url,
                scenario=ScenarioType.BEFORE,
                cmp_detection=CMPDetectionResult(
                    cmp_name="CookieYes", confidence=ConfidenceLevel.HIGH, banner_observed=True
                ),
                cookies=[
                    CookieRecord(
                        run_id=run_id,
                        website_id=site.website_id,
                        scenario=ScenarioType.BEFORE,
                        snapshot_label="final",
                        name="=evil_cookie",
                        value_redacted="[REDACTED]",
                        value_length=8,
                        domain=".client-site.co.uk",
                        path="/",
                        is_session=True,
                        secure=True,
                        http_only=True,
                    )
                ],
                result_status=ResultStatus.COMPLETED,
                duration_seconds=3.21,
            )
        )

        exporter = CSVReportExporter(repo)
        normal_dir = tmp_path / "export_normal"
        files = exporter.export_run(run_id, normal_dir, anonymise=False)
        assert {
            "summary.csv",
            "cookies.csv",
            "network_requests.csv",
            "tracker_detections.csv",
            "consent_signals.csv",
            "comparison.csv",
            "manifest.json",
        }.issubset(files.keys())

        with (normal_dir / "summary.csv").open(encoding="utf-8") as fh:
            reader = csv.DictReader(fh)
            assert reader.fieldnames == SUMMARY_COLUMNS
            rows = list(reader)
            assert len(rows) == 1
            assert rows[0]["website_id"] == "site_uk_client"

        # Verify formula injection escaping in cookies.csv
        with (normal_dir / "cookies.csv").open(encoding="utf-8") as fh:
            ck_rows = list(csv.DictReader(fh))
            assert ck_rows[0]["cookie_name"] == "'=evil_cookie"

        # Verify anonymised export + separate key mapping
        anon_dir = tmp_path / "export_anon"
        anon_files = exporter.export_run(
            run_id, anon_dir, anonymise=True, anonymisation_salt="test-salt-123"
        )
        assert "anonymisation_map" in anon_files
        assert anon_files["anonymisation_map"].exists()
        assert "client-site.co.uk" not in (anon_dir / "summary.csv").read_text(encoding="utf-8")
        assert "client-site.co.uk" not in (anon_dir / "cookies.csv").read_text(encoding="utf-8")
        manifest = json.loads((anon_dir / "manifest.json").read_text(encoding="utf-8"))
        assert manifest["anonymised_export"] is True
    finally:
        repo.close()


def test_navigation_error_classification() -> None:
    assert (
        classify_navigation_error(RuntimeError("net::ERR_NAME_NOT_RESOLVED"))
        == InconclusiveReason.DNS_ERROR
    )
    assert (
        classify_navigation_error(RuntimeError("net::ERR_CERT_AUTHORITY_INVALID"))
        == InconclusiveReason.TLS_ERROR
    )
    assert (
        classify_navigation_error(RuntimeError("net::ERR_BLOCKED_BY_CLIENT"))
        == InconclusiveReason.NETWORK_POLICY_BLOCKED
    )
    assert (
        classify_navigation_error(RuntimeError("Page.goto: Timeout 30000ms exceeded"))
        == InconclusiveReason.NAVIGATION_TIMEOUT
    )
