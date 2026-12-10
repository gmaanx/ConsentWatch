"""End-to-end tests for the optional local FastAPI research dashboard backend."""

from __future__ import annotations

import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from api.main import create_app
from fastapi.testclient import TestClient
from tests.fixtures.local_test_server import LocalFixtureServer

pytestmark = pytest.mark.e2e


@pytest.fixture(scope="module")
def fixture_server() -> Iterator[LocalFixtureServer]:
    with LocalFixtureServer() as srv:
        yield srv


def test_api_preview_start_detail_reports_exports_and_path_traversal(
    fixture_server: LocalFixtureServer, tmp_path: Path
) -> None:
    app = create_app(output_dir=tmp_path / "api_out")
    csv_bytes = (
        "website_id,url,notes\n"
        f"api_cky,{fixture_server.base_url}/cookieyes,CookieYes API test\n"
        "bad_local,http://127.0.0.1:9999/,Blocked when allow_local=false\n"
    ).encode()

    with TestClient(app) as client:
        # 1. Health & initial empty overview
        r_health = client.get("/api/health")
        assert r_health.status_code == 200
        assert r_health.json()["status"] == "ok"

        r_ov = client.get("/api/overview")
        assert r_ov.status_code == 200
        assert r_ov.json()["stats"]["total_websites"] == 0

        # 2. CSV preview with strict public policy blocks localhost
        r_prev_strict = client.post(
            "/api/audits/preview",
            files={"file": ("sites.csv", csv_bytes, "text/csv")},
            data={"allow_local_test_targets": "false"},
        )
        assert r_prev_strict.status_code == 200
        assert len(r_prev_strict.json()["valid_websites"]) == 0
        assert len(r_prev_strict.json()["invalid_rows"]) == 2

        # 3. Start real audit against controlled local fixture
        single_csv = f"website_id,url\napi_cky,{fixture_server.base_url}/cookieyes\n".encode()
        r_start = client.post(
            "/api/audits/start",
            files={"file": ("sites.csv", single_csv, "text/csv")},
            data={
                "concurrency": "1",
                "before_observation_s": "0.5",
                "post_consent_observation_s": "0.5",
                "banner_wait_ms": "2500",
                "skip_uk_preflight": "true",
                "capture_screenshots": "true",
                "allow_local_test_targets": "true",
            },
        )
        assert r_start.status_code == 200, r_start.text
        run_id = r_start.json()["run_id"]

        # Wait for real Playwright scenarios to finish
        deadline = time.monotonic() + 60.0
        final_detail = None
        while time.monotonic() < deadline:
            r_det = client.get(f"/api/audits/{run_id}")
            assert r_det.status_code == 200
            final_detail = r_det.json()
            if not final_detail["is_active"] and final_detail["run"]["status"] in {
                "COMPLETED",
                "FAILED",
                "CANCELLED",
            }:
                break
            time.sleep(0.5)

        assert final_detail is not None
        assert final_detail["run"]["status"] == "COMPLETED"
        assert final_detail["run"]["completed_scenarios"] == 3

        # 4. Website 3-column detail & real PNG evidence serving
        r_site = client.get(f"/api/audits/{run_id}/websites/api_cky")
        assert r_site.status_code == 200
        site_payload = r_site.json()
        assert site_payload["scenarios"]["BEFORE"]["cmp_detection"]["cmp_name"] == "CookieYes"
        assert site_payload["scenarios"]["REJECT"]["verification"]["status"] == "VERIFIED"
        assert site_payload["scenarios"]["ACCEPT"]["verification"]["status"] == "VERIFIED"

        shots = site_payload["scenarios"]["BEFORE"]["screenshots"]
        assert len(shots) >= 1
        r_png = client.get(shots[0]["url"])
        assert r_png.status_code == 200
        assert r_png.headers["content-type"] == "image/png"
        assert r_png.content.startswith(b"\x89PNG\r\n\x1a\n")

        # 5. Path traversal attempt on evidence endpoint must be blocked
        r_trav = client.get(f"/api/evidence/{run_id}/../../consentwatch.db")
        assert r_trav.status_code in {403, 404}

        # 6. Reports filtering & CSV / ZIP / anonymised ZIP downloads
        r_rep = client.get(f"/api/audits/{run_id}/reports?cmp_name=CookieYes&scenario=ACCEPT")
        assert r_rep.status_code == 200
        assert r_rep.json()["count"] == 1

        for artifact in ("summary.csv", "comparison.csv", "evidence.zip", "anonymised.zip"):
            r_exp = client.get(f"/api/audits/{run_id}/export/{artifact}")
            assert r_exp.status_code == 200, f"Failed downloading {artifact}"
            assert len(r_exp.content) > 20
