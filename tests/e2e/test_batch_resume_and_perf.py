"""Controlled end-to-end batch, resume, retry, strict-UK, CLI, and performance tests."""

from __future__ import annotations

import csv
import json
import time
from collections.abc import Iterator
from pathlib import Path

import psutil
import pytest
from tests.fixtures.local_test_server import LocalFixtureServer
from typer.testing import CliRunner

from consentwatch.cli import app
from consentwatch.config.settings import AuditSettings
from consentwatch.models import ResultStatus
from consentwatch.scenarios.batch import BatchAuditOrchestrator, StrictUKVerificationError
from consentwatch.storage.repository import AuditRepository

pytestmark = [pytest.mark.e2e]


@pytest.fixture(scope="module")
def fixture_server() -> Iterator[LocalFixtureServer]:
    with LocalFixtureServer() as srv:
        yield srv


async def test_batch_audit_resume_retry_and_benchmark(
    fixture_server: LocalFixtureServer, tmp_path: Path
) -> None:
    base = fixture_server.base_url
    csv_path = tmp_path / "batch_fixtures.csv"
    csv_path.write_text(
        "website_id,url,notes\n"
        f"fx_cookieyes,{base}/cookieyes,CookieYes\n"
        f"fx_cookiebot,{base}/cookiebot,Cookiebot\n"
        f"fx_onetrust,{base}/onetrust,OneTrust\n"
        f"fx_complianz,{base}/complianz,Complianz\n"
        f"fx_nobanner,{base}/no-banner,No banner\n"
        f"fx_unverifiable,{base}/unverifiable-banner,Unverifiable\n"
        "fx_bad_row,javascript:alert(1),Invalid scheme must not crash batch\n",
        encoding="utf-8",
    )

    out_dir = tmp_path / "output"
    settings = AuditSettings(
        output_dir=out_dir,
        concurrency=2,
        per_domain_delay_s=0.1,
        headless=True,
        allow_private_targets=True,
        skip_uk_preflight=True,
        banner_wait_ms=2500,
        before_observation_s=0.5,
        post_consent_observation_s=0.5,
        interaction_timeout_ms=5000,
    )
    repo = AuditRepository(out_dir / "consentwatch.db")
    try:
        proc = psutil.Process()
        rss_before_mb = proc.memory_info().rss / (1024 * 1024)
        t0 = time.monotonic()

        orch = BatchAuditOrchestrator(settings=settings, repo=repo)
        run_rec = await orch.start_new_run(csv_path=csv_path, run_id="run_e2e_bench")

        elapsed_s = time.monotonic() - t0
        rss_after_mb = proc.memory_info().rss / (1024 * 1024)

        assert run_rec.status == ResultStatus.COMPLETED
        assert run_rec.total_websites == 6
        assert run_rec.invalid_rows_count == 1
        assert run_rec.completed_scenarios + run_rec.inconclusive_scenarios == 18
        assert run_rec.failed_scenarios == 0

        # Verify all 6 CSV deliverables + manifest + real PNG screenshots exist
        run_dir = out_dir / "run_e2e_bench"
        for fname in (
            "summary.csv",
            "cookies.csv",
            "network_requests.csv",
            "tracker_detections.csv",
            "consent_signals.csv",
            "comparison.csv",
            "manifest.json",
        ):
            assert (run_dir / fname).exists(), f"Missing deliverable {fname}"

        with (run_dir / "comparison.csv").open(encoding="utf-8") as fh:
            comp_rows = list(csv.DictReader(fh))
        assert len(comp_rows) == 6
        assert any(
            r["website_id"] == "fx_cookieyes" and r["cmp_name"] == "CookieYes" for r in comp_rows
        )

        manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
        assert manifest["total_valid_websites"] == 6
        assert manifest["invalid_rows_count"] == 1
        pngs = list((run_dir / "websites").rglob("*.png"))
        assert len(pngs) >= 12

        # --- Test RESUME behaviour ---
        # Delete ACCEPT scenario for fx_complianz to simulate an interrupted batch
        with repo._lock:  # noqa: SLF001
            repo._conn.execute(  # noqa: SLF001
                "DELETE FROM scenario_results WHERE run_id = ? AND website_id = ? AND scenario = ?",
                ("run_e2e_bench", "fx_complianz", "ACCEPT"),
            )
            repo._conn.commit()  # noqa: SLF001

        resumed_events: list[dict[str, object]] = []
        orch_resume = BatchAuditOrchestrator(
            settings=settings, repo=repo, on_event=resumed_events.append
        )
        resumed = await orch_resume.resume_run(run_id="run_e2e_bench")
        assert resumed.status == ResultStatus.COMPLETED
        executed_scenarios = [
            (e.get("website_id"), e.get("scenario"))
            for e in resumed_events
            if e.get("type") == "scenario_completed"
        ]
        # ONLY the missing scenario should have executed on resume
        assert executed_scenarios == [("fx_complianz", "ACCEPT")]

        # --- Test RETRY failed-only behaviour ---
        with repo._lock:  # noqa: SLF001
            repo._conn.execute(  # noqa: SLF001
                "UPDATE scenario_results SET result_status = 'FAILED', inconclusive_reason = 'NAVIGATION_TIMEOUT' "
                "WHERE run_id = ? AND website_id = ? AND scenario = ?",
                ("run_e2e_bench", "fx_onetrust", "REJECT"),
            )
            repo._conn.commit()  # noqa: SLF001

        retry_events: list[dict[str, object]] = []
        orch_retry = BatchAuditOrchestrator(
            settings=settings, repo=repo, on_event=retry_events.append
        )
        retried = await orch_retry.retry_run(run_id="run_e2e_bench", include_inconclusive=False)
        assert retried.failed_scenarios == 0
        retried_pairs = [
            (e.get("website_id"), e.get("scenario"))
            for e in retry_events
            if e.get("type") == "scenario_completed"
        ]
        assert retried_pairs == [("fx_onetrust", "REJECT")]

        # Record real measured performance telemetry
        sec_per_site = elapsed_s / 6.0
        sec_per_scenario = elapsed_s / 18.0
        print(
            f"\n[PERF_MEASURED] 6 sites (18 isolated scenarios, concurrency=2): "
            f"total={elapsed_s:.2f}s | {sec_per_site:.2f}s/site | {sec_per_scenario:.2f}s/scenario | "
            f"RSS before={rss_before_mb:.1f}MB after={rss_after_mb:.1f}MB"
        )
    finally:
        repo.close()


async def test_strict_uk_mode_blocks_when_uk_unverified(
    fixture_server: LocalFixtureServer, tmp_path: Path
) -> None:
    csv_path = tmp_path / "one.csv"
    csv_path.write_text(f"url\n{fixture_server.base_url}/cookieyes\n", encoding="utf-8")
    settings = AuditSettings(
        output_dir=tmp_path / "out",
        allow_private_targets=True,
        skip_uk_preflight=True,  # produces UK_LOCATION_UNVERIFIED
        strict_uk=True,
    )
    repo = AuditRepository(tmp_path / "out" / "consentwatch.db")
    try:
        orch = BatchAuditOrchestrator(settings=settings, repo=repo)
        with pytest.raises(StrictUKVerificationError):
            await orch.start_new_run(csv_path=csv_path, run_id="run_strict_block")
    finally:
        repo.close()


def test_cli_end_to_end_audit_and_anonymised_export(
    fixture_server: LocalFixtureServer, tmp_path: Path
) -> None:
    runner = CliRunner()
    csv_path = tmp_path / "cli_sites.csv"
    csv_path.write_text(
        f"website_id,url\ncli_cky,{fixture_server.base_url}/cookieyes\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "cli_out"

    res_audit = runner.invoke(
        app,
        [
            "audit",
            "--input",
            str(csv_path),
            "--output",
            str(out_dir),
            "--run-id",
            "run_cli_test",
            "--skip-uk-check",
            "--before-wait",
            "0.5",
            "--post-wait",
            "0.5",
            "--allow-local-test-targets",
        ],
    )
    assert res_audit.exit_code == 0, res_audit.output
    assert (out_dir / "run_cli_test" / "summary.csv").exists()

    res_export = runner.invoke(
        app,
        [
            "export",
            "--run-id",
            "run_cli_test",
            "--output",
            str(out_dir),
            "--anonymise",
            "--zip",
        ],
    )
    assert res_export.exit_code == 0, res_export.output
    assert (out_dir / "run_cli_test_anonymised" / "summary.csv").exists()
    assert (out_dir / "anonymisation_map_run_cli_test.csv").exists()
    assert (out_dir / "run_cli_test" / "run_cli_test_evidence.zip").exists()
