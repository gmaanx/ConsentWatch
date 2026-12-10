"""Batch processing orchestrator with bounded concurrency, rate limiting, resume, and retry."""

from __future__ import annotations

import asyncio
import logging
import secrets
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from consentwatch.browser.manager import BrowserSessionManager
from consentwatch.browser.uk_verifier import verify_uk_environment
from consentwatch.cmp.registry import CMPRegistry
from consentwatch.cmp.verifier import ConsentVerificationEngine
from consentwatch.config.settings import AuditSettings
from consentwatch.consent_mode.observer import ConsentModeObserver
from consentwatch.evidence.manager import EvidenceManager
from consentwatch.models import (
    AuditRunRecord,
    CSVValidationResult,
    InconclusiveReason,
    ResultStatus,
    ScenarioAuditResult,
    ScenarioType,
    UKVerificationStatus,
    WebsiteInput,
    format_utc_iso,
    utc_now,
)
from consentwatch.reporting.exporter import CSVReportExporter
from consentwatch.scenarios.runner import ScenarioRunner
from consentwatch.security.network_policy import NetworkSecurityPolicy
from consentwatch.storage.repository import AuditRepository
from consentwatch.trackers.detector import TrackerDetector
from consentwatch.validation.csv_loader import load_websites_from_csv

logger = logging.getLogger("consentwatch.batch")

ALL_SCENARIOS = (ScenarioType.BEFORE, ScenarioType.REJECT, ScenarioType.ACCEPT)

# Only retry clearly transient network/browser faults; never aggressively retry CAPTCHA or access blocks
RETRYABLE_REASONS = frozenset(
    {
        InconclusiveReason.NAVIGATION_TIMEOUT,
        InconclusiveReason.BROWSER_ERROR,
    }
)

ProgressCallback = Callable[[dict[str, Any]], None]


def generate_run_id() -> str:
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    return f"run_{stamp}_{secrets.token_hex(3)}"


class StrictUKVerificationError(RuntimeError):
    """Raised when strict_uk is enabled and UK exit location cannot be verified."""


class BatchAuditOrchestrator:
    """Coordinates multi-website audits with persistence, resumability, retries, and exports."""

    def __init__(
        self,
        *,
        settings: AuditSettings,
        repo: AuditRepository,
        on_event: ProgressCallback | None = None,
    ) -> None:
        self.settings = settings
        self.repo = repo
        self.on_event = on_event
        self.policy = NetworkSecurityPolicy(
            allow_private_targets=settings.allow_private_targets,
            resolve_dns=not bool(settings.proxy_server),
        )
        self.cmp_registry = CMPRegistry()
        self.tracker_detector = TrackerDetector(
            custom_rules_path=settings.custom_tracker_rules_path
        )
        self.consent_mode_observer = ConsentModeObserver()
        self.verification_engine = ConsentVerificationEngine()
        self.exporter = CSVReportExporter(repo)

    def _emit(self, event_type: str, run_id: str, **payload: Any) -> None:
        event = {
            "type": event_type,
            "run_id": run_id,
            "timestamp": format_utc_iso(utc_now()),
            **payload,
        }
        if self.on_event is not None:
            try:
                self.on_event(event)
            except Exception as exc:  # noqa: BLE001
                logger.debug("Progress callback error: %s", exc)

    def validate_csv(self, csv_path: Path) -> CSVValidationResult:
        return load_websites_from_csv(csv_path, self.policy)

    async def start_new_run(
        self,
        *,
        csv_path: Path,
        run_id: str | None = None,
        cancel_event: asyncio.Event | None = None,
        anonymise_export: bool = False,
    ) -> AuditRunRecord:
        """Validate CSV, run UK preflight check, execute all websites/scenarios, and export CSVs."""
        validation = self.validate_csv(csv_path)
        actual_run_id = run_id or generate_run_id()
        evidence_mgr = EvidenceManager(
            self.settings.output_dir,
            actual_run_id,
            capture_screenshots=self.settings.capture_screenshots,
            hash_evidence=self.settings.hash_evidence,
        )

        uk_check = await verify_uk_environment(self.settings)

        run_rec = AuditRunRecord(
            run_id=actual_run_id,
            status=ResultStatus.RUNNING,
            input_csv_path=str(csv_path),
            output_dir=str(evidence_mgr.run_dir),
            total_websites=len(validation.valid_websites),
            invalid_rows_count=len(validation.invalid_rows),
            duplicate_rows_count=len(validation.duplicate_rows),
            uk_check=uk_check,
            config_snapshot=self.settings.safe_public_snapshot(),
        )
        self.repo.create_run(run_rec)
        self.repo.save_run_websites(
            actual_run_id,
            validation.valid_websites,
            validation.invalid_rows,
        )
        self.repo.append_log(
            actual_run_id,
            "INFO",
            f"Run started: {len(validation.valid_websites)} valid websites, "
            f"{len(validation.invalid_rows)} invalid, {len(validation.duplicate_rows)} duplicates. "
            f"UK check={uk_check.status.value} (country={uk_check.observed_country_code or 'unknown'}).",
        )
        self._emit(
            "run_started",
            actual_run_id,
            total_websites=len(validation.valid_websites),
            total_scenarios=len(validation.valid_websites) * 3,
            uk_status=uk_check.status.value,
            observed_country=uk_check.observed_country_code,
        )

        if self.settings.strict_uk and uk_check.status != UKVerificationStatus.VERIFIED_UK:
            msg = (
                "Strict UK verification mode blocked execution: "
                f"{uk_check.error_detail or uk_check.status.value}"
            )
            self.repo.append_log(actual_run_id, "ERROR", msg)
            self.repo.update_run_status(
                actual_run_id, ResultStatus.FAILED, error_message=msg, completed=True
            )
            self.exporter.export_run(actual_run_id, evidence_mgr.run_dir)
            raise StrictUKVerificationError(msg)

        work_plan = [(site, list(ALL_SCENARIOS)) for site in validation.valid_websites]
        return await self._execute_work_plan(
            run_id=actual_run_id,
            work_plan=work_plan,
            evidence_mgr=evidence_mgr,
            uk_status=uk_check.status,
            cancel_event=cancel_event,
            anonymise_export=anonymise_export,
        )

    async def resume_run(
        self,
        *,
        run_id: str,
        cancel_event: asyncio.Event | None = None,
        anonymise_export: bool = False,
    ) -> AuditRunRecord:
        """Resume an interrupted or partially completed run from SQLite state."""
        existing = self.repo.get_run(run_id)
        if existing is None:
            raise ValueError(f"Run '{run_id}' does not exist in database.")

        uk_check = await verify_uk_environment(self.settings)
        self.repo.update_run_uk_check(run_id, uk_check)
        if self.settings.strict_uk and uk_check.status != UKVerificationStatus.VERIFIED_UK:
            msg = (
                "Strict UK verification mode blocked resume: "
                f"{uk_check.error_detail or uk_check.status.value}"
            )
            self.repo.append_log(run_id, "ERROR", msg)
            raise StrictUKVerificationError(msg)

        websites = self.repo.get_run_websites(run_id, valid_only=True)
        completed_map = self.repo.get_completed_scenarios_map(run_id)

        work_plan: list[tuple[WebsiteInput, list[ScenarioType]]] = []
        for site in websites:
            done = completed_map.get(site.website_id, set())
            remaining = [sc for sc in ALL_SCENARIOS if sc not in done]
            if remaining:
                work_plan.append((site, remaining))

        evidence_mgr = EvidenceManager(
            self.settings.output_dir,
            run_id,
            capture_screenshots=self.settings.capture_screenshots,
            hash_evidence=self.settings.hash_evidence,
        )
        self.repo.update_run_status(run_id, ResultStatus.RUNNING)
        self.repo.append_log(
            run_id,
            "INFO",
            f"Resuming run: {len(work_plan)} websites have remaining scenarios.",
        )
        self._emit("run_resumed", run_id, remaining_websites=len(work_plan))
        return await self._execute_work_plan(
            run_id=run_id,
            work_plan=work_plan,
            evidence_mgr=evidence_mgr,
            uk_status=uk_check.status,
            cancel_event=cancel_event,
            anonymise_export=anonymise_export,
        )

    async def retry_run(
        self,
        *,
        run_id: str,
        include_inconclusive: bool = False,
        website_ids: list[str] | None = None,
        cancel_event: asyncio.Event | None = None,
        anonymise_export: bool = False,
    ) -> AuditRunRecord:
        """Retry failed (and optionally inconclusive) scenarios for an existing run."""
        existing = self.repo.get_run(run_id)
        if existing is None:
            raise ValueError(f"Run '{run_id}' does not exist in database.")

        uk_check = await verify_uk_environment(self.settings)
        self.repo.update_run_uk_check(run_id, uk_check)
        if self.settings.strict_uk and uk_check.status != UKVerificationStatus.VERIFIED_UK:
            msg = (
                "Strict UK verification mode blocked retry: "
                f"{uk_check.error_detail or uk_check.status.value}"
            )
            self.repo.append_log(run_id, "ERROR", msg)
            raise StrictUKVerificationError(msg)

        work_plan = self.repo.get_retry_candidates(
            run_id,
            include_inconclusive=include_inconclusive,
            website_ids=website_ids,
        )
        evidence_mgr = EvidenceManager(
            self.settings.output_dir,
            run_id,
            capture_screenshots=self.settings.capture_screenshots,
            hash_evidence=self.settings.hash_evidence,
        )
        self.repo.update_run_status(run_id, ResultStatus.RUNNING)
        self.repo.append_log(
            run_id,
            "INFO",
            f"Retrying {len(work_plan)} websites (include_inconclusive={include_inconclusive}).",
        )
        self._emit("run_retry_started", run_id, retry_websites=len(work_plan))
        return await self._execute_work_plan(
            run_id=run_id,
            work_plan=work_plan,
            evidence_mgr=evidence_mgr,
            uk_status=uk_check.status,
            cancel_event=cancel_event,
            anonymise_export=anonymise_export,
        )

    async def _execute_work_plan(
        self,
        *,
        run_id: str,
        work_plan: list[tuple[WebsiteInput, list[ScenarioType]]],
        evidence_mgr: EvidenceManager,
        uk_status: UKVerificationStatus,
        cancel_event: asyncio.Event | None,
        anonymise_export: bool,
    ) -> AuditRunRecord:
        sem = asyncio.Semaphore(self.settings.concurrency)
        domain_locks: dict[str, asyncio.Lock] = {}
        domain_last_ts: dict[str, float] = {}
        cancelled = False

        async with BrowserSessionManager(self.settings, self.policy) as browser_mgr:
            runner = ScenarioRunner(
                settings=self.settings,
                browser_manager=browser_mgr,
                cmp_registry=self.cmp_registry,
                tracker_detector=self.tracker_detector,
                consent_mode_observer=self.consent_mode_observer,
                verification_engine=self.verification_engine,
            )

            async def _audit_website(site: WebsiteInput, scenarios: list[ScenarioType]) -> None:
                nonlocal cancelled
                async with sem:
                    if cancel_event is not None and cancel_event.is_set():
                        cancelled = True
                        return

                    dom_lock = domain_locks.setdefault(site.registrable_domain, asyncio.Lock())
                    self._emit(
                        "website_started",
                        run_id,
                        website_id=site.website_id,
                        url=site.normalised_url,
                        scenarios=[s.value for s in scenarios],
                    )
                    self.repo.append_log(
                        run_id,
                        "INFO",
                        f"Starting audit for {site.normalised_url} ({len(scenarios)} scenarios)",
                        website_id=site.website_id,
                    )

                    for sc in scenarios:
                        if cancel_event is not None and cancel_event.is_set():
                            cancelled = True
                            return

                        # Per-domain rate limiting between scenario contexts
                        async with dom_lock:
                            loop_now = asyncio.get_running_loop().time()
                            last_ts = domain_last_ts.get(site.registrable_domain, 0.0)
                            wait_needed = self.settings.per_domain_delay_s - (loop_now - last_ts)
                            if last_ts > 0 and wait_needed > 0:
                                await asyncio.sleep(wait_needed)
                            domain_last_ts[site.registrable_domain] = (
                                asyncio.get_running_loop().time()
                            )

                        self._emit(
                            "scenario_started",
                            run_id,
                            website_id=site.website_id,
                            scenario=sc.value,
                        )
                        sc_result = await self._run_scenario_with_retry(
                            runner=runner,
                            run_id=run_id,
                            site=site,
                            scenario=sc,
                            evidence_mgr=evidence_mgr,
                            uk_status=uk_status,
                            cancel_event=cancel_event,
                        )
                        self.repo.save_scenario_result(sc_result)
                        self.repo.append_log(
                            run_id,
                            "INFO"
                            if sc_result.result_status == ResultStatus.COMPLETED
                            else "WARNING",
                            f"{sc.value} -> {sc_result.result_status.value}"
                            + (
                                f" ({sc_result.inconclusive_reason.value})"
                                if sc_result.inconclusive_reason
                                else ""
                            )
                            + f" | CMP={sc_result.cmp_detection.cmp_name} | "
                            f"cookies={len({c.name for c in sc_result.cookies})} | "
                            f"duration={sc_result.duration_seconds:.2f}s",
                            website_id=site.website_id,
                            scenario=sc,
                        )
                        self._emit(
                            "scenario_completed",
                            run_id,
                            website_id=site.website_id,
                            scenario=sc.value,
                            status=sc_result.result_status.value,
                            inconclusive_reason=(
                                sc_result.inconclusive_reason.value
                                if sc_result.inconclusive_reason
                                else None
                            ),
                            cmp_name=sc_result.cmp_detection.cmp_name,
                            duration_seconds=sc_result.duration_seconds,
                        )

                    self._emit(
                        "website_completed",
                        run_id,
                        website_id=site.website_id,
                    )

            tasks = [asyncio.create_task(_audit_website(site, scs)) for site, scs in work_plan]
            try:
                await asyncio.gather(*tasks)
            except asyncio.CancelledError:
                cancelled = True
                for t in tasks:
                    t.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)

        final_status = (
            ResultStatus.CANCELLED
            if cancelled or (cancel_event is not None and cancel_event.is_set())
            else ResultStatus.COMPLETED
        )
        self.repo.update_run_status(
            run_id,
            final_status,
            completed=(final_status == ResultStatus.COMPLETED),
        )

        # Always export up-to-date CSV reports & manifest.json
        salt = (
            self.settings.anonymisation_salt.get_secret_value()
            if self.settings.anonymisation_salt
            else None
        )
        self.exporter.export_run(
            run_id,
            evidence_mgr.run_dir,
            anonymise=anonymise_export,
            anonymisation_salt=salt,
        )

        final_run = self.repo.get_run(run_id)
        assert final_run is not None
        self.repo.append_log(
            run_id,
            "INFO",
            f"Run finished with status={final_run.status.value} "
            f"(completed={final_run.completed_scenarios}, "
            f"inconclusive={final_run.inconclusive_scenarios}, "
            f"failed={final_run.failed_scenarios}).",
        )
        self._emit(
            "run_completed",
            run_id,
            status=final_run.status.value,
            completed_scenarios=final_run.completed_scenarios,
            inconclusive_scenarios=final_run.inconclusive_scenarios,
            failed_scenarios=final_run.failed_scenarios,
        )
        return final_run

    async def _run_scenario_with_retry(
        self,
        *,
        runner: ScenarioRunner,
        run_id: str,
        site: WebsiteInput,
        scenario: ScenarioType,
        evidence_mgr: EvidenceManager,
        uk_status: UKVerificationStatus,
        cancel_event: asyncio.Event | None,
    ) -> ScenarioAuditResult:
        attempt = 0
        while True:
            result = await runner.execute_scenario(
                run_id=run_id,
                website=site,
                scenario=scenario,
                evidence_manager=evidence_mgr,
                uk_status=uk_status,
                retry_count=attempt,
            )
            should_retry = (
                result.result_status == ResultStatus.FAILED
                and result.inconclusive_reason in RETRYABLE_REASONS
                and attempt < self.settings.max_transient_retries
                and not (cancel_event is not None and cancel_event.is_set())
            )
            if not should_retry:
                return result

            attempt += 1
            backoff = self.settings.retry_backoff_base_s * (2 ** (attempt - 1))
            self.repo.append_log(
                run_id,
                "WARNING",
                f"Transient failure ({result.inconclusive_reason}) on {site.website_id}/{scenario.value}; "
                f"retrying attempt {attempt}/{self.settings.max_transient_retries} after {backoff:.1f}s.",
                website_id=site.website_id,
                scenario=scenario,
            )
            await asyncio.sleep(backoff)
