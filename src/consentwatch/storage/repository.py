"""SQLite persistence layer for incremental audit storage, resumability, and dashboard queries."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

from consentwatch.models import (
    AuditRunRecord,
    CMPDetectionResult,
    CMPInteractionResult,
    ConsentModeSummary,
    ConsentSignalRecord,
    ConsentVerificationResult,
    CookieDiffSummary,
    CookieRecord,
    InconclusiveReason,
    InvalidRowReport,
    NetworkRequestRecord,
    ResultStatus,
    ScenarioAuditResult,
    ScenarioType,
    ScreenshotEvidence,
    TrackerDetection,
    UKEnvironmentCheck,
    UKVerificationStatus,
    WebsiteInput,
    format_utc_iso,
    utc_now,
)

SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS audit_runs (
    run_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    completed_at TEXT,
    status TEXT NOT NULL,
    input_csv_path TEXT NOT NULL,
    output_dir TEXT NOT NULL,
    total_websites INTEGER NOT NULL DEFAULT 0,
    invalid_rows_count INTEGER NOT NULL DEFAULT 0,
    duplicate_rows_count INTEGER NOT NULL DEFAULT 0,
    uk_check_json TEXT,
    config_snapshot_json TEXT NOT NULL,
    error_message TEXT
);

CREATE TABLE IF NOT EXISTS run_websites (
    run_id TEXT NOT NULL,
    website_id TEXT NOT NULL,
    row_number INTEGER NOT NULL,
    original_url TEXT NOT NULL,
    normalised_url TEXT NOT NULL,
    registrable_domain TEXT NOT NULL,
    provided_id TEXT,
    notes TEXT,
    is_valid INTEGER NOT NULL DEFAULT 1,
    invalid_reason TEXT,
    error_message TEXT,
    PRIMARY KEY (run_id, website_id),
    FOREIGN KEY (run_id) REFERENCES audit_runs(run_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS scenario_results (
    run_id TEXT NOT NULL,
    website_id TEXT NOT NULL,
    scenario TEXT NOT NULL,
    original_url TEXT NOT NULL,
    final_url TEXT,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    duration_seconds REAL NOT NULL DEFAULT 0.0,
    navigation_timestamp TEXT,
    interaction_timestamp TEXT,
    observation_window_seconds REAL NOT NULL DEFAULT 0.0,
    uk_verification_status TEXT NOT NULL,
    browser_version TEXT,
    cmp_name TEXT NOT NULL,
    cmp_confidence TEXT NOT NULL,
    banner_observed INTEGER NOT NULL DEFAULT 0,
    consent_action TEXT,
    verification_status TEXT,
    consent_mode_status TEXT NOT NULL,
    cookie_count INTEGER NOT NULL DEFAULT 0,
    tracking_request_count INTEGER NOT NULL DEFAULT 0,
    detected_technologies_json TEXT NOT NULL,
    primary_screenshot_path TEXT,
    result_status TEXT NOT NULL,
    inconclusive_reason TEXT,
    error_message TEXT,
    retry_count INTEGER NOT NULL DEFAULT 0,
    cmp_detection_json TEXT NOT NULL,
    interaction_json TEXT,
    verification_json TEXT,
    cookie_diff_json TEXT,
    consent_mode_json TEXT NOT NULL,
    visibility_limitations_json TEXT NOT NULL,
    PRIMARY KEY (run_id, website_id, scenario),
    FOREIGN KEY (run_id) REFERENCES audit_runs(run_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS cookies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    website_id TEXT NOT NULL,
    scenario TEXT NOT NULL,
    snapshot_label TEXT NOT NULL,
    name TEXT NOT NULL,
    value_redacted TEXT NOT NULL,
    value_length INTEGER NOT NULL,
    value_sha256_prefix TEXT,
    domain TEXT NOT NULL,
    path TEXT NOT NULL,
    expires_utc TEXT,
    is_session INTEGER NOT NULL,
    secure INTEGER NOT NULL,
    http_only INTEGER NOT NULL,
    same_site TEXT,
    partition_key TEXT,
    party TEXT NOT NULL,
    classification TEXT NOT NULL,
    collected_at TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES audit_runs(run_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS network_requests (
    request_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    website_id TEXT NOT NULL,
    scenario TEXT NOT NULL,
    sanitised_url TEXT NOT NULL,
    hostname TEXT NOT NULL,
    path TEXT NOT NULL,
    method TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    response_status INTEGER,
    failed_reason TEXT,
    phase TEXT NOT NULL,
    frame_url_sanitised TEXT,
    is_main_frame INTEGER NOT NULL,
    redirected_from_url TEXT,
    redirected_to_url TEXT,
    tracker_name TEXT,
    detection_rule_id TEXT,
    observation_category TEXT,
    consent_params_json TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES audit_runs(run_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS tracker_detections (
    detection_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    website_id TEXT NOT NULL,
    scenario TEXT NOT NULL,
    technology_name TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    rule_version TEXT NOT NULL,
    detection_method TEXT NOT NULL,
    observation_category TEXT NOT NULL,
    phase TEXT NOT NULL,
    confidence TEXT NOT NULL,
    evidence_summary TEXT NOT NULL,
    matched_target TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    is_inferred INTEGER NOT NULL DEFAULT 0,
    limitations_note TEXT,
    FOREIGN KEY (run_id) REFERENCES audit_runs(run_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS consent_signals (
    signal_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    website_id TEXT NOT NULL,
    scenario TEXT NOT NULL,
    source TEXT NOT NULL,
    phase TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    analytics_storage TEXT NOT NULL,
    ad_storage TEXT NOT NULL,
    ad_user_data TEXT NOT NULL,
    ad_personalization TEXT NOT NULL,
    functionality_storage TEXT NOT NULL,
    personalization_storage TEXT NOT NULL,
    security_storage TEXT NOT NULL,
    raw_evidence_sanitised TEXT NOT NULL,
    interpretation_status TEXT NOT NULL,
    notes TEXT,
    FOREIGN KEY (run_id) REFERENCES audit_runs(run_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS screenshots (
    evidence_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    website_id TEXT NOT NULL,
    scenario TEXT NOT NULL,
    evidence_type TEXT NOT NULL,
    relative_path TEXT NOT NULL,
    sha256 TEXT,
    captured_at TEXT NOT NULL,
    width INTEGER,
    height INTEGER,
    FOREIGN KEY (run_id) REFERENCES audit_runs(run_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS execution_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    level TEXT NOT NULL,
    website_id TEXT,
    scenario TEXT,
    message TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES audit_runs(run_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_scenario_run ON scenario_results(run_id, website_id);
CREATE INDEX IF NOT EXISTS idx_cookies_run ON cookies(run_id, website_id, scenario);
CREATE INDEX IF NOT EXISTS idx_net_run ON network_requests(run_id, website_id, scenario);
CREATE INDEX IF NOT EXISTS idx_trackers_run ON tracker_detections(run_id, website_id, scenario);
CREATE INDEX IF NOT EXISTS idx_signals_run ON consent_signals(run_id, website_id, scenario);
CREATE INDEX IF NOT EXISTS idx_shots_run ON screenshots(run_id, website_id, scenario);
CREATE INDEX IF NOT EXISTS idx_logs_run ON execution_logs(run_id, id);
"""


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


class AuditRepository:
    """Thread-safe SQLite repository for ConsentWatch audit runs and observations."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA_SQL)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def create_run(self, run: AuditRunRecord) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO audit_runs (
                    run_id, created_at, updated_at, completed_at, status,
                    input_csv_path, output_dir, total_websites, invalid_rows_count,
                    duplicate_rows_count, uk_check_json, config_snapshot_json, error_message
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run.run_id,
                    format_utc_iso(run.created_at),
                    format_utc_iso(run.updated_at),
                    format_utc_iso(run.completed_at) if run.completed_at else None,
                    run.status.value,
                    run.input_csv_path,
                    run.output_dir,
                    run.total_websites,
                    run.invalid_rows_count,
                    run.duplicate_rows_count,
                    run.uk_check.model_dump_json() if run.uk_check else None,
                    json.dumps(run.config_snapshot, ensure_ascii=False),
                    run.error_message,
                ),
            )
            self._conn.commit()

    def update_run_status(
        self,
        run_id: str,
        status: ResultStatus,
        error_message: str | None = None,
        completed: bool = False,
    ) -> None:
        now_iso = format_utc_iso(utc_now())
        completed_iso = now_iso if completed else None
        with self._lock:
            self._conn.execute(
                """
                UPDATE audit_runs
                SET status = ?, updated_at = ?,
                    completed_at = COALESCE(?, completed_at),
                    error_message = COALESCE(?, error_message)
                WHERE run_id = ?
                """,
                (status.value, now_iso, completed_iso, error_message, run_id),
            )
            self._conn.commit()

    def update_run_uk_check(self, run_id: str, uk_check: UKEnvironmentCheck) -> None:
        with self._lock:
            self._conn.execute(
                """
                UPDATE audit_runs
                SET uk_check_json = ?, updated_at = ?
                WHERE run_id = ?
                """,
                (uk_check.model_dump_json(), format_utc_iso(utc_now()), run_id),
            )
            self._conn.commit()

    def save_run_websites(
        self,
        run_id: str,
        websites: list[WebsiteInput],
        invalid_rows: list[InvalidRowReport] | None = None,
    ) -> None:
        with self._lock:
            for site in websites:
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO run_websites (
                        run_id, website_id, row_number, original_url, normalised_url,
                        registrable_domain, provided_id, notes, is_valid, invalid_reason, error_message
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, NULL, NULL)
                    """,
                    (
                        run_id,
                        site.website_id,
                        site.row_number,
                        site.original_url,
                        site.normalised_url,
                        site.registrable_domain,
                        site.provided_id,
                        site.notes,
                    ),
                )
            for inv in invalid_rows or []:
                inv_id = f"invalid_row_{inv.row_number}"
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO run_websites (
                        run_id, website_id, row_number, original_url, normalised_url,
                        registrable_domain, provided_id, notes, is_valid, invalid_reason, error_message
                    ) VALUES (?, ?, ?, ?, '', '', ?, NULL, 0, ?, ?)
                    """,
                    (
                        run_id,
                        inv_id,
                        inv.row_number,
                        inv.raw_url,
                        inv.provided_id,
                        inv.reason.value,
                        inv.error_message,
                    ),
                )
            self._conn.commit()

    def get_run_websites(self, run_id: str, valid_only: bool = True) -> list[WebsiteInput]:
        with self._lock:
            sql = "SELECT * FROM run_websites WHERE run_id = ?"
            if valid_only:
                sql += " AND is_valid = 1"
            sql += " ORDER BY row_number ASC"
            rows = self._conn.execute(sql, (run_id,)).fetchall()
        return [
            WebsiteInput(
                website_id=r["website_id"],
                original_url=r["original_url"],
                normalised_url=r["normalised_url"],
                registrable_domain=r["registrable_domain"],
                row_number=r["row_number"],
                provided_id=r["provided_id"],
                notes=r["notes"],
            )
            for r in rows
        ]

    def get_invalid_rows(self, run_id: str) -> list[InvalidRowReport]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM run_websites
                WHERE run_id = ? AND is_valid = 0
                ORDER BY row_number ASC
                """,
                (run_id,),
            ).fetchall()
        return [
            InvalidRowReport(
                row_number=r["row_number"],
                raw_url=r["original_url"],
                provided_id=r["provided_id"],
                reason=InconclusiveReason(
                    r["invalid_reason"] or InconclusiveReason.INVALID_URL.value
                ),
                error_message=r["error_message"] or "Invalid row",
            )
            for r in rows
        ]

    def save_scenario_result(self, result: ScenarioAuditResult) -> None:
        """Atomically persist a scenario result and replace its child observation rows."""
        detected_techs = sorted({d.technology_name for d in result.tracker_detections})
        tracking_req_count = sum(1 for r in result.network_requests if r.tracker_name)
        primary_shot = None
        for preferred in ("COOKIE_BANNER", "POST_INTERACTION", "INITIAL_PAGE", "ERROR"):
            match = next(
                (s.relative_path for s in result.screenshots if s.evidence_type.value == preferred),
                None,
            )
            if match:
                primary_shot = match
                break

        with self._lock:
            cur = self._conn.cursor()
            cur.execute(
                """
                INSERT OR REPLACE INTO scenario_results (
                    run_id, website_id, scenario, original_url, final_url,
                    started_at, completed_at, duration_seconds,
                    navigation_timestamp, interaction_timestamp, observation_window_seconds,
                    uk_verification_status, browser_version,
                    cmp_name, cmp_confidence, banner_observed,
                    consent_action, verification_status, consent_mode_status,
                    cookie_count, tracking_request_count, detected_technologies_json,
                    primary_screenshot_path, result_status, inconclusive_reason,
                    error_message, retry_count,
                    cmp_detection_json, interaction_json, verification_json,
                    cookie_diff_json, consent_mode_json, visibility_limitations_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.run_id,
                    result.website_id,
                    result.scenario.value,
                    result.original_url,
                    result.final_url,
                    format_utc_iso(result.started_at),
                    format_utc_iso(result.completed_at) if result.completed_at else None,
                    result.duration_seconds,
                    format_utc_iso(result.navigation_timestamp)
                    if result.navigation_timestamp
                    else None,
                    format_utc_iso(result.interaction_timestamp)
                    if result.interaction_timestamp
                    else None,
                    result.observation_window_seconds,
                    result.uk_verification_status.value,
                    result.browser_version,
                    result.cmp_detection.cmp_name,
                    result.cmp_detection.confidence.value,
                    1 if result.cmp_detection.banner_observed else 0,
                    result.interaction.action_performed if result.interaction else "NONE",
                    result.verification.status.value if result.verification else "NOT_APPLICABLE",
                    result.consent_mode.observation_status,
                    len(
                        {
                            (c.name, c.domain, c.path)
                            for c in result.cookies
                            if c.snapshot_label == "final"
                        }
                    )
                    or len({(c.name, c.domain, c.path) for c in result.cookies}),
                    tracking_req_count,
                    json.dumps(detected_techs, ensure_ascii=False),
                    primary_shot,
                    result.result_status.value,
                    result.inconclusive_reason.value if result.inconclusive_reason else None,
                    result.error_message,
                    result.retry_count,
                    result.cmp_detection.model_dump_json(),
                    result.interaction.model_dump_json() if result.interaction else None,
                    result.verification.model_dump_json() if result.verification else None,
                    result.cookie_diff.model_dump_json() if result.cookie_diff else None,
                    result.consent_mode.model_dump_json(exclude={"signals"}),
                    json.dumps(result.visibility_limitations, ensure_ascii=False),
                ),
            )

            # Clear prior rows for idempotent retry/resume
            for table in (
                "cookies",
                "network_requests",
                "tracker_detections",
                "consent_signals",
                "screenshots",
            ):
                cur.execute(
                    f"DELETE FROM {table} WHERE run_id = ? AND website_id = ? AND scenario = ?",  # noqa: S608
                    (result.run_id, result.website_id, result.scenario.value),
                )

            cur.executemany(
                """
                INSERT INTO cookies (
                    run_id, website_id, scenario, snapshot_label, name,
                    value_redacted, value_length, value_sha256_prefix, domain, path,
                    expires_utc, is_session, secure, http_only, same_site,
                    partition_key, party, classification, collected_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        c.run_id,
                        c.website_id,
                        c.scenario.value,
                        c.snapshot_label,
                        c.name,
                        c.value_redacted,
                        c.value_length,
                        c.value_sha256_prefix,
                        c.domain,
                        c.path,
                        c.expires_utc,
                        1 if c.is_session else 0,
                        1 if c.secure else 0,
                        1 if c.http_only else 0,
                        c.same_site,
                        c.partition_key,
                        c.party.value,
                        c.classification,
                        format_utc_iso(c.collected_at),
                    )
                    for c in result.cookies
                ],
            )

            cur.executemany(
                """
                INSERT OR REPLACE INTO network_requests (
                    request_id, run_id, website_id, scenario, sanitised_url,
                    hostname, path, method, resource_type, timestamp,
                    response_status, failed_reason, phase, frame_url_sanitised,
                    is_main_frame, redirected_from_url, redirected_to_url,
                    tracker_name, detection_rule_id, observation_category, consent_params_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        r.request_id,
                        r.run_id,
                        r.website_id,
                        r.scenario.value,
                        r.sanitised_url,
                        r.hostname,
                        r.path,
                        r.method,
                        r.resource_type,
                        format_utc_iso(r.timestamp),
                        r.response_status,
                        r.failed_reason,
                        r.phase.value,
                        r.frame_url_sanitised,
                        1 if r.is_main_frame else 0,
                        r.redirected_from_url,
                        r.redirected_to_url,
                        r.tracker_name,
                        r.detection_rule_id,
                        r.observation_category.value if r.observation_category else None,
                        json.dumps(r.consent_params_observed, ensure_ascii=False),
                    )
                    for r in result.network_requests
                ],
            )

            cur.executemany(
                """
                INSERT OR REPLACE INTO tracker_detections (
                    detection_id, run_id, website_id, scenario, technology_name,
                    rule_id, rule_version, detection_method, observation_category,
                    phase, confidence, evidence_summary, matched_target, observed_at,
                    is_inferred, limitations_note
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        d.detection_id,
                        d.run_id,
                        d.website_id,
                        d.scenario.value,
                        d.technology_name,
                        d.rule_id,
                        d.rule_version,
                        d.detection_method,
                        d.observation_category.value,
                        d.phase.value,
                        d.confidence.value,
                        d.evidence_summary,
                        d.matched_target,
                        format_utc_iso(d.observed_at),
                        1 if d.is_inferred else 0,
                        d.limitations_note,
                    )
                    for d in result.tracker_detections
                ],
            )

            cur.executemany(
                """
                INSERT OR REPLACE INTO consent_signals (
                    signal_id, run_id, website_id, scenario, source, phase, timestamp,
                    analytics_storage, ad_storage, ad_user_data, ad_personalization,
                    functionality_storage, personalization_storage, security_storage,
                    raw_evidence_sanitised, interpretation_status, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        s.signal_id,
                        s.run_id,
                        s.website_id,
                        s.scenario.value,
                        s.source,
                        s.phase.value,
                        format_utc_iso(s.timestamp),
                        s.analytics_storage.value,
                        s.ad_storage.value,
                        s.ad_user_data.value,
                        s.ad_personalization.value,
                        s.functionality_storage.value,
                        s.personalization_storage.value,
                        s.security_storage.value,
                        s.raw_evidence_sanitised,
                        s.interpretation_status,
                        s.notes,
                    )
                    for s in result.consent_mode.signals
                ],
            )

            cur.executemany(
                """
                INSERT OR REPLACE INTO screenshots (
                    evidence_id, run_id, website_id, scenario, evidence_type,
                    relative_path, sha256, captured_at, width, height
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        sh.evidence_id,
                        sh.run_id,
                        sh.website_id,
                        sh.scenario.value,
                        sh.evidence_type.value,
                        sh.relative_path,
                        sh.sha256,
                        format_utc_iso(sh.captured_at),
                        sh.width,
                        sh.height,
                    )
                    for sh in result.screenshots
                ],
            )

            cur.execute(
                "UPDATE audit_runs SET updated_at = ? WHERE run_id = ?",
                (format_utc_iso(utc_now()), result.run_id),
            )
            self._conn.commit()

    def append_log(
        self,
        run_id: str,
        level: str,
        message: str,
        website_id: str | None = None,
        scenario: ScenarioType | None = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO execution_logs (run_id, timestamp, level, website_id, scenario, message)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    format_utc_iso(utc_now()),
                    level.upper(),
                    website_id,
                    scenario.value if scenario else None,
                    message,
                ),
            )
            self._conn.commit()

    def list_logs(self, run_id: str, after_id: int = 0, limit: int = 200) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id, run_id, timestamp, level, website_id, scenario, message
                FROM execution_logs
                WHERE run_id = ? AND id > ?
                ORDER BY id ASC
                LIMIT ?
                """,
                (run_id, after_id, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def _hydrate_run(self, row: sqlite3.Row) -> AuditRunRecord:
        run_id = row["run_id"]
        counts = self._conn.execute(
            """
            SELECT result_status, COUNT(*) AS cnt
            FROM scenario_results
            WHERE run_id = ?
            GROUP BY result_status
            """,
            (run_id,),
        ).fetchall()
        status_map = {c["result_status"]: c["cnt"] for c in counts}
        uk_check = (
            UKEnvironmentCheck.model_validate_json(row["uk_check_json"])
            if row["uk_check_json"]
            else None
        )
        return AuditRunRecord(
            run_id=run_id,
            created_at=_parse_dt(row["created_at"]) or utc_now(),
            updated_at=_parse_dt(row["updated_at"]) or utc_now(),
            completed_at=_parse_dt(row["completed_at"]),
            status=ResultStatus(row["status"]),
            input_csv_path=row["input_csv_path"],
            output_dir=row["output_dir"],
            total_websites=row["total_websites"],
            invalid_rows_count=row["invalid_rows_count"],
            duplicate_rows_count=row["duplicate_rows_count"],
            completed_scenarios=status_map.get(ResultStatus.COMPLETED.value, 0),
            inconclusive_scenarios=status_map.get(ResultStatus.INCONCLUSIVE.value, 0),
            failed_scenarios=status_map.get(ResultStatus.FAILED.value, 0),
            skipped_scenarios=status_map.get(ResultStatus.SKIPPED.value, 0),
            uk_check=uk_check,
            config_snapshot=json.loads(row["config_snapshot_json"] or "{}"),
            error_message=row["error_message"],
        )

    def get_run(self, run_id: str) -> AuditRunRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM audit_runs WHERE run_id = ?", (run_id,)
            ).fetchone()
            if not row:
                return None
            return self._hydrate_run(row)

    def list_runs(self, limit: int = 50) -> list[AuditRunRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_runs ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
            return [self._hydrate_run(r) for r in rows]

    def _hydrate_scenario(
        self, row: sqlite3.Row, include_children: bool = True
    ) -> ScenarioAuditResult:
        run_id = row["run_id"]
        website_id = row["website_id"]
        scenario = ScenarioType(row["scenario"])

        cmp_det = CMPDetectionResult.model_validate_json(row["cmp_detection_json"])
        interaction = (
            CMPInteractionResult.model_validate_json(row["interaction_json"])
            if row["interaction_json"]
            else None
        )
        verification = (
            ConsentVerificationResult.model_validate_json(row["verification_json"])
            if row["verification_json"]
            else None
        )
        cookie_diff = (
            CookieDiffSummary.model_validate_json(row["cookie_diff_json"])
            if row["cookie_diff_json"]
            else None
        )
        consent_mode = ConsentModeSummary.model_validate_json(row["consent_mode_json"])
        limitations = json.loads(row["visibility_limitations_json"] or "[]")

        cookies: list[CookieRecord] = []
        net_reqs: list[NetworkRequestRecord] = []
        trackers: list[TrackerDetection] = []
        screenshots: list[ScreenshotEvidence] = []

        if include_children:
            cookies = self.list_cookies(run_id, website_id, scenario)
            net_reqs = self.list_network_requests(run_id, website_id, scenario)
            trackers = self.list_tracker_detections(run_id, website_id, scenario)
            consent_mode.signals = self.list_consent_signals(run_id, website_id, scenario)
            screenshots = self.list_screenshots(run_id, website_id, scenario)

        return ScenarioAuditResult(
            run_id=run_id,
            website_id=website_id,
            original_url=row["original_url"],
            final_url=row["final_url"],
            scenario=scenario,
            started_at=_parse_dt(row["started_at"]) or utc_now(),
            completed_at=_parse_dt(row["completed_at"]),
            duration_seconds=row["duration_seconds"],
            navigation_timestamp=_parse_dt(row["navigation_timestamp"]),
            interaction_timestamp=_parse_dt(row["interaction_timestamp"]),
            observation_window_seconds=row["observation_window_seconds"],
            uk_verification_status=UKVerificationStatus(row["uk_verification_status"]),
            browser_version=row["browser_version"],
            cmp_detection=cmp_det,
            interaction=interaction,
            verification=verification,
            cookies=cookies,
            cookie_diff=cookie_diff,
            network_requests=net_reqs,
            tracker_detections=trackers,
            consent_mode=consent_mode,
            screenshots=screenshots,
            result_status=ResultStatus(row["result_status"]),
            inconclusive_reason=(
                InconclusiveReason(row["inconclusive_reason"])
                if row["inconclusive_reason"]
                else None
            ),
            error_message=row["error_message"],
            visibility_limitations=limitations,
            retry_count=row["retry_count"],
        )

    def list_scenario_results(
        self,
        run_id: str,
        website_id: str | None = None,
        include_children: bool = False,
    ) -> list[ScenarioAuditResult]:
        with self._lock:
            sql = "SELECT * FROM scenario_results WHERE run_id = ?"
            params: list[Any] = [run_id]
            if website_id:
                sql += " AND website_id = ?"
                params.append(website_id)
            sql += " ORDER BY website_id ASC, CASE scenario WHEN 'BEFORE' THEN 1 WHEN 'REJECT' THEN 2 WHEN 'ACCEPT' THEN 3 ELSE 4 END"
            rows = self._conn.execute(sql, params).fetchall()
            return [self._hydrate_scenario(r, include_children=include_children) for r in rows]

    def get_completed_scenarios_map(self, run_id: str) -> dict[str, set[ScenarioType]]:
        """Map website_id -> set of terminal scenarios already finished (for resumability)."""
        terminal = (
            ResultStatus.COMPLETED.value,
            ResultStatus.INCONCLUSIVE.value,
            ResultStatus.FAILED.value,
            ResultStatus.SKIPPED.value,
        )
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT website_id, scenario FROM scenario_results
                WHERE run_id = ? AND result_status IN (?, ?, ?, ?)
                """,
                (run_id, *terminal),
            ).fetchall()
        mapping: dict[str, set[ScenarioType]] = {}
        for r in rows:
            mapping.setdefault(r["website_id"], set()).add(ScenarioType(r["scenario"]))
        return mapping

    def get_retry_candidates(
        self,
        run_id: str,
        include_inconclusive: bool = False,
        website_ids: list[str] | None = None,
    ) -> list[tuple[WebsiteInput, list[ScenarioType]]]:
        """Return websites and their specific failed (or optionally inconclusive) scenarios to retry."""
        statuses = [ResultStatus.FAILED.value, ResultStatus.CANCELLED.value]
        if include_inconclusive:
            statuses.append(ResultStatus.INCONCLUSIVE.value)

        all_sites = {s.website_id: s for s in self.get_run_websites(run_id, valid_only=True)}
        target_ids = set(website_ids) if website_ids else set(all_sites.keys())

        with self._lock:
            placeholders = ",".join("?" for _ in statuses)
            rows = self._conn.execute(
                f"""
                SELECT website_id, scenario FROM scenario_results
                WHERE run_id = ? AND result_status IN ({placeholders})
                """,  # noqa: S608
                [run_id, *statuses],
            ).fetchall()

        by_site: dict[str, list[ScenarioType]] = {}
        for r in rows:
            wid = r["website_id"]
            if wid in target_ids and wid in all_sites:
                by_site.setdefault(wid, []).append(ScenarioType(r["scenario"]))

        # Also include websites missing any of the 3 scenarios
        existing = self.get_completed_scenarios_map(run_id)
        for wid in target_ids:
            if wid not in all_sites:
                continue
            done = existing.get(wid, set())
            for sc in (ScenarioType.BEFORE, ScenarioType.REJECT, ScenarioType.ACCEPT):
                if sc not in done and sc not in by_site.get(wid, []):
                    by_site.setdefault(wid, []).append(sc)

        ordered: list[tuple[WebsiteInput, list[ScenarioType]]] = []
        for site in sorted(all_sites.values(), key=lambda s: s.row_number):
            if site.website_id in by_site:
                ordered.append((site, by_site[site.website_id]))
        return ordered

    def list_cookies(
        self,
        run_id: str,
        website_id: str | None = None,
        scenario: ScenarioType | None = None,
    ) -> list[CookieRecord]:
        with self._lock:
            sql = "SELECT * FROM cookies WHERE run_id = ?"
            params: list[Any] = [run_id]
            if website_id:
                sql += " AND website_id = ?"
                params.append(website_id)
            if scenario:
                sql += " AND scenario = ?"
                params.append(scenario.value)
            sql += " ORDER BY id ASC"
            rows = self._conn.execute(sql, params).fetchall()
        return [
            CookieRecord(
                run_id=r["run_id"],
                website_id=r["website_id"],
                scenario=ScenarioType(r["scenario"]),
                snapshot_label=r["snapshot_label"],
                name=r["name"],
                value_redacted=r["value_redacted"],
                value_length=r["value_length"],
                value_sha256_prefix=r["value_sha256_prefix"],
                domain=r["domain"],
                path=r["path"],
                expires_utc=r["expires_utc"],
                is_session=bool(r["is_session"]),
                secure=bool(r["secure"]),
                http_only=bool(r["http_only"]),
                same_site=r["same_site"],
                partition_key=r["partition_key"],
                party=r["party"],
                classification=r["classification"],
                collected_at=_parse_dt(r["collected_at"]) or utc_now(),
            )
            for r in rows
        ]

    def list_network_requests(
        self,
        run_id: str,
        website_id: str | None = None,
        scenario: ScenarioType | None = None,
    ) -> list[NetworkRequestRecord]:
        with self._lock:
            sql = "SELECT * FROM network_requests WHERE run_id = ?"
            params: list[Any] = [run_id]
            if website_id:
                sql += " AND website_id = ?"
                params.append(website_id)
            if scenario:
                sql += " AND scenario = ?"
                params.append(scenario.value)
            sql += " ORDER BY timestamp ASC"
            rows = self._conn.execute(sql, params).fetchall()
        return [
            NetworkRequestRecord(
                request_id=r["request_id"],
                run_id=r["run_id"],
                website_id=r["website_id"],
                scenario=ScenarioType(r["scenario"]),
                sanitised_url=r["sanitised_url"],
                hostname=r["hostname"],
                path=r["path"],
                method=r["method"],
                resource_type=r["resource_type"],
                timestamp=_parse_dt(r["timestamp"]) or utc_now(),
                response_status=r["response_status"],
                failed_reason=r["failed_reason"],
                phase=r["phase"],
                frame_url_sanitised=r["frame_url_sanitised"],
                is_main_frame=bool(r["is_main_frame"]),
                redirected_from_url=r["redirected_from_url"],
                redirected_to_url=r["redirected_to_url"],
                tracker_name=r["tracker_name"],
                detection_rule_id=r["detection_rule_id"],
                observation_category=r["observation_category"],
                consent_params_observed=json.loads(r["consent_params_json"] or "{}"),
            )
            for r in rows
        ]

    def list_tracker_detections(
        self,
        run_id: str,
        website_id: str | None = None,
        scenario: ScenarioType | None = None,
    ) -> list[TrackerDetection]:
        with self._lock:
            sql = "SELECT * FROM tracker_detections WHERE run_id = ?"
            params: list[Any] = [run_id]
            if website_id:
                sql += " AND website_id = ?"
                params.append(website_id)
            if scenario:
                sql += " AND scenario = ?"
                params.append(scenario.value)
            sql += " ORDER BY observed_at ASC"
            rows = self._conn.execute(sql, params).fetchall()
        return [
            TrackerDetection(
                detection_id=r["detection_id"],
                run_id=r["run_id"],
                website_id=r["website_id"],
                scenario=ScenarioType(r["scenario"]),
                technology_name=r["technology_name"],
                rule_id=r["rule_id"],
                rule_version=r["rule_version"],
                detection_method=r["detection_method"],
                observation_category=r["observation_category"],
                phase=r["phase"],
                confidence=r["confidence"],
                evidence_summary=r["evidence_summary"],
                matched_target=r["matched_target"],
                observed_at=_parse_dt(r["observed_at"]) or utc_now(),
                is_inferred=bool(r["is_inferred"]),
                limitations_note=r["limitations_note"],
            )
            for r in rows
        ]

    def list_consent_signals(
        self,
        run_id: str,
        website_id: str | None = None,
        scenario: ScenarioType | None = None,
    ) -> list[ConsentSignalRecord]:
        with self._lock:
            sql = "SELECT * FROM consent_signals WHERE run_id = ?"
            params: list[Any] = [run_id]
            if website_id:
                sql += " AND website_id = ?"
                params.append(website_id)
            if scenario:
                sql += " AND scenario = ?"
                params.append(scenario.value)
            sql += " ORDER BY timestamp ASC"
            rows = self._conn.execute(sql, params).fetchall()
        return [
            ConsentSignalRecord(
                signal_id=r["signal_id"],
                run_id=r["run_id"],
                website_id=r["website_id"],
                scenario=ScenarioType(r["scenario"]),
                source=r["source"],
                phase=r["phase"],
                timestamp=_parse_dt(r["timestamp"]) or utc_now(),
                analytics_storage=r["analytics_storage"],
                ad_storage=r["ad_storage"],
                ad_user_data=r["ad_user_data"],
                ad_personalization=r["ad_personalization"],
                functionality_storage=r["functionality_storage"],
                personalization_storage=r["personalization_storage"],
                security_storage=r["security_storage"],
                raw_evidence_sanitised=r["raw_evidence_sanitised"],
                interpretation_status=r["interpretation_status"],
                notes=r["notes"],
            )
            for r in rows
        ]

    def list_screenshots(
        self,
        run_id: str,
        website_id: str | None = None,
        scenario: ScenarioType | None = None,
    ) -> list[ScreenshotEvidence]:
        with self._lock:
            sql = "SELECT * FROM screenshots WHERE run_id = ?"
            params: list[Any] = [run_id]
            if website_id:
                sql += " AND website_id = ?"
                params.append(website_id)
            if scenario:
                sql += " AND scenario = ?"
                params.append(scenario.value)
            sql += " ORDER BY captured_at ASC"
            rows = self._conn.execute(sql, params).fetchall()
        return [
            ScreenshotEvidence(
                evidence_id=r["evidence_id"],
                run_id=r["run_id"],
                website_id=r["website_id"],
                scenario=ScenarioType(r["scenario"]),
                evidence_type=r["evidence_type"],
                relative_path=r["relative_path"],
                sha256=r["sha256"],
                captured_at=_parse_dt(r["captured_at"]) or utc_now(),
                width=r["width"],
                height=r["height"],
            )
            for r in rows
        ]

    def get_overview_stats(self, run_id: str | None = None) -> dict[str, Any]:
        """Compute genuine aggregate metrics from persisted SQLite tables."""
        with self._lock:
            where = "WHERE run_id = ?" if run_id else ""
            params: tuple[Any, ...] = (run_id,) if run_id else ()

            total_websites = self._conn.execute(
                f"SELECT COUNT(DISTINCT website_id) FROM run_websites {where} {'AND' if where else 'WHERE'} is_valid = 1",  # noqa: S608
                params,
            ).fetchone()[0]

            status_rows = self._conn.execute(
                f"SELECT result_status, COUNT(*) AS cnt FROM scenario_results {where} GROUP BY result_status",  # noqa: S608
                params,
            ).fetchall()
            status_counts = {r["result_status"]: r["cnt"] for r in status_rows}

            cmp_rows = self._conn.execute(
                f"""
                SELECT cmp_name, COUNT(DISTINCT run_id || ':' || website_id) AS cnt
                FROM scenario_results {where}
                GROUP BY cmp_name ORDER BY cnt DESC
                """,  # noqa: S608
                params,
            ).fetchall()

            tracker_rows = self._conn.execute(
                f"""
                SELECT technology_name, COUNT(DISTINCT run_id || ':' || website_id) AS cnt
                FROM tracker_detections {where}
                GROUP BY technology_name ORDER BY cnt DESC
                """,  # noqa: S608
                params,
            ).fetchall()

        return {
            "total_websites": total_websites,
            "completed_scenarios": status_counts.get(ResultStatus.COMPLETED.value, 0),
            "inconclusive_scenarios": status_counts.get(ResultStatus.INCONCLUSIVE.value, 0),
            "failed_scenarios": status_counts.get(ResultStatus.FAILED.value, 0),
            "skipped_scenarios": status_counts.get(ResultStatus.SKIPPED.value, 0),
            "detected_cmps": [{"name": r["cmp_name"], "websites": r["cnt"]} for r in cmp_rows],
            "observed_trackers": [
                {"name": r["technology_name"], "websites": r["cnt"]} for r in tracker_rows
            ],
        }
