"""Research-ready CSV reporting, comparison tables, manifest generation, and anonymisation."""

from __future__ import annotations

import csv
import json
import secrets
from pathlib import Path
from typing import Any

from consentwatch.evidence.manager import compute_file_sha256
from consentwatch.models import (
    AuditRunRecord,
    ResultStatus,
    ScenarioAuditResult,
    ScenarioType,
    format_utc_iso,
    utc_now,
)
from consentwatch.security.redaction import (
    csv_safe_cell,
    pseudonymise_website_id,
    safe_resolve_under,
)
from consentwatch.storage.repository import AuditRepository

RESEARCH_DISCLAIMER = (
    "ConsentWatch records observable client-side browser behaviour (cookies, network requests, "
    "banner interactions, Consent Mode signals, and screenshots). It does NOT make legal or "
    "GDPR/PECR compliance determinations. Presence of a measurement request (including cookieless "
    "pings) does not by itself establish a consent violation, and absence of observable client-side "
    "trackers does not rule out server-side tagging or first-party proxying."
)

SUMMARY_COLUMNS = [
    "run_id",
    "website_id",
    "original_url",
    "final_url",
    "scenario",
    "timestamp_utc",
    "uk_verification_status",
    "cmp_name",
    "cmp_confidence",
    "banner_observed",
    "consent_action",
    "consent_verification_status",
    "cookie_count",
    "tracking_request_count",
    "detected_technologies",
    "consent_mode_observation_status",
    "screenshot_path",
    "result_status",
    "inconclusive_reason",
    "execution_duration_seconds",
    "error_message",
]

COOKIE_COLUMNS = [
    "run_id",
    "website_id",
    "scenario",
    "snapshot_label",
    "cookie_name",
    "value_redacted",
    "value_length",
    "value_sha256_prefix",
    "domain",
    "path",
    "expires_utc",
    "is_session",
    "secure",
    "http_only",
    "same_site",
    "partition_key",
    "party",
    "classification",
    "collected_at_utc",
]

NETWORK_COLUMNS = [
    "run_id",
    "website_id",
    "scenario",
    "request_id",
    "timestamp_utc",
    "phase",
    "method",
    "resource_type",
    "hostname",
    "path",
    "sanitised_url",
    "response_status",
    "failed_reason",
    "is_main_frame",
    "frame_url_sanitised",
    "redirected_from_url",
    "redirected_to_url",
    "tracker_name",
    "detection_rule_id",
    "observation_category",
    "consent_params_observed",
]

TRACKER_COLUMNS = [
    "run_id",
    "website_id",
    "scenario",
    "detection_id",
    "observed_at_utc",
    "phase",
    "technology_name",
    "rule_id",
    "rule_version",
    "detection_method",
    "observation_category",
    "confidence",
    "is_inferred",
    "matched_target",
    "evidence_summary",
    "limitations_note",
]

CONSENT_SIGNAL_COLUMNS = [
    "run_id",
    "website_id",
    "scenario",
    "signal_id",
    "timestamp_utc",
    "phase",
    "source",
    "interpretation_status",
    "analytics_storage",
    "ad_storage",
    "ad_user_data",
    "ad_personalization",
    "functionality_storage",
    "personalization_storage",
    "security_storage",
    "raw_evidence_sanitised",
    "notes",
]

COMPARISON_COLUMNS = [
    "run_id",
    "website_id",
    "original_url",
    "uk_verification_status",
    "cmp_name",
    "cmp_confidence",
    "before_status",
    "before_banner_observed",
    "before_cookie_count",
    "before_tracking_requests",
    "before_technologies",
    "before_consent_mode",
    "before_inconclusive_reason",
    "reject_status",
    "reject_action",
    "reject_verification",
    "reject_cookie_count",
    "reject_post_consent_tracking_requests",
    "reject_technologies",
    "reject_consent_mode",
    "reject_inconclusive_reason",
    "accept_status",
    "accept_action",
    "accept_verification",
    "accept_cookie_count",
    "accept_post_consent_tracking_requests",
    "accept_technologies",
    "accept_consent_mode",
    "accept_inconclusive_reason",
    "cookie_delta_reject_vs_before",
    "cookie_delta_accept_vs_before",
    "any_inconclusive_or_failed",
]


def _write_csv(path: Path, columns: list[str], rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            safe_row = {col: csv_safe_cell(row.get(col, "")) for col in columns}
            writer.writerow(safe_row)


class CSVReportExporter:
    """Exports structured, reproducible, research-ready CSV deliverables and manifest.json."""

    def __init__(self, repo: AuditRepository) -> None:
        self.repo = repo

    def export_run(
        self,
        run_id: str,
        target_dir: Path,
        *,
        anonymise: bool = False,
        anonymisation_salt: str | None = None,
        mapping_output_path: Path | None = None,
    ) -> dict[str, Path]:
        """Export all research CSV files and manifest.json for a run."""
        run = self.repo.get_run(run_id)
        if run is None:
            raise ValueError(f"Audit run '{run_id}' not found in database.")

        target_dir.mkdir(parents=True, exist_ok=True)
        websites = self.repo.get_run_websites(run_id, valid_only=True)
        invalid_rows = self.repo.get_invalid_rows(run_id)
        scenarios = self.repo.list_scenario_results(run_id, include_children=True)
        cookies = self.repo.list_cookies(run_id)
        network_reqs = self.repo.list_network_requests(run_id)
        trackers = self.repo.list_tracker_detections(run_id)
        signals = self.repo.list_consent_signals(run_id)

        # Build pseudonymisation map when anonymise=True
        salt = anonymisation_salt or secrets.token_hex(16)
        site_id_map: dict[str, str] = {}
        site_domain_map: dict[str, str] = {}
        mapping_rows: list[dict[str, Any]] = []
        if anonymise:
            for site in websites:
                pseudo = pseudonymise_website_id(site.website_id, site.normalised_url, salt)
                site_id_map[site.website_id] = pseudo
                site_domain_map[site.website_id] = site.registrable_domain
                mapping_rows.append(
                    {
                        "pseudonymous_id": pseudo,
                        "website_id": site.website_id,
                        "original_url": site.original_url,
                        "normalised_url": site.normalised_url,
                        "registrable_domain": site.registrable_domain,
                    }
                )

        def _wid(raw_wid: str) -> str:
            return site_id_map.get(raw_wid, raw_wid) if anonymise else raw_wid

        def _site_url(raw_wid: str, url: str | None) -> str:
            if not url:
                return ""
            if anonymise:
                return f"[ANONYMISED:{_wid(raw_wid)}]"
            return url

        def _scrub_first_party(raw_wid: str, text: str | None) -> str:
            if not text:
                return ""
            if not anonymise:
                return text
            dom = site_domain_map.get(raw_wid, "")
            out = text.replace(raw_wid, _wid(raw_wid))
            if dom and dom in out.lower():
                out = out.replace(dom, f"{_wid(raw_wid).lower()}.anon")
            return out

        # 1. summary.csv
        summary_rows: list[dict[str, Any]] = []
        for sc in scenarios:
            techs = sorted({d.technology_name for d in sc.tracker_detections})
            final_cookie_count = len(
                {(c.name, c.domain, c.path) for c in sc.cookies if c.snapshot_label == "final"}
            ) or len({(c.name, c.domain, c.path) for c in sc.cookies})
            tracking_req_count = sum(1 for r in sc.network_requests if r.tracker_name)
            primary_shot = ""
            for preferred in ("COOKIE_BANNER", "POST_INTERACTION", "INITIAL_PAGE", "ERROR"):
                hit = next(
                    (s.relative_path for s in sc.screenshots if s.evidence_type.value == preferred),
                    None,
                )
                if hit:
                    primary_shot = _scrub_first_party(sc.website_id, hit) if anonymise else hit
                    break

            summary_rows.append(
                {
                    "run_id": sc.run_id,
                    "website_id": _wid(sc.website_id),
                    "original_url": _site_url(sc.website_id, sc.original_url),
                    "final_url": _site_url(sc.website_id, sc.final_url),
                    "scenario": sc.scenario.value,
                    "timestamp_utc": format_utc_iso(sc.completed_at or sc.started_at),
                    "uk_verification_status": sc.uk_verification_status.value,
                    "cmp_name": sc.cmp_detection.cmp_name,
                    "cmp_confidence": sc.cmp_detection.confidence.value,
                    "banner_observed": sc.cmp_detection.banner_observed,
                    "consent_action": sc.interaction.action_performed if sc.interaction else "NONE",
                    "consent_verification_status": (
                        sc.verification.status.value if sc.verification else "NOT_APPLICABLE"
                    ),
                    "cookie_count": final_cookie_count,
                    "tracking_request_count": tracking_req_count,
                    "detected_technologies": "; ".join(techs),
                    "consent_mode_observation_status": sc.consent_mode.observation_status,
                    "screenshot_path": primary_shot,
                    "result_status": sc.result_status.value,
                    "inconclusive_reason": sc.inconclusive_reason.value
                    if sc.inconclusive_reason
                    else "",
                    "execution_duration_seconds": round(sc.duration_seconds, 3),
                    "error_message": _scrub_first_party(sc.website_id, sc.error_message),
                }
            )

        # Include invalid CSV rows transparently as SKIPPED entries
        for inv in invalid_rows:
            inv_wid = f"invalid_row_{inv.row_number}"
            summary_rows.append(
                {
                    "run_id": run.run_id,
                    "website_id": inv_wid,
                    "original_url": "[ANONYMISED_INVALID_ROW]" if anonymise else inv.raw_url,
                    "final_url": "",
                    "scenario": "BEFORE",
                    "timestamp_utc": format_utc_iso(run.created_at),
                    "uk_verification_status": (
                        run.uk_check.status.value if run.uk_check else "UK_LOCATION_UNVERIFIED"
                    ),
                    "cmp_name": "UNKNOWN",
                    "cmp_confidence": "UNKNOWN",
                    "banner_observed": False,
                    "consent_action": "NONE",
                    "consent_verification_status": "NOT_APPLICABLE",
                    "cookie_count": 0,
                    "tracking_request_count": 0,
                    "detected_technologies": "",
                    "consent_mode_observation_status": "NOT_OBSERVED",
                    "screenshot_path": "",
                    "result_status": ResultStatus.SKIPPED.value,
                    "inconclusive_reason": inv.reason.value,
                    "execution_duration_seconds": 0.0,
                    "error_message": inv.error_message,
                }
            )

        # 2. cookies.csv
        cookie_rows = [
            {
                "run_id": c.run_id,
                "website_id": _wid(c.website_id),
                "scenario": c.scenario.value,
                "snapshot_label": c.snapshot_label,
                "cookie_name": c.name,
                "value_redacted": c.value_redacted,
                "value_length": c.value_length,
                "value_sha256_prefix": c.value_sha256_prefix or "",
                "domain": _scrub_first_party(c.website_id, c.domain),
                "path": c.path,
                "expires_utc": c.expires_utc or "",
                "is_session": c.is_session,
                "secure": c.secure,
                "http_only": c.http_only,
                "same_site": c.same_site or "",
                "partition_key": c.partition_key or "",
                "party": c.party.value,
                "classification": c.classification,
                "collected_at_utc": format_utc_iso(c.collected_at),
            }
            for c in cookies
        ]

        # 3. network_requests.csv
        network_rows = [
            {
                "run_id": r.run_id,
                "website_id": _wid(r.website_id),
                "scenario": r.scenario.value,
                "request_id": r.request_id,
                "timestamp_utc": format_utc_iso(r.timestamp),
                "phase": r.phase.value,
                "method": r.method,
                "resource_type": r.resource_type,
                "hostname": _scrub_first_party(r.website_id, r.hostname),
                "path": r.path,
                "sanitised_url": _scrub_first_party(r.website_id, r.sanitised_url),
                "response_status": r.response_status if r.response_status is not None else "",
                "failed_reason": r.failed_reason or "",
                "is_main_frame": r.is_main_frame,
                "frame_url_sanitised": _scrub_first_party(r.website_id, r.frame_url_sanitised),
                "redirected_from_url": _scrub_first_party(r.website_id, r.redirected_from_url),
                "redirected_to_url": _scrub_first_party(r.website_id, r.redirected_to_url),
                "tracker_name": r.tracker_name or "",
                "detection_rule_id": r.detection_rule_id or "",
                "observation_category": r.observation_category.value
                if r.observation_category
                else "",
                "consent_params_observed": (
                    json.dumps(r.consent_params_observed, ensure_ascii=False)
                    if r.consent_params_observed
                    else ""
                ),
            }
            for r in network_reqs
        ]

        # 4. tracker_detections.csv
        tracker_rows = [
            {
                "run_id": d.run_id,
                "website_id": _wid(d.website_id),
                "scenario": d.scenario.value,
                "detection_id": d.detection_id,
                "observed_at_utc": format_utc_iso(d.observed_at),
                "phase": d.phase.value,
                "technology_name": d.technology_name,
                "rule_id": d.rule_id,
                "rule_version": d.rule_version,
                "detection_method": d.detection_method,
                "observation_category": d.observation_category.value,
                "confidence": d.confidence.value,
                "is_inferred": d.is_inferred,
                "matched_target": _scrub_first_party(d.website_id, d.matched_target),
                "evidence_summary": _scrub_first_party(d.website_id, d.evidence_summary),
                "limitations_note": d.limitations_note or "",
            }
            for d in trackers
        ]

        # 5. consent_signals.csv
        signal_rows = [
            {
                "run_id": s.run_id,
                "website_id": _wid(s.website_id),
                "scenario": s.scenario.value,
                "signal_id": s.signal_id,
                "timestamp_utc": format_utc_iso(s.timestamp),
                "phase": s.phase.value,
                "source": s.source,
                "interpretation_status": s.interpretation_status,
                "analytics_storage": s.analytics_storage.value,
                "ad_storage": s.ad_storage.value,
                "ad_user_data": s.ad_user_data.value,
                "ad_personalization": s.ad_personalization.value,
                "functionality_storage": s.functionality_storage.value,
                "personalization_storage": s.personalization_storage.value,
                "security_storage": s.security_storage.value,
                "raw_evidence_sanitised": _scrub_first_party(
                    s.website_id, s.raw_evidence_sanitised
                ),
                "notes": s.notes or "",
            }
            for s in signals
        ]

        # 6. comparison.csv (one row per website across BEFORE / REJECT / ACCEPT)
        by_site: dict[str, dict[ScenarioType, ScenarioAuditResult]] = {}
        for sc in scenarios:
            by_site.setdefault(sc.website_id, {})[sc.scenario] = sc

        comparison_rows: list[dict[str, Any]] = []
        for site in websites:
            sc_map = by_site.get(site.website_id, {})
            b = sc_map.get(ScenarioType.BEFORE)
            r_sc = sc_map.get(ScenarioType.REJECT)
            a = sc_map.get(ScenarioType.ACCEPT)

            def _final_ck_cnt(sc_obj: ScenarioAuditResult | None) -> int | str:
                if sc_obj is None:
                    return ""
                return len(
                    {
                        (c.name, c.domain, c.path)
                        for c in sc_obj.cookies
                        if c.snapshot_label == "final"
                    }
                ) or len({(c.name, c.domain, c.path) for c in sc_obj.cookies})

            def _techs(sc_obj: ScenarioAuditResult | None) -> str:
                if sc_obj is None:
                    return ""
                return "; ".join(sorted({d.technology_name for d in sc_obj.tracker_detections}))

            def _post_trk(sc_obj: ScenarioAuditResult | None) -> int | str:
                if sc_obj is None:
                    return ""
                return sum(
                    1
                    for nr in sc_obj.network_requests
                    if nr.tracker_name and nr.phase.value in {"DURING_CONSENT", "AFTER_CONSENT"}
                )

            b_cnt = _final_ck_cnt(b)
            r_cnt = _final_ck_cnt(r_sc)
            a_cnt = _final_ck_cnt(a)

            cmp_source = b or r_sc or a
            any_uncertain = any(
                x is not None
                and x.result_status in {ResultStatus.INCONCLUSIVE, ResultStatus.FAILED}
                for x in (b, r_sc, a)
            )

            comparison_rows.append(
                {
                    "run_id": run.run_id,
                    "website_id": _wid(site.website_id),
                    "original_url": _site_url(site.website_id, site.original_url),
                    "uk_verification_status": (
                        cmp_source.uk_verification_status.value
                        if cmp_source
                        else (
                            run.uk_check.status.value if run.uk_check else "UK_LOCATION_UNVERIFIED"
                        )
                    ),
                    "cmp_name": cmp_source.cmp_detection.cmp_name if cmp_source else "UNKNOWN",
                    "cmp_confidence": (
                        cmp_source.cmp_detection.confidence.value if cmp_source else "UNKNOWN"
                    ),
                    "before_status": b.result_status.value if b else "MISSING",
                    "before_banner_observed": b.cmp_detection.banner_observed if b else "",
                    "before_cookie_count": b_cnt,
                    "before_tracking_requests": (
                        sum(1 for nr in b.network_requests if nr.tracker_name) if b else ""
                    ),
                    "before_technologies": _techs(b),
                    "before_consent_mode": b.consent_mode.observation_status if b else "",
                    "before_inconclusive_reason": (
                        b.inconclusive_reason.value if b and b.inconclusive_reason else ""
                    ),
                    "reject_status": r_sc.result_status.value if r_sc else "MISSING",
                    "reject_action": (
                        r_sc.interaction.action_performed if r_sc and r_sc.interaction else ""
                    ),
                    "reject_verification": (
                        r_sc.verification.status.value if r_sc and r_sc.verification else ""
                    ),
                    "reject_cookie_count": r_cnt,
                    "reject_post_consent_tracking_requests": _post_trk(r_sc),
                    "reject_technologies": _techs(r_sc),
                    "reject_consent_mode": r_sc.consent_mode.observation_status if r_sc else "",
                    "reject_inconclusive_reason": (
                        r_sc.inconclusive_reason.value if r_sc and r_sc.inconclusive_reason else ""
                    ),
                    "accept_status": a.result_status.value if a else "MISSING",
                    "accept_action": (
                        a.interaction.action_performed if a and a.interaction else ""
                    ),
                    "accept_verification": (
                        a.verification.status.value if a and a.verification else ""
                    ),
                    "accept_cookie_count": a_cnt,
                    "accept_post_consent_tracking_requests": _post_trk(a),
                    "accept_technologies": _techs(a),
                    "accept_consent_mode": a.consent_mode.observation_status if a else "",
                    "accept_inconclusive_reason": (
                        a.inconclusive_reason.value if a and a.inconclusive_reason else ""
                    ),
                    "cookie_delta_reject_vs_before": (
                        r_cnt - b_cnt if isinstance(r_cnt, int) and isinstance(b_cnt, int) else ""
                    ),
                    "cookie_delta_accept_vs_before": (
                        a_cnt - b_cnt if isinstance(a_cnt, int) and isinstance(b_cnt, int) else ""
                    ),
                    "any_inconclusive_or_failed": any_uncertain,
                }
            )

        written: dict[str, Path] = {}
        file_specs = [
            ("summary.csv", SUMMARY_COLUMNS, summary_rows),
            ("cookies.csv", COOKIE_COLUMNS, cookie_rows),
            ("network_requests.csv", NETWORK_COLUMNS, network_rows),
            ("tracker_detections.csv", TRACKER_COLUMNS, tracker_rows),
            ("consent_signals.csv", CONSENT_SIGNAL_COLUMNS, signal_rows),
            ("comparison.csv", COMPARISON_COLUMNS, comparison_rows),
        ]
        file_hashes: dict[str, str] = {}
        for fname, cols, data_rows in file_specs:
            fpath = safe_resolve_under(target_dir, fname)
            _write_csv(fpath, cols, data_rows)
            written[fname] = fpath
            file_hashes[fname] = compute_file_sha256(fpath)

        # Separate client-controlled mapping file when anonymise=True
        if anonymise:
            map_path = mapping_output_path or (
                target_dir.parent / f"anonymisation_map_{run.run_id}.csv"
            )
            _write_csv(
                map_path,
                [
                    "pseudonymous_id",
                    "website_id",
                    "original_url",
                    "normalised_url",
                    "registrable_domain",
                ],
                mapping_rows,
            )
            written["anonymisation_map"] = map_path

        # 7. manifest.json
        manifest = self._build_manifest(
            run=run,
            file_hashes=file_hashes,
            row_counts={fname: len(rows) for fname, _, rows in file_specs},
            anonymise=anonymise,
        )
        manifest_path = safe_resolve_under(target_dir, "manifest.json")
        manifest_path.write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        written["manifest.json"] = manifest_path
        return written

    @staticmethod
    def _build_manifest(
        *,
        run: AuditRunRecord,
        file_hashes: dict[str, str],
        row_counts: dict[str, int],
        anonymise: bool,
    ) -> dict[str, Any]:
        return {
            "schema_version": "1.0.0",
            "tool": "ConsentWatch",
            "exported_at_utc": format_utc_iso(utc_now()),
            "run_id": run.run_id,
            "run_status": run.status.value,
            "created_at_utc": format_utc_iso(run.created_at),
            "completed_at_utc": format_utc_iso(run.completed_at) if run.completed_at else None,
            "total_valid_websites": run.total_websites,
            "invalid_rows_count": run.invalid_rows_count,
            "duplicate_rows_count": run.duplicate_rows_count,
            "completed_scenarios": run.completed_scenarios,
            "inconclusive_scenarios": run.inconclusive_scenarios,
            "failed_scenarios": run.failed_scenarios,
            "skipped_scenarios": run.skipped_scenarios,
            "uk_environment_verification": (
                run.uk_check.model_dump(mode="json") if run.uk_check else None
            ),
            "config_snapshot": run.config_snapshot,
            "anonymised_export": anonymise,
            "anonymisation_transformations": (
                [
                    "website_id replaced with HMAC-SHA256 pseudonymous identifier (ANON_*)",
                    "original_url and final_url replaced with [ANONYMISED:ANON_*]",
                    "First-party registrable domains scrubbed in cookies, network requests, tracker targets, and consent signal evidence",
                    "Re-identification mapping stored separately under client control",
                ]
                if anonymise
                else []
            ),
            "disclaimer": RESEARCH_DISCLAIMER,
            "exported_files": {
                fname: {"sha256": file_hashes[fname], "rows": row_counts[fname]}
                for fname in file_hashes
            },
        }
