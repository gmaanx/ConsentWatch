"""Extensible, versioned tracking technology detection engine."""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import yaml
from playwright.async_api import Page

from consentwatch.browser.network import CapturedRawRequest
from consentwatch.models import (
    ConfidenceLevel,
    CookieRecord,
    ObservationCategory,
    RequestPhase,
    ScenarioType,
    TrackerDetection,
    utc_now,
)

DEFAULT_RULES_PATH = Path(__file__).parent / "rules_default.yaml"


@dataclass
class CompiledTrackerRule:
    rule_id: str
    version: str
    technology: str
    method: str
    category: ObservationCategory
    confidence: ConfidenceLevel
    description: str
    host_patterns: tuple[re.Pattern[str], ...] = ()
    path_pattern: re.Pattern[str] | None = None
    query_param_regex: dict[str, re.Pattern[str]] | None = None
    cookie_pattern: re.Pattern[str] | None = None
    page_object: str | None = None
    is_inferred: bool = False


class TrackerDetector:
    """Evaluates versioned tracking rules against network requests, cookies, and page objects."""

    def __init__(self, custom_rules_path: Path | None = None) -> None:
        self.rules_version = "unknown"
        self.limitations_note = (
            "Client-side observation only; server-side tagging and first-party proxying "
            "may not be observable."
        )
        self.rules: list[CompiledTrackerRule] = []
        self._load_file(DEFAULT_RULES_PATH)
        if custom_rules_path is not None:
            self._load_file(custom_rules_path, allow_override=True)

    def _load_file(self, path: Path, allow_override: bool = False) -> None:
        if not path.exists():
            raise FileNotFoundError(f"Tracker rules file not found: {path}")
        raw_text = path.read_text(encoding="utf-8")
        if path.suffix.lower() == ".json":
            data = json.loads(raw_text)
        else:
            data = yaml.safe_load(raw_text) or {}

        if not isinstance(data, dict) or "rules" not in data:
            raise ValueError(f"Tracker rules file '{path}' must define a 'rules' list.")

        if not allow_override:
            self.rules_version = str(data.get("rules_version", self.rules_version))
        if data.get("limitations_note"):
            self.limitations_note = str(data["limitations_note"])

        by_id = {r.rule_id: r for r in self.rules}
        for item in data["rules"]:
            compiled = self._compile_rule(item)
            by_id[compiled.rule_id] = compiled
        self.rules = list(by_id.values())

    @staticmethod
    def _compile_rule(item: dict[str, Any]) -> CompiledTrackerRule:
        host_pats = tuple(re.compile(p, re.IGNORECASE) for p in item.get("host_patterns", []))
        path_pat = (
            re.compile(item["path_pattern"], re.IGNORECASE) if item.get("path_pattern") else None
        )
        q_pats = (
            {k.lower(): re.compile(v, re.IGNORECASE) for k, v in item["query_param_regex"].items()}
            if item.get("query_param_regex")
            else None
        )
        cookie_pat = (
            re.compile(item["cookie_pattern"], re.IGNORECASE)
            if item.get("cookie_pattern")
            else None
        )
        return CompiledTrackerRule(
            rule_id=str(item["rule_id"]),
            version=str(item.get("version", "1.0.0")),
            technology=str(item["technology"]),
            method=str(item["method"]),
            category=ObservationCategory(item["category"]),
            confidence=ConfidenceLevel(item.get("confidence", "MEDIUM")),
            description=str(item.get("description", "")),
            host_patterns=host_pats,
            path_pattern=path_pat,
            query_param_regex=q_pats,
            cookie_pattern=cookie_pat,
            page_object=str(item["page_object"]) if item.get("page_object") else None,
            is_inferred=bool(item.get("is_inferred", False)),
        )

    def _match_network_rule(
        self, rule: CompiledTrackerRule, hostname: str, path: str, query_dict: dict[str, str]
    ) -> bool:
        if rule.method not in {"script_url", "hostname_path", "event_param"}:
            return False
        if rule.host_patterns and not any(p.search(hostname) for p in rule.host_patterns):
            return False
        if rule.path_pattern and not rule.path_pattern.search(path):
            return False
        if rule.query_param_regex:
            for key, pat in rule.query_param_regex.items():
                val = query_dict.get(key)
                if val is None or not pat.search(val):
                    return False
        return True

    def detect_from_network(
        self,
        entries: list[CapturedRawRequest],
        *,
        run_id: str,
        website_id: str,
        scenario: ScenarioType,
    ) -> list[TrackerDetection]:
        """Match captured network requests against network rules, annotating records in-place."""
        detections: list[TrackerDetection] = []
        network_rules = [
            r for r in self.rules if r.method in {"script_url", "hostname_path", "event_param"}
        ]

        for entry in entries:
            rec = entry.record
            try:
                parts = urlsplit(entry.raw_url)
            except ValueError:
                continue
            hostname = (parts.hostname or "").lower()
            path = parts.path or "/"
            query_dict = {k.lower(): v for k, v in parse_qsl(parts.query, keep_blank_values=True)}

            for rule in network_rules:
                if not self._match_network_rule(rule, hostname, path, query_dict):
                    continue

                category = rule.category
                if rec.failed_reason:
                    category = ObservationCategory.REQUEST_FAILED_OR_BLOCKED

                rec.tracker_name = rule.technology
                rec.detection_rule_id = rule.rule_id
                rec.observation_category = category

                status_txt = (
                    f"failed ({rec.failed_reason})"
                    if rec.failed_reason
                    else f"HTTP {rec.response_status}"
                    if rec.response_status
                    else "status unobserved"
                )
                detections.append(
                    TrackerDetection(
                        detection_id=f"det_{uuid.uuid4().hex[:14]}",
                        run_id=run_id,
                        website_id=website_id,
                        scenario=scenario,
                        technology_name=rule.technology,
                        rule_id=rule.rule_id,
                        rule_version=rule.version,
                        detection_method=rule.method,
                        observation_category=category,
                        phase=rec.phase,
                        confidence=rule.confidence,
                        evidence_summary=f"{rule.description} [{rec.method} {status_txt}]",
                        matched_target=rec.sanitised_url,
                        observed_at=rec.timestamp,
                        is_inferred=rule.is_inferred,
                        limitations_note=self.limitations_note,
                    )
                )
                # Stop at the first (most specific) matching rule for this request
                break

        return detections

    def detect_from_cookies(
        self,
        cookies: list[CookieRecord],
        *,
        run_id: str,
        website_id: str,
        scenario: ScenarioType,
    ) -> list[TrackerDetection]:
        """Match observed cookies against cookie-based tracker rules."""
        detections: list[TrackerDetection] = []
        cookie_rules = [r for r in self.rules if r.method == "cookie_name" and r.cookie_pattern]
        seen_keys: set[tuple[str, str, str]] = set()

        for ck in cookies:
            phase = (
                RequestPhase.BEFORE_CONSENT
                if ck.snapshot_label == "pre_interaction"
                else RequestPhase.AFTER_CONSENT
                if ck.snapshot_label in {"post_interaction", "final"}
                and scenario != ScenarioType.BEFORE
                else RequestPhase.INITIAL_OBSERVATION
            )
            for rule in cookie_rules:
                if rule.cookie_pattern and rule.cookie_pattern.search(ck.name):
                    ck.classification = f"OBSERVED_TRACKING_RELATED:{rule.technology}"
                    dedup_key = (rule.rule_id, ck.name, phase.value)
                    if dedup_key in seen_keys:
                        continue
                    seen_keys.add(dedup_key)
                    detections.append(
                        TrackerDetection(
                            detection_id=f"det_{uuid.uuid4().hex[:14]}",
                            run_id=run_id,
                            website_id=website_id,
                            scenario=scenario,
                            technology_name=rule.technology,
                            rule_id=rule.rule_id,
                            rule_version=rule.version,
                            detection_method="cookie_name",
                            observation_category=ObservationCategory.COOKIE_OBSERVED,
                            phase=phase,
                            confidence=rule.confidence,
                            evidence_summary=f"{rule.description} (cookie '{ck.name}' on {ck.domain}, snapshot={ck.snapshot_label})",
                            matched_target=f"{ck.name}@{ck.domain}",
                            observed_at=ck.collected_at,
                            is_inferred=rule.is_inferred,
                            limitations_note=self.limitations_note,
                        )
                    )
                    break
        return detections

    async def detect_from_page_objects(
        self,
        page: Page,
        *,
        run_id: str,
        website_id: str,
        scenario: ScenarioType,
        phase: RequestPhase,
    ) -> list[TrackerDetection]:
        """Safely probe presence of documented global page objects (read-only)."""
        page_rules = [r for r in self.rules if r.method == "page_object" and r.page_object]
        if not page_rules:
            return []

        object_names = [r.page_object for r in page_rules if r.page_object]
        try:
            present_map: dict[str, str] = await page.evaluate(
                """(names) => {
                    const out = {};
                    for (const name of names) {
                        const val = window[name];
                        if (typeof val !== 'undefined' && val !== null) {
                            out[name] = typeof val;
                        }
                    }
                    return out;
                }""",
                object_names,
            )
        except Exception:  # noqa: BLE001
            return []

        detections: list[TrackerDetection] = []
        now = utc_now()
        for rule in page_rules:
            if rule.page_object and rule.page_object in present_map:
                detections.append(
                    TrackerDetection(
                        detection_id=f"det_{uuid.uuid4().hex[:14]}",
                        run_id=run_id,
                        website_id=website_id,
                        scenario=scenario,
                        technology_name=rule.technology,
                        rule_id=rule.rule_id,
                        rule_version=rule.version,
                        detection_method="page_object",
                        observation_category=ObservationCategory.PAGE_OBJECT_OBSERVED,
                        phase=phase,
                        confidence=rule.confidence,
                        evidence_summary=(
                            f"{rule.description} (window.{rule.page_object} type={present_map[rule.page_object]})"
                        ),
                        matched_target=f"window.{rule.page_object}",
                        observed_at=now,
                        is_inferred=rule.is_inferred,
                        limitations_note=self.limitations_note,
                    )
                )
        return detections
