"""Core domain models and enumerations for ConsentWatch."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    """Return current timezone-aware UTC datetime."""
    return datetime.now(UTC)


def format_utc_iso(dt: datetime | None) -> str:
    """Format a datetime as ISO 8601 UTC string with trailing Z."""
    if dt is None:
        return ""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


class ScenarioType(StrEnum):
    BEFORE = "BEFORE"
    REJECT = "REJECT"
    ACCEPT = "ACCEPT"


class ResultStatus(StrEnum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    INCONCLUSIVE = "INCONCLUSIVE"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"
    CANCELLED = "CANCELLED"


class InconclusiveReason(StrEnum):
    INVALID_URL = "INVALID_URL"
    NAVIGATION_TIMEOUT = "NAVIGATION_TIMEOUT"
    DNS_ERROR = "DNS_ERROR"
    TLS_ERROR = "TLS_ERROR"
    CAPTCHA_DETECTED = "CAPTCHA_DETECTED"
    ACCESS_RESTRICTED = "ACCESS_RESTRICTED"
    CMP_NOT_IDENTIFIED = "CMP_NOT_IDENTIFIED"
    NO_BANNER_OBSERVED = "NO_BANNER_OBSERVED"
    REJECT_OPTION_NOT_FOUND = "REJECT_OPTION_NOT_FOUND"
    ACCEPT_OPTION_NOT_FOUND = "ACCEPT_OPTION_NOT_FOUND"
    CONSENT_NOT_VERIFIED = "CONSENT_NOT_VERIFIED"
    CONSENT_CONTRADICTORY = "CONSENT_CONTRADICTORY"
    BROWSER_ERROR = "BROWSER_ERROR"
    UK_LOCATION_UNVERIFIED = "UK_LOCATION_UNVERIFIED"
    OBSERVATION_INCOMPLETE = "OBSERVATION_INCOMPLETE"
    NETWORK_POLICY_BLOCKED = "NETWORK_POLICY_BLOCKED"


class VerificationStatus(StrEnum):
    VERIFIED = "VERIFIED"
    PARTIALLY_VERIFIED = "PARTIALLY_VERIFIED"
    UNVERIFIED = "UNVERIFIED"
    CONTRADICTORY = "CONTRADICTORY"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class ConsentSignalState(StrEnum):
    GRANTED = "GRANTED"
    DENIED = "DENIED"
    NOT_OBSERVED = "NOT_OBSERVED"
    UNKNOWN = "UNKNOWN"
    CONTRADICTORY = "CONTRADICTORY"


class RequestPhase(StrEnum):
    BEFORE_CONSENT = "BEFORE_CONSENT"
    DURING_CONSENT = "DURING_CONSENT"
    AFTER_CONSENT = "AFTER_CONSENT"
    INITIAL_OBSERVATION = "INITIAL_OBSERVATION"


class ObservationCategory(StrEnum):
    SCRIPT_LOADED = "SCRIPT_LOADED"
    ENDPOINT_CONTACTED = "ENDPOINT_CONTACTED"
    EVENT_OBSERVED = "EVENT_OBSERVED"
    COOKIE_OBSERVED = "COOKIE_OBSERVED"
    PAGE_OBJECT_OBSERVED = "PAGE_OBJECT_OBSERVED"
    REQUEST_FAILED_OR_BLOCKED = "REQUEST_FAILED_OR_BLOCKED"


class ConfidenceLevel(StrEnum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"


class UKVerificationStatus(StrEnum):
    VERIFIED_UK = "VERIFIED_UK"
    NON_UK_EXIT = "NON_UK_EXIT"
    UK_LOCATION_UNVERIFIED = "UK_LOCATION_UNVERIFIED"
    SKIPPED = "SKIPPED"


class CookieParty(StrEnum):
    FIRST_PARTY = "FIRST_PARTY"
    THIRD_PARTY = "THIRD_PARTY"
    UNKNOWN = "UNKNOWN"


class EvidenceType(StrEnum):
    INITIAL_PAGE = "INITIAL_PAGE"
    COOKIE_BANNER = "COOKIE_BANNER"
    PRE_INTERACTION = "PRE_INTERACTION"
    POST_INTERACTION = "POST_INTERACTION"
    ERROR = "ERROR"


class WebsiteInput(BaseModel):
    """Validated website target from input CSV."""

    website_id: str
    original_url: str
    normalised_url: str
    registrable_domain: str
    row_number: int
    provided_id: str | None = None
    notes: str | None = None


class InvalidRowReport(BaseModel):
    """Details of a CSV row that failed validation without crashing the batch."""

    row_number: int
    raw_url: str
    provided_id: str | None = None
    reason: InconclusiveReason = InconclusiveReason.INVALID_URL
    error_message: str


class CSVValidationResult(BaseModel):
    """Full validation report for an input CSV file."""

    source_path: str
    total_rows: int
    valid_websites: list[WebsiteInput] = Field(default_factory=list)
    invalid_rows: list[InvalidRowReport] = Field(default_factory=list)
    duplicate_rows: list[InvalidRowReport] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class UKEnvironmentCheck(BaseModel):
    """Result of preflight UK IP geolocation verification."""

    status: UKVerificationStatus
    observed_country_code: str | None = None
    observed_country_name: str | None = None
    observed_region: str | None = None
    observed_city: str | None = None
    observed_ip_redacted: str | None = None
    provider: str
    verified_at: datetime = Field(default_factory=utc_now)
    via_proxy: bool = False
    locale_configured: str = "en-GB"
    timezone_configured: str = "Europe/London"
    error_detail: str | None = None


class CookieRecord(BaseModel):
    """Observed browser cookie captured via Playwright context API."""

    run_id: str
    website_id: str
    scenario: ScenarioType
    snapshot_label: str  # e.g., pre_interaction, post_interaction, final
    name: str
    value_redacted: str
    value_length: int
    value_sha256_prefix: str | None = None
    domain: str
    path: str
    expires_utc: str | None = None
    is_session: bool
    secure: bool
    http_only: bool
    same_site: str | None = None
    partition_key: str | None = None
    party: CookieParty = CookieParty.UNKNOWN
    classification: str = "UNKNOWN"  # Never assumes 1P=essential or 3P=non-essential
    collected_at: datetime = Field(default_factory=utc_now)


class CookieDiffSummary(BaseModel):
    """Comparison between pre-interaction and post-interaction cookie snapshots."""

    added: list[str] = Field(default_factory=list)
    removed: list[str] = Field(default_factory=list)
    changed: list[str] = Field(default_factory=list)
    persisting: list[str] = Field(default_factory=list)


class NetworkRequestRecord(BaseModel):
    """Captured network request metadata with phase and sanitisation."""

    request_id: str
    run_id: str
    website_id: str
    scenario: ScenarioType
    sanitised_url: str
    hostname: str
    path: str
    method: str
    resource_type: str
    timestamp: datetime = Field(default_factory=utc_now)
    response_status: int | None = None
    failed_reason: str | None = None
    phase: RequestPhase = RequestPhase.INITIAL_OBSERVATION
    frame_url_sanitised: str | None = None
    is_main_frame: bool = True
    redirected_from_url: str | None = None
    redirected_to_url: str | None = None
    tracker_name: str | None = None
    detection_rule_id: str | None = None
    observation_category: ObservationCategory | None = None
    consent_params_observed: dict[str, str] = Field(default_factory=dict)


class TrackerDetection(BaseModel):
    """Versioned tracking technology observation with explicit supporting evidence."""

    detection_id: str
    run_id: str
    website_id: str
    scenario: ScenarioType
    technology_name: str
    rule_id: str
    rule_version: str
    detection_method: str  # hostname_path, script_url, cookie_name, event_param, page_object
    observation_category: ObservationCategory
    phase: RequestPhase
    confidence: ConfidenceLevel
    evidence_summary: str
    matched_target: str  # sanitised URL, cookie name, or object path
    observed_at: datetime = Field(default_factory=utc_now)
    is_inferred: bool = False
    limitations_note: str | None = None


class ConsentSignalRecord(BaseModel):
    """Observable Google Consent Mode or CMP consent signal."""

    signal_id: str
    run_id: str
    website_id: str
    scenario: ScenarioType
    source: (
        str  # dataLayer_default, dataLayer_update, network_gcs, network_gcd, cmp_api, cmp_cookie
    )
    phase: RequestPhase
    timestamp: datetime = Field(default_factory=utc_now)
    analytics_storage: ConsentSignalState = ConsentSignalState.NOT_OBSERVED
    ad_storage: ConsentSignalState = ConsentSignalState.NOT_OBSERVED
    ad_user_data: ConsentSignalState = ConsentSignalState.NOT_OBSERVED
    ad_personalization: ConsentSignalState = ConsentSignalState.NOT_OBSERVED
    functionality_storage: ConsentSignalState = ConsentSignalState.NOT_OBSERVED
    personalization_storage: ConsentSignalState = ConsentSignalState.NOT_OBSERVED
    security_storage: ConsentSignalState = ConsentSignalState.NOT_OBSERVED
    raw_evidence_sanitised: str
    interpretation_status: str = "OBSERVED"  # OBSERVED, INFERRED, UNSUPPORTED
    notes: str | None = None


class ConsentModeSummary(BaseModel):
    """Aggregated Google Consent Mode observation summary for a scenario."""

    observation_status: str = (
        "NOT_OBSERVED"  # OBSERVED, PARTIAL_OR_INFERRED, CONTRADICTORY, NOT_OBSERVED
    )
    default_observed: bool = False
    update_observed: bool = False
    network_param_observed: bool = False
    cookieless_ping_note: str | None = None
    initial_states: dict[str, ConsentSignalState] = Field(default_factory=dict)
    post_interaction_states: dict[str, ConsentSignalState] = Field(default_factory=dict)
    signals: list[ConsentSignalRecord] = Field(default_factory=list)


class CMPDetectionResult(BaseModel):
    """Outcome of pluggable CMP platform identification."""

    cmp_name: str = "UNKNOWN"
    adapter_name: str = "none"
    confidence: ConfidenceLevel = ConfidenceLevel.UNKNOWN
    banner_observed: bool = False
    banner_selector: str | None = None
    banner_frame_url: str | None = None
    in_shadow_dom: bool = False
    in_iframe: bool = False
    evidence: list[str] = Field(default_factory=list)
    detected_at: datetime = Field(default_factory=utc_now)


class CMPInteractionResult(BaseModel):
    """Outcome of executing a reject or accept interaction on a CMP."""

    requested_action: str  # REJECT or ACCEPT
    action_performed: str  # e.g., direct_reject_button, preference_panel_disable_and_save, none
    clicked: bool = False
    used_preference_panel: bool = False
    selector_used: str | None = None
    element_label: str | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    banner_hidden_after: bool | None = None
    failure_reason: InconclusiveReason | None = None
    details: str | None = None


class ConsentVerificationResult(BaseModel):
    """Structured result from the independent Consent Verification Engine."""

    status: VerificationStatus = VerificationStatus.NOT_APPLICABLE
    requested_action: str
    actual_interaction: str
    verification_methods: list[str] = Field(default_factory=list)
    observed_evidence: list[str] = Field(default_factory=list)
    confidence: ConfidenceLevel = ConfidenceLevel.UNKNOWN
    uncertainty_reason: str | None = None
    inconclusive_reason: InconclusiveReason | None = None


class ScreenshotEvidence(BaseModel):
    """Metadata for a real browser screenshot saved to disk."""

    evidence_id: str
    run_id: str
    website_id: str
    scenario: ScenarioType
    evidence_type: EvidenceType
    relative_path: str
    sha256: str | None = None
    captured_at: datetime = Field(default_factory=utc_now)
    width: int | None = None
    height: int | None = None


class ScenarioAuditResult(BaseModel):
    """Complete result of auditing one website under one isolated scenario."""

    run_id: str
    website_id: str
    original_url: str
    final_url: str | None = None
    scenario: ScenarioType
    started_at: datetime = Field(default_factory=utc_now)
    completed_at: datetime | None = None
    duration_seconds: float = 0.0
    navigation_timestamp: datetime | None = None
    interaction_timestamp: datetime | None = None
    observation_window_seconds: float = 0.0
    uk_verification_status: UKVerificationStatus = UKVerificationStatus.UK_LOCATION_UNVERIFIED
    browser_version: str | None = None
    cmp_detection: CMPDetectionResult = Field(default_factory=CMPDetectionResult)
    interaction: CMPInteractionResult | None = None
    verification: ConsentVerificationResult | None = None
    cookies: list[CookieRecord] = Field(default_factory=list)
    cookie_diff: CookieDiffSummary | None = None
    network_requests: list[NetworkRequestRecord] = Field(default_factory=list)
    tracker_detections: list[TrackerDetection] = Field(default_factory=list)
    consent_mode: ConsentModeSummary = Field(default_factory=ConsentModeSummary)
    screenshots: list[ScreenshotEvidence] = Field(default_factory=list)
    result_status: ResultStatus = ResultStatus.PENDING
    inconclusive_reason: InconclusiveReason | None = None
    error_message: str | None = None
    visibility_limitations: list[str] = Field(default_factory=list)
    retry_count: int = 0


class AuditRunRecord(BaseModel):
    """Top-level audit batch run metadata."""

    run_id: str
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)
    completed_at: datetime | None = None
    status: ResultStatus = ResultStatus.PENDING
    input_csv_path: str
    output_dir: str
    total_websites: int = 0
    invalid_rows_count: int = 0
    duplicate_rows_count: int = 0
    completed_scenarios: int = 0
    inconclusive_scenarios: int = 0
    failed_scenarios: int = 0
    skipped_scenarios: int = 0
    uk_check: UKEnvironmentCheck | None = None
    config_snapshot: dict[str, Any] = Field(default_factory=dict)
    error_message: str | None = None
