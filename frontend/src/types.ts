export interface UKEnvironmentCheck {
  status: 'VERIFIED_UK' | 'NON_UK_EXIT' | 'UK_LOCATION_UNVERIFIED' | 'SKIPPED';
  observed_country_code: string | null;
  observed_country_name: string | null;
  observed_region: string | null;
  observed_city: string | null;
  observed_ip_redacted: string | null;
  provider: string;
  verified_at: string;
  via_proxy: boolean;
  locale_configured: string;
  timezone_configured: string;
  error_detail: string | null;
}

export interface AuditRunRecord {
  run_id: string;
  created_at: string;
  updated_at: string;
  completed_at: string | null;
  status: string;
  input_csv_path: string;
  output_dir: string;
  total_websites: number;
  invalid_rows_count: number;
  duplicate_rows_count: number;
  completed_scenarios: number;
  inconclusive_scenarios: number;
  failed_scenarios: number;
  skipped_scenarios: number;
  uk_check: UKEnvironmentCheck | null;
  config_snapshot: Record<string, unknown>;
  error_message: string | null;
  is_active?: boolean;
}

export interface OverviewResponse {
  stats: {
    total_websites: number;
    completed_scenarios: number;
    inconclusive_scenarios: number;
    failed_scenarios: number;
    skipped_scenarios: number;
    detected_cmps: Array<{ name: string; websites: number }>;
    observed_trackers: Array<{ name: string; websites: number }>;
  };
  recent_runs: AuditRunRecord[];
  latest_uk_check: UKEnvironmentCheck | null;
  active_run_ids: string[];
}

export interface WebsiteInput {
  website_id: string;
  original_url: string;
  normalised_url: string;
  registrable_domain: string;
  row_number: number;
  provided_id: string | null;
  notes: string | null;
}

export interface InvalidRowReport {
  row_number: number;
  raw_url: string;
  provided_id: string | null;
  reason: string;
  error_message: string;
}

export interface CSVValidationResult {
  source_path: string;
  total_rows: number;
  valid_websites: WebsiteInput[];
  invalid_rows: InvalidRowReport[];
  duplicate_rows: InvalidRowReport[];
  warnings: string[];
}

export interface CookieRecord {
  snapshot_label: string;
  name: string;
  value_redacted: string;
  value_length: number;
  domain: string;
  path: string;
  expires_utc: string | null;
  is_session: boolean;
  secure: boolean;
  http_only: boolean;
  same_site: string | null;
  party: string;
  classification: string;
}

export interface NetworkRequestRecord {
  request_id: string;
  sanitised_url: string;
  hostname: string;
  path: string;
  method: string;
  resource_type: string;
  timestamp: string;
  response_status: number | null;
  failed_reason: string | null;
  phase: string;
  tracker_name: string | null;
  detection_rule_id: string | null;
  observation_category: string | null;
  consent_params_observed: Record<string, string>;
}

export interface TrackerDetection {
  detection_id: string;
  technology_name: string;
  rule_id: string;
  rule_version: string;
  detection_method: string;
  observation_category: string;
  phase: string;
  confidence: string;
  evidence_summary: string;
  matched_target: string;
  is_inferred: boolean;
}

export interface ConsentSignalRecord {
  signal_id: string;
  source: string;
  phase: string;
  timestamp: string;
  analytics_storage: string;
  ad_storage: string;
  ad_user_data: string;
  ad_personalization: string;
  functionality_storage: string;
  personalization_storage: string;
  security_storage: string;
  raw_evidence_sanitised: string;
  interpretation_status: string;
  notes: string | null;
}

export interface ScreenshotEvidence {
  evidence_id: string;
  evidence_type: string;
  relative_path: string;
  sha256: string | null;
  captured_at: string;
  width: number | null;
  height: number | null;
  url?: string;
}

export interface ScenarioAuditResult {
  run_id: string;
  website_id: string;
  original_url: string;
  final_url: string | null;
  scenario: 'BEFORE' | 'REJECT' | 'ACCEPT';
  started_at: string;
  completed_at: string | null;
  duration_seconds: number;
  uk_verification_status: string;
  browser_version: string | null;
  cmp_detection: {
    cmp_name: string;
    adapter_name: string;
    confidence: string;
    banner_observed: boolean;
    banner_selector: string | null;
    in_iframe: boolean;
    in_shadow_dom: boolean;
    evidence: string[];
  };
  interaction: {
    requested_action: string;
    action_performed: string;
    clicked: boolean;
    used_preference_panel: boolean;
    element_label: string | null;
    banner_hidden_after: boolean | null;
    failure_reason: string | null;
    details: string | null;
  } | null;
  verification: {
    status: string;
    requested_action: string;
    actual_interaction: string;
    verification_methods: string[];
    observed_evidence: string[];
    confidence: string;
    uncertainty_reason: string | null;
    inconclusive_reason: string | null;
  } | null;
  cookies: CookieRecord[];
  cookie_diff: {
    added: string[];
    removed: string[];
    changed: string[];
    persisting: string[];
  } | null;
  network_requests: NetworkRequestRecord[];
  tracker_detections: TrackerDetection[];
  consent_mode: {
    observation_status: string;
    default_observed: boolean;
    update_observed: boolean;
    network_param_observed: boolean;
    cookieless_ping_note: string | null;
    initial_states: Record<string, string>;
    post_interaction_states: Record<string, string>;
    signals: ConsentSignalRecord[];
  };
  screenshots: ScreenshotEvidence[];
  result_status: string;
  inconclusive_reason: string | null;
  error_message: string | null;
  visibility_limitations: string[];
}

export interface AuditDetailResponse {
  run: AuditRunRecord;
  is_active: boolean;
  websites: WebsiteInput[];
  invalid_rows: InvalidRowReport[];
  scenarios: ScenarioAuditResult[];
}

export interface WebsiteDetailResponse {
  run: AuditRunRecord;
  website: WebsiteInput;
  scenarios: {
    BEFORE: ScenarioAuditResult | null;
    REJECT: ScenarioAuditResult | null;
    ACCEPT: ScenarioAuditResult | null;
  };
}

export interface ExecutionLogEntry {
  id: number;
  run_id: string;
  timestamp: string;
  level: string;
  website_id: string | null;
  scenario: string | null;
  message: string;
}

export interface ReportRow {
  run_id: string;
  website_id: string;
  original_url: string;
  final_url: string | null;
  scenario: string;
  cmp_name: string;
  cmp_confidence: string;
  banner_observed: boolean;
  consent_action: string;
  verification_status: string;
  cookie_count: number;
  tracking_request_count: number;
  detected_technologies: string[];
  consent_mode_status: string;
  result_status: string;
  inconclusive_reason: string | null;
  duration_seconds: number;
}
