# ConsentWatch Output Data Dictionary

All CSV files are UTF-8 encoded, follow RFC 4180 escaping, use UTC ISO 8601 timestamps (`YYYY-MM-DDTHH:MM:SS.ffffffZ`), apply spreadsheet formula injection protection (leading `=`, `+`, `@`, `\t`, `\r`, and non-numeric `-` values are prefixed with `'`), and join cleanly on `(run_id, website_id, scenario)`.

Missing or unobserved values are explicitly represented as empty strings (`""`) for optional fields or structured tokens (`UNKNOWN`, `NOT_OBSERVED`, `NOT_APPLICABLE`) for categorical fields.

---

## 1. `summary.csv`

One row per `(website_id, scenario)` (plus `SKIPPED` rows for invalid input CSV entries).

| Column | Type | Description |
| :--- | :--- | :--- |
| `run_id` | string | Unique audit batch identifier (e.g., `run_20261210T162000Z_a1b2c3`). |
| `website_id` | string | Stable website identifier (client-supplied or deterministic slug + hash; `ANON_*` in anonymised exports). |
| `original_url` | string | Normalised target URL from input CSV (`[ANONYMISED:ANON_*]` when anonymised). |
| `final_url` | string | Final browser URL after HTTP/JS redirects. |
| `scenario` | enum | `BEFORE`, `REJECT`, or `ACCEPT`. |
| `timestamp_utc` | ISO 8601 | Scenario completion timestamp (UTC). |
| `uk_verification_status` | enum | `VERIFIED_UK` or `UK_LOCATION_UNVERIFIED`. |
| `cmp_name` | string | Detected CMP (`CookieYes`, `Cookiebot`, `OneTrust`, `Complianz`, or `UNKNOWN`). |
| `cmp_confidence` | enum | `HIGH`, `MEDIUM`, `LOW`, or `UNKNOWN`. |
| `banner_observed` | bool | `true` if a visible consent banner was detected, else `false`. |
| `consent_action` | string | Actual action performed (`NONE`, `direct_reject_button`, `direct_accept_button`, `preference_panel_reject_all`, `preference_panel_disable_and_save`, `none`). |
| `consent_verification_status` | enum | `VERIFIED`, `PARTIALLY_VERIFIED`, `UNVERIFIED`, `CONTRADICTORY`, or `NOT_APPLICABLE`. |
| `cookie_count` | int | Distinct cookie count in final snapshot `(name, domain, path)`. |
| `tracking_request_count` | int | Number of captured network requests matching a tracker rule. |
| `detected_technologies` | string | Semicolon-separated list of distinct tracking technologies observed (across network, cookies, and page objects). |
| `consent_mode_observation_status` | enum | `OBSERVED`, `PARTIAL_OR_INFERRED`, `CONTRADICTORY`, or `NOT_OBSERVED`. |
| `screenshot_path` | string | Relative POSIX path to primary evidence PNG under `output/<run_id>/`. |
| `result_status` | enum | `COMPLETED`, `INCONCLUSIVE`, `FAILED`, `SKIPPED`, or `CANCELLED`. |
| `inconclusive_reason` | enum | Machine-readable reason code (e.g., `NO_BANNER_OBSERVED`, `CONSENT_NOT_VERIFIED`, `CAPTCHA_DETECTED`, `ACCESS_RESTRICTED`, `REJECT_OPTION_NOT_FOUND`, `DNS_ERROR`). |
| `execution_duration_seconds` | float | Total wall-clock seconds spent executing this isolated scenario. |
| `error_message` | string | Diagnostic explanation for inconclusive or failed outcomes. |

---

## 2. `comparison.csv`

One row per valid website joining `BEFORE`, `REJECT`, and `ACCEPT` side-by-side for research analysis.

Includes `run_id`, `website_id`, `original_url`, `uk_verification_status`, `cmp_name`, `cmp_confidence`, per-scenario status/action/verification/cookie counts/technologies/Consent Mode/inconclusive reasons, plus:

- `reject_post_consent_tracking_requests`: Tracker requests occurring **only** in `AFTER_CONSENT` phase during `REJECT`.
- `accept_post_consent_tracking_requests`: Tracker requests occurring **only** in `AFTER_CONSENT` phase during `ACCEPT`.
- `cookie_delta_reject_vs_before`: `reject_cookie_count - before_cookie_count`.
- `cookie_delta_accept_vs_before`: `accept_cookie_count - before_cookie_count`.
- `any_inconclusive_or_failed`: `true` if any of the three scenarios ended `INCONCLUSIVE` or `FAILED`.

---

## 3. `cookies.csv`

One row per observed cookie per snapshot (`pre_interaction` and `final`).

| Column | Description |
| :--- | :--- |
| `run_id`, `website_id`, `scenario` | Foreign join keys. |
| `snapshot_label` | `pre_interaction` (before clicking Reject/Accept) or `final` (end of observation window). |
| `cookie_name` | Cookie name. |
| `value_redacted` | Redacted descriptor `[REDACTED:len=N,sha256=10chars]` by default. |
| `value_length` | Raw byte/character length before redaction. |
| `value_sha256_prefix` | First 10 hex characters of SHA-256 hash of raw value (enables change detection without exposing secrets). |
| `domain`, `path`, `expires_utc`, `is_session` | Cookie scope and lifetime attributes. |
| `secure`, `http_only`, `same_site`, `partition_key` | Browser security and CHIPS partitioning attributes (where exposed by Playwright). |
| `party` | Public-suffix-aware classification: `FIRST_PARTY`, `THIRD_PARTY`, or `UNKNOWN`. |
| `classification` | Conservative classification: `OBSERVED_CONSENT_PREFERENCE`, `OBSERVED_TRACKING_RELATED:<Tech>`, or `UNKNOWN`. First-party cookies are **never** assumed essential. |
| `collected_at_utc` | Snapshot capture timestamp (UTC). |

---

## 4. `network_requests.csv`

One row per observed HTTP/HTTPS request across main and accessible child frames.

Key fields: `request_id`, `timestamp_utc`, `phase` (`INITIAL_OBSERVATION`, `BEFORE_CONSENT`, `DURING_CONSENT`, `AFTER_CONSENT`), `method`, `resource_type`, `hostname`, `path`, `sanitised_url`, `response_status`, `failed_reason`, `is_main_frame`, `frame_url_sanitised`, `redirected_from_url`, `redirected_to_url`, `tracker_name`, `detection_rule_id`, `observation_category`, `consent_params_observed` (JSON dict of approved measurement/consent query parameters such as `gcs`, `gcd`, `npa`, `tid`, `en`, `ev`).

---

## 5. `tracker_detections.csv`

One row per versioned rule match across network requests, cookies, and page objects.

Distinguishes `observation_category`:
- `SCRIPT_LOADED` — Loader JS fetched (e.g., `gtag/js?id=G-...`, `fbevents.js`).
- `ENDPOINT_CONTACTED` — Telemetry endpoint reached without an explicit event parameter.
- `EVENT_OBSERVED` — Telemetry request carrying an event parameter (e.g., `/g/collect?...&en=page_view`, `/tr?ev=PageView`).
- `COOKIE_OBSERVED` — Documented tracker cookie present (e.g., `_ga`, `_fbp`, `_clck`, `_hjSession*`).
- `PAGE_OBJECT_OBSERVED` — Documented global JS object present (`window.fbq`, `window.clarity`, `window.hj`).
- `REQUEST_FAILED_OR_BLOCKED` — Request matched a tracker rule but failed or was blocked before completing.

---

## 6. `consent_signals.csv`

One row per observed Google Consent Mode signal (`dataLayer_default`, `dataLayer_update`, `dataLayer_event`, `network_gcs`, `network_gcd`, `network_npa`).

Columns cover all 7 storage types (`analytics_storage`, `ad_storage`, `ad_user_data`, `ad_personalization`, `functionality_storage`, `personalization_storage`, `security_storage`) with states `GRANTED`, `DENIED`, `NOT_OBSERVED`, `UNKNOWN`, or `CONTRADICTORY`, alongside `interpretation_status` (`OBSERVED`, `INFERRED`, or `UNSUPPORTED`) and `raw_evidence_sanitised`.

---

## 7. `manifest.json` & Anonymised Exports

`manifest.json` records run metadata, UK geolocation verification details, sanitised config snapshot (never credentials), SHA-256 checksums and row counts of every CSV, research disclaimer, and (when anonymised) the exact list of anonymisation transformations applied.

When exported with `--anonymise`:
- Every `website_id` is replaced with a deterministic HMAC-SHA256 pseudonym (`ANON_<12HEX>`).
- `original_url` and `final_url` become `[ANONYMISED:ANON_<12HEX>]`.
- First-party registrable domains are scrubbed from cookies, network URLs, tracker targets, and consent signal evidence.
- The re-identification key table (`anonymisation_map_<run_id>.csv`) is written **separately** outside the research bundle under client control and is git-ignored.
