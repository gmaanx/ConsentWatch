# Test, Benchmark & Validation Report

**Date:** 2026-12-10  
**Environment:** Windows 10/11 (x64), Python 3.12.0, Playwright 1.65.3, Chromium 159.0.8154.6, Node.js v22.14.0  
**Scope Notice:** All integration, E2E, and benchmark results below were executed against **explicitly labelled controlled local engineering fixtures** (`tests/fixtures/local_test_server.py`). They represent **engineering verification only**, not client acceptance against the client's 10 authorised UK websites or 100-website research sample (which remain pending client-supplied URLs and UK execution infrastructure).

---

## 1. Static Analysis & Build Verification

| Tool | Scope | Result |
| :--- | :--- | :--- |
| `ruff check src api tests` | 40+ Python modules & tests | **PASS** — `All checks passed!` (0 errors) |
| `mypy src api` | 40 source modules (`src/`, `api/`) | **PASS** — `Success: no issues found in 40 source files` |
| `tsc -b && vite build` | React + TypeScript dashboard (`frontend/`) | **PASS** — 0 TypeScript errors; bundle built in `2.69s` (`10.39 kB` CSS, `198.82 kB` JS) |
| `consentwatch doctor` | Live runtime environment check | **PASS** — Python 3.12.0, writable output dir, 24 tracker rules (`2026.1`), Chromium `159.0.8154.6`; UK preflight honestly reported `UK_LOCATION_UNVERIFIED` (observed non-UK dev exit `VN`) |

---

## 2. Automated Test Suite Results (`pytest -s tests/`)

**Summary:** **28 passed, 0 failed** in `181.72s` (`0:03:01`).

### Unit Tests (`tests/unit/` — 16/16 PASSED)

- URL normalisation, missing scheme handling, default port stripping, IDNA handling, unsupported scheme & credential rejection.
- `NetworkSecurityPolicy` blocking `localhost`, `127.0.0.1`, `::1`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.169.254`, `metadata.google.internal`, `*.local`, single-label hosts, and `file://`.
- UTF-8 / UTF-8 BOM CSV parsing, duplicate detection preserving input order, stable website IDs, and invalid row isolation without crashing batches.
- Public-suffix-aware cookie party classification (`.co.uk` multi-part TLD accuracy).
- Cookie value redaction (`[REDACTED:len=N,sha256=...]`) and pre/post snapshot diffing (added, removed, changed, persisting).
- URL parameter sanitisation preserving approved consent/measurement parameters (`tid`, `en`, `gcs`, `gcd`) while redacting emails, JWTs, tokens, click IDs (`gclid`), and non-allowlisted params.
- CSV formula injection protection (`=`, `+`, `@`, non-numeric `-`), path traversal blocking (`safe_resolve_under`), deterministic HMAC-SHA256 pseudonymisation, and log secret scrubbing.
- CMP cookie parsers (`CookieYes`, `Cookiebot`, `OneTrust`).
- Tracker detection across GA4, Google Ads, Meta Pixel, Microsoft Clarity, Hotjar — distinguishing `SCRIPT_LOADED` vs `EVENT_OBSERVED` vs `COOKIE_OBSERVED` vs `REQUEST_FAILED_OR_BLOCKED`, avoiding false positives on `fonts.googleapis.com` / `maps.google.com`, and loading custom YAML rules (`examples/custom_tracker_rules.example.yaml`).
- Google Consent Mode decoding (`gcs`, `gcd` marked `INFERRED` / `UNSUPPORTED`, contradiction detection, cookieless ping note under denied `analytics_storage`).
- `ConsentVerificationEngine` verifying that button click + banner disappearance alone yields `UNVERIFIED` (`CONSENT_NOT_VERIFIED`), never `VERIFIED`.
- UK geolocation verifier with mocked `GB`, non-UK (`US`), and error responses.
- Full 6-CSV + `manifest.json` export, formula escaping in output files, and anonymised export with separate client-controlled key mapping.
- Navigation error mapping (`DNS_ERROR`, `TLS_ERROR`, `NETWORK_POLICY_BLOCKED`, `NAVIGATION_TIMEOUT`).

### Controlled Playwright Integration Tests (`tests/integration/` — 8/8 PASSED)

- **CookieYes** (`BEFORE`/`REJECT`/`ACCEPT`): Multi-signal detection, banner PNG screenshot capture, Google Consent Mode v2 default/update observation, verified reject/accept states, cookie redaction, post-accept GA4/Meta/Clarity/Hotjar detections.
- **Cookiebot** (`BEFORE`/`REJECT`/`ACCEPT`): Preference-panel customize workflow (unchecking non-essential categories + saving selection) verified via `window.Cookiebot.consent` and `CookieConsent` cookie.
- **OneTrust** (`BEFORE`/`REJECT`/`ACCEPT`): Preference Center disablement preserving Strictly Necessary group `C0001`, verified via `OnetrustActiveGroups` and `OptanonConsent`.
- **Complianz** (`BEFORE`/`REJECT`/`ACCEPT`): Deny/Accept verified via `cmplz_*` cookies and `window.cmplz_has_consent`.
- **Edge-case banners**: Delayed banner (`1.4s` JS render), embedded `<iframe>` banner, open Shadow DOM banner, and generic preference-panel-only banner — all discovered, interacted safely, verified, and honestly reported as `cmp_name = UNKNOWN`.
- **Safety & Inconclusive guards**:
  - Close-only banner (`×` button) refused to treat close as reject (`REJECT_OPTION_NOT_FOUND`).
  - Unverifiable banner (hides on click without state change) marked `INCONCLUSIVE` / `UNVERIFIED` / `CONSENT_NOT_VERIFIED`.
  - Contradictory banner (Reject sets granted flags) marked `INCONCLUSIVE` / `CONTRADICTORY` / `CONSENT_CONTRADICTORY`.
  - Missing banner marked `INCONCLUSIVE` / `NO_BANNER_OBSERVED` while preserving baseline cookies and screenshots.
  - CAPTCHA interstitial (`.cf-turnstile`) stopped immediately without bypassing (`CAPTCHA_DETECTED`).
  - HTTP `403` stopped immediately (`ACCESS_RESTRICTED`).
- **Context isolation**: Verified zero cookie and zero `localStorage` leakage between `BEFORE`, `REJECT`, and `ACCEPT` contexts.
- **Phase separation & live SSRF guard**: Verified `BEFORE_CONSENT`, `DURING_CONSENT`, and `AFTER_CONSENT` request phase tagging (`gcs=G100` vs `gcs=G111`), and verified Playwright `context.route` aborted navigation to `127.0.0.1` (`NETWORK_POLICY_BLOCKED`) when `allow_private_targets=False`.

### End-to-End, CLI, Resume/Retry & API Tests (`tests/e2e/` — 4/4 PASSED)

- **Batch + Resume + Retry + Benchmark**: 6 valid fixture sites + 1 invalid scheme row (18 scenarios, concurrency=2) completed cleanly, exported all 6 CSVs + `manifest.json` + >=12 real PNGs; simulated interruption resumed **only** the 1 missing scenario; simulated failure retried **only** the 1 failed scenario.
- **Strict UK mode**: Confirmed `StrictUKVerificationError` blocks audit execution when exit location is `UK_LOCATION_UNVERIFIED`.
- **CLI E2E**: Verified `consentwatch audit` followed by `consentwatch export --anonymise --zip` creates CSVs, anonymised CSVs, separate `anonymisation_map_<run_id>.csv`, and ZIP archive.
- **FastAPI Dashboard Backend E2E**: Verified `/api/health`, `/api/overview`, `/api/audits/preview` (SSRF rejection), `/api/audits/start`, 3-column `/api/audits/{run_id}/websites/{website_id}`, live PNG serving (verified PNG header bytes), path traversal `403/404` defence, filtered `/api/audits/{run_id}/reports`, and `summary.csv` / `comparison.csv` / `evidence.zip` / `anonymised.zip` downloads.

---

## 3. Measured Performance Benchmarks

Measured directly inside `tests/e2e/test_batch_resume_and_perf.py` using `psutil` and wall-clock `time.monotonic()` against controlled local fixtures (`concurrency=2`, `before_observation_s=0.5`, `post_consent_observation_s=0.5`, `banner_wait_ms=2500`, `per_domain_delay_s=0.1`, real PNG screenshots enabled):

| Metric | Measured Value |
| :--- | :--- |
| Batch size | 6 websites (18 isolated Chromium contexts) |
| Total batch wall time | **27.80 s** |
| Mean time per website (3 scenarios) | **4.63 s / website** |
| Mean time per isolated scenario | **1.54 s / scenario** |
| Python process RSS (before -> after) | **91.5 MB -> 93.1 MB** (+1.6 MB delta) |
| Transient failure recovery (`retry_run`) | Verified (1/1 targeted scenario recovered cleanly) |
| Interrupted batch resume (`resume_run`) | Verified (only 1 remaining scenario executed; 17 completed skipped) |

### Projected Duration for Live Production Research Runs (Estimated from Observation Windows)

Because production audits use longer observation windows (`before_observation_s=8`, `post_consent_observation_s=8`, `per_domain_delay_s=1.5`, plus live UK network latency ~2–6s per page load):
- Expect roughly **35–55 seconds per live website** across all 3 scenarios sequentially on one worker.
- At default `--concurrency 2`:
  - **10 authorised websites (30 scenarios):** ~3–5 minutes wall time.
  - **100 research websites (300 scenarios):** ~30–50 minutes wall time.
- Actual production timings depend on UK proxy latency, target site weight, and timeout frequency, and are recorded per scenario in `summary.csv` (`execution_duration_seconds`).

---

## 4. Client Validation Playbook (10 Authorised Websites -> 100 Websites)

### Step A: 10-Website Client Acceptance Validation (Milestone 2)

1. Execute on a UK VPS or with client-authorised UK proxy credentials in `.env`.
2. Run `consentwatch doctor` and verify `UK Browsing Preflight` reports **`VERIFIED_UK`** (`GB`).
3. Run the 10 client-authorised websites in strict UK mode:
   ```bash
   consentwatch audit --input client_10_authorised.csv --output output/ --concurrency 2 --strict-uk
   ```
4. Inspect `output/<run_id>/comparison.csv`, `summary.csv`, and banner/post-interaction PNG screenshots (or launch `consentwatch serve` and review the 3-column Website Audit Detail view for all 10 sites).
5. Tune any site-specific CMP selectors or custom tracker rules if any real-world CMP skin caused `REJECT_OPTION_NOT_FOUND` or `CONSENT_NOT_VERIFIED`, and re-run `consentwatch retry --run-id <RUN_ID> --include-inconclusive`.

### Step B: Scaling to 100 Websites for Anonymised Research (Milestone 3)

1. Validate the 100-URL CSV first (either via dashboard New Audit preview or a dry review of row counts).
2. Execute with conservative concurrency (`--concurrency 2`) and strict UK verification:
   ```bash
   consentwatch audit --input research_100.csv --output output/ --concurrency 2 --strict-uk
   ```
3. If any sites suffer transient timeouts, run:
   ```bash
   consentwatch retry --run-id <RUN_ID> --output output/ --failed-only --strict-uk
   ```
4. Export the anonymised research dataset (keeping `output/anonymisation_map_<RUN_ID>.csv` securely under client control):
   ```bash
   consentwatch export --run-id <RUN_ID> --output output/ --anonymise --zip
   ```
