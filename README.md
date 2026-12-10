# ConsentWatch — Cookie Consent & Tracking Audit Engine

ConsentWatch is a modular, production-grade Python & Playwright automation engine built for conducting reproducible cookie consent and tracking behaviour research across websites under UK browsing conditions.

For every website in an input CSV, ConsentWatch executes **three strictly isolated browser scenarios** using fresh Playwright browser contexts (zero shared cookies, localStorage, sessionStorage, IndexedDB, service workers, or cached consent state):

1. **Scenario A — `BEFORE`**: Navigates, waits for the configured observation window, captures the banner (if visible), and records baseline cookies, network requests, tracking technologies, and Google Consent Mode signals **without interacting** with the banner.
2. **Scenario B — `REJECT`**: Navigates in a fresh context, captures pre-interaction evidence, executes the CMP's rejection workflow (direct Reject All or preference-panel non-essential disablement while preserving strictly necessary cookies), verifies the resulting consent state independently, and observes post-consent behaviour.
3. **Scenario C — `ACCEPT`**: Navigates in a fresh context, executes Accept All, verifies the resulting consent state independently, and observes post-consent behaviour.

> **Research Integrity Notice:** ConsentWatch observes and documents client-side technical browser behaviour only. It does **not** make legal or GDPR/PECR compliance determinations, never fabricates evidence, never bypasses CAPTCHAs or access restrictions, and never marks a consent interaction verified merely because a button was clicked or a banner disappeared.

---

## Key Capabilities

- **Validated CSV Pipeline (`src/consentwatch/validation/`)**: UTF-8 / UTF-8 BOM support, URL normalisation, missing-scheme handling, duplicate detection, stable website IDs, invalid row isolation, and strict SSRF / private-network / redirect protection (`src/consentwatch/security/network_policy.py`).
- **UK Browsing Environment Verification (`src/consentwatch/browser/uk_verifier.py`)**: Configures `en-GB` / `Europe/London` plus optional environment-managed UK proxy, and runs an explicit IP geolocation preflight check recording observed exit country, provider, timestamp, and verification status (`VERIFIED_UK` vs `UK_LOCATION_UNVERIFIED`) with `--strict-uk` enforcement.
- **Pluggable CMP Adapters (`src/consentwatch/cmp/`)**: Built-in multi-signal adapters for **CookieYes**, **Cookiebot**, **OneTrust**, **Complianz**, and a strict **Generic fallback** (`cmp_name="UNKNOWN"`), supporting delayed banners, accessible iframes, open Shadow DOM, and preference panels without ever confusing a banner close icon (`×`) with cookie rejection.
- **Independent Consent Verification Engine (`src/consentwatch/cmp/verifier.py`)**: Synthesizes CMP JS APIs, parsed consent cookies, consent-related storage changes, and Google Consent Mode updates (treating banner disappearance strictly as supporting evidence) into `VERIFIED`, `PARTIALLY_VERIFIED`, `UNVERIFIED`, `CONTRADICTORY`, or `NOT_APPLICABLE`.
- **Cookie & Phase-Separated Network Capture (`src/consentwatch/browser/`)**: Public-suffix-aware first-party / third-party classification, pre/post cookie snapshots and diffs, cookie value redaction by default, pre-navigation network listeners distinguishing `BEFORE_CONSENT`, `DURING_CONSENT`, and `AFTER_CONSENT`, and URL query parameter sanitisation.
- **Extensible, Versioned Tracker Registry (`src/consentwatch/trackers/`)**: Built-in versioned YAML rules for **Google Analytics 4**, **Google Ads**, **Meta Pixel**, **Microsoft Clarity**, **Hotjar** (plus GTM, TikTok Pixel, LinkedIn Insight Tag), distinguishing `SCRIPT_LOADED`, `ENDPOINT_CONTACTED`, `EVENT_OBSERVED`, `COOKIE_OBSERVED`, `PAGE_OBJECT_OBSERVED`, and `REQUEST_FAILED_OR_BLOCKED`, with client-extensible custom YAML overrides.
- **Google Consent Mode v1/v2 Observer (`src/consentwatch/consent_mode/`)**: Observes all 7 storage types via read-only `window.dataLayer` hooks and network parameters (`gcs`, `gcd`, `npa`), separating `OBSERVED` vs `INFERRED` vs `UNSUPPORTED` signals and explicitly annotating cookieless pings under denied consent.
- **Batch Resilience & SQLite Persistence (`src/consentwatch/scenarios/`, `storage/`)**: Bounded concurrency (default 2 websites), per-domain rate limiting, bounded retries for transient faults only, graceful cancellation, incremental SQLite persistence (`WAL` mode), `resume`, and targeted `retry`.
- **Research-Ready CSV Deliverables & Anonymisation (`src/consentwatch/reporting/`)**: Exports `summary.csv`, `comparison.csv`, `cookies.csv`, `network_requests.csv`, `tracker_detections.csv`, `consent_signals.csv`, `manifest.json`, real PNG screenshots with SHA-256 hashes, formula-injection protection, ZIP evidence archives, and HMAC-SHA256 anonymised research exports with a separate client-controlled key map.
- **Optional Local Research Dashboard (`api/`, `frontend/`)**: Completely decoupled from the core CLI engine; FastAPI backend bound strictly to `127.0.0.1` + React/TypeScript light research UI with Overview, New Audit (CSV preview), Live Execution (SSE), 3-column Website Audit Detail (with real screenshots), and filterable Reports/Exports.

---

## Repository Structure

```text
ConsentWatch/
├── src/consentwatch/
│   ├── models.py               # Core Pydantic v2 domain models & machine-readable enums
│   ├── cli.py                  # Independent Typer CLI (doctor, audit, resume, retry, export, prune, serve)
│   ├── config/                 # Settings (.env, YAML/JSON config, SecretStr proxy handling)
│   ├── security/               # SSRF/network policy, redaction, CSV formula defence, secret-scrubbing logs
│   ├── validation/             # UTF-8/BOM CSV loader, URL normaliser, duplicate & ID stability
│   ├── browser/                # Playwright lifecycle, isolated contexts, cookies, network collector, UK verifier
│   ├── cmp/                    # CookieYes, Cookiebot, OneTrust, Complianz, Generic adapters + ConsentVerificationEngine
│   ├── trackers/               # rules_default.yaml + versioned TrackerDetector
│   ├── consent_mode/           # Google Consent Mode v1/v2 observer (7 storage types, dataLayer + gcs/gcd/npa)
│   ├── evidence/               # Organised PNG screenshot capture, SHA-256 hashing, ZIP archive, retention prune
│   ├── scenarios/              # ScenarioRunner (BEFORE/REJECT/ACCEPT) & BatchAuditOrchestrator
│   ├── storage/                # Thread-safe SQLite repository (WAL mode) for resumability & reporting
│   └── reporting/              # 6 research CSVs, manifest.json, and anonymisation exporter
├── api/                        # Optional local FastAPI dashboard API (127.0.0.1)
├── frontend/                   # Optional React + TypeScript + Vite research dashboard
├── tests/
│   ├── unit/                   # 16 deterministic unit tests
│   ├── integration/            # 8 controlled Playwright integration tests across CMPs & edge cases
│   ├── fixtures/               # Explicitly labelled local engineering test server
│   └── e2e/                    # 4 E2E batch, resume, retry, CLI, strict-UK, API & benchmark tests
├── examples/                   # Sample CSV, config YAML, and custom tracker rules YAML
├── docs/                       # Full handover documentation + editable architecture.drawio
├── output/                     # Runtime output directory (git-ignored except .gitkeep)
├── .env.example
├── pyproject.toml
└── README.md
```

---

## Exact Installation & Quick Start

### 1. Install (Python 3.11+ / 3.12 recommended)

Using standard `venv` + `pip` (Windows PowerShell):

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[api,dev]"
python -m playwright install chromium
```

Or using `uv`:

```bash
uv sync --python 3.12
.venv/Scripts/python -m playwright install chromium
```

### 2. Verify Setup

```bash
consentwatch doctor
```

### 3. Run Audits from CLI (No Dashboard Required)

```bash
# Standard audit (2 concurrent websites, 3 isolated contexts each)
consentwatch audit --input examples/websites_sample.csv --output output/ --concurrency 2

# Production UK research run (aborts automatically if GB exit IP is not verified)
consentwatch audit --input websites.csv --output output/ --concurrency 2 --strict-uk

# Resume an interrupted run from SQLite state
consentwatch resume --run-id RUN_ID --output output/

# Retry only failed scenarios (or pass --include-inconclusive)
consentwatch retry --run-id RUN_ID --output output/ --failed-only

# Export CSVs, anonymised research bundle (separate key map), and ZIP archive
consentwatch export --run-id RUN_ID --output output/ --anonymise --zip

# Prune evidence screenshots older than 30 days
consentwatch prune --output output/ --retention-days 30
```

### 4. Launch Optional Local Research Dashboard

```bash
# Optional: rebuild React frontend if modified
cd frontend && npm install && npm run build && cd ..

# Start local server (bound strictly to localhost)
consentwatch serve --host 127.0.0.1 --port 8000 --output output/
```

Open `http://127.0.0.1:8000`.

### 5. Run Automated Tests & Quality Checks

```bash
ruff check src api tests
mypy src api
pytest -s tests/
```

---

## Documentation & Handover Guides

- [Quick-Start Guide](docs/QUICKSTART.md)
- [Windows Setup Guide](docs/WINDOWS_SETUP.md)
- [UK Environment & Proxy Configuration Guide](docs/UK_ENVIRONMENT_GUIDE.md)
- [CSV Output Data Dictionary](docs/DATA_DICTIONARY.md)
- [CMP Adapter Extension Guide](docs/CMP_ADAPTER_GUIDE.md)
- [Tracker Rule Extension Guide](docs/TRACKER_RULES_GUIDE.md)
- [Google Consent Mode Interpretation Limitations](docs/CONSENT_MODE_LIMITATIONS.md)
- [Privacy, Security & Data Retention Guide](docs/PRIVACY_AND_RETENTION.md)
- [Troubleshooting Guide](docs/TROUBLESHOOTING.md)
- [Known Limitations](docs/KNOWN_LIMITATIONS.md)
- [Editable Architecture Diagram (Draw.io)](docs/architecture.drawio)
- [Requirement Traceability Matrix](docs/REQUIREMENT_TRACEABILITY_MATRIX.md)
- [Test, Benchmark & Validation Report](docs/TEST_AND_VALIDATION_REPORT.md)

---

## Real Execution Screenshots (Controlled Engineering Fixtures)

All screenshots below were captured directly from real local executions against controlled synthetic engineering fixtures (`tests/fixtures/local_test_server.py`) and the live verification suite — never mocked or fabricated.

| Screenshot | Purpose |
| :--- | :--- |
| ![Audit Overview](docs/screenshots/01-audit-overview.png) | **01-audit-overview.png** — Live SQLite overview, UK IP preflight status, detected CMPs, observed trackers, and completed batch runs. |
| ![Consent Comparison](docs/screenshots/02-consent-comparison.png) | **02-consent-comparison.png** — Side-by-side isolated `BEFORE` / `REJECT` / `ACCEPT` verification evidence, cookies, trackers, Consent Mode signals, and real captured screenshots. |
| ![Research Export](docs/screenshots/03-research-export.png) | **03-research-export.png** — Filterable research table and reproducible CSV / ZIP / anonymised research export controls. |
| ![Test Results](docs/screenshots/04-test-results.png) | **04-test-results.png** — Live Windows Terminal run of `ruff check`, `mypy`, all 28 `pytest` tests, and `consentwatch doctor`. |
