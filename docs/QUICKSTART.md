# ConsentWatch Quick-Start Guide

This guide enables an operator to install and run ConsentWatch independently from the command line without reading or modifying source code.

## 1. Prerequisites

- Python **3.11 or 3.12** (64-bit)
- Internet access for installing packages, Chromium, and auditing authorised public websites
- (Optional, for the local web dashboard) Node.js 20+ if rebuilding the React frontend

## 2. Install ConsentWatch

### Option A: Standard Python `venv` + `pip` (Windows PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[api]"
python -m playwright install chromium
```

### Option B: `uv` (cross-platform)

```bash
uv sync --python 3.12
.venv/Scripts/python -m playwright install chromium   # Windows
# or: .venv/bin/python -m playwright install chromium  # macOS/Linux
```

## 3. Configure Environment

Copy `.env.example` to `.env` and adjust settings (such as UK proxy credentials if running outside a UK VPS):

```powershell
Copy-Item .env.example .env
```

Never commit `.env` to Git.

## 4. Verify Your Environment (`doctor`)

```bash
consentwatch doctor
```

Verify that Python, Output Directory, Tracker Rule Registry, and Playwright Chromium report **PASS**, and review the **UK Browsing Preflight** country check.

## 5. Prepare Your Authorised Website CSV

Create a UTF-8 CSV file containing a `url` column (and optional `website_id` and `notes` columns). See `examples/websites_sample.csv`:

```csv
website_id,url,notes
client_01,https://authorised-site-1.co.uk,Retail
client_02,authorised-site-2.co.uk,Publishing
```

## 6. Run an Audit

### Standard Audit (2 concurrent websites, 3 isolated scenarios per website)

```bash
consentwatch audit --input websites.csv --output output/ --concurrency 2
```

### Strict UK Mode (halts automatically if UK exit IP is not verified)

```bash
consentwatch audit --input websites.csv --output output/ --concurrency 2 --strict-uk
```

### Export Results & Anonymised Research Copy

All 6 CSV files (`summary.csv`, `comparison.csv`, `cookies.csv`, `network_requests.csv`, `tracker_detections.csv`, `consent_signals.csv`) and `manifest.json` are generated automatically in `output/<run_id>/`.

To generate an anonymised research bundle (with a separate client-controlled re-identification mapping file) plus a ZIP evidence archive:

```bash
consentwatch export --run-id <RUN_ID> --output output/ --anonymise --zip
```

## 7. Resume Interrupted Batches or Retry Failures

```bash
# Resume a cancelled or interrupted run without repeating completed scenarios
consentwatch resume --run-id <RUN_ID> --output output/

# Retry only FAILED scenarios
consentwatch retry --run-id <RUN_ID> --output output/ --failed-only

# Retry FAILED and INCONCLUSIVE scenarios for a specific website
consentwatch retry --run-id <RUN_ID> --include-inconclusive --website-id client_01
```

## 8. Launch Optional Local Dashboard (Localhost Only)

```bash
consentwatch serve --host 127.0.0.1 --port 8000 --output output/
```

Open `http://127.0.0.1:8000` in your browser.
