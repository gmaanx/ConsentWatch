# Windows Setup Guide (Windows 10 / 11)

This guide covers clean setup and operation of ConsentWatch on Windows using PowerShell.

## 1. Install Python 3.12

1. Download Python 3.12 (64-bit) from [python.org/downloads/windows](https://www.python.org/downloads/windows/).
2. During installation, check **"Add python.exe to PATH"**.
3. Open a new PowerShell window and verify:
   ```powershell
   py -3.12 --version
   ```

## 2. Clone and Create a Virtual Environment

```powershell
git clone https://github.com/gmaanx/ConsentWatch.git
cd ConsentWatch
py -3.12 -m venv .venv
```

If PowerShell blocks script activation (`PSSecurityException`), allow local scripts for your current user only:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
.\.venv\Scripts\Activate.ps1
```

## 3. Install Dependencies and Playwright Chromium

```powershell
python -m pip install --upgrade pip
pip install -e ".[api,dev]"
python -m playwright install chromium
```

## 4. Validate the Environment

```powershell
consentwatch doctor
```

Expected output shows `PASS` for Python Version, Output Directory, Tracker Rule Registry, and Playwright Chromium, plus the live UK geolocation status.

## 5. Run Audits on Windows

```powershell
# Sample run using a YAML configuration file
consentwatch audit --input websites.csv --config examples\consentwatch.example.yaml --output output
```

> **Tip (Headed debugging):** Pass `--headed` when visually inspecting how a tricky cookie banner behaves on a single authorised site:
> ```powershell
> consentwatch audit --input single_site.csv --concurrency 1 --headed
> ```

## 6. Optional Frontend Rebuild on Windows

If you modify the React dashboard under `frontend/`:

```powershell
cd frontend
npm install
npm run build
cd ..
consentwatch serve --host 127.0.0.1 --port 8000 --output output
```

FastAPI automatically serves the compiled static bundle from `frontend\dist\`.

## 7. Windows Antivirus & Firewall Notes

- Playwright downloads its managed Chromium executable into `%LOCALAPPDATA%\ms-playwright`. If corporate endpoint protection quarantines Chromium or slows launches, allowlist `%LOCALAPPDATA%\ms-playwright` with your IT team.
- Keep `consentwatch serve` bound to `127.0.0.1` so Windows Defender Firewall does not expose the local dashboard to your LAN.
