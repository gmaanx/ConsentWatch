# Troubleshooting Guide

## 1. Playwright Chromium Executable Missing

**Symptom:** `consentwatch doctor` reports `FAIL` on Playwright Chromium (`Executable doesn't exist`).

**Fix:**
```bash
python -m playwright install chromium
```
On Linux servers (e.g., Ubuntu UK VPS), also install system browser libraries:
```bash
python -m playwright install-deps chromium
```

## 2. Windows PowerShell Blocks `.venv\Scripts\Activate.ps1`

**Symptom:** `running scripts is disabled on this system`.

**Fix:**
```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```
Alternatively, invoke commands directly without activating:
```powershell
.\.venv\Scripts\consentwatch.exe doctor
```

## 3. Run Halts Immediately with `StrictUKVerificationError` (Exit Code 2)

**Symptom:** `--strict-uk` aborts before auditing any website.

**Cause:** Your network exit IP resolved to a non-UK country or the geolocation provider could not be reached through your proxy.

**Fix:**
- Run `consentwatch doctor` to see the exact observed country and error detail.
- Confirm you are connected to your UK VPS or verify `CONSENTWATCH_PROXY_SERVER`, `CONSENTWATCH_PROXY_USERNAME`, and `CONSENTWATCH_PROXY_PASSWORD` in `.env`.
- If running non-UK engineering checks only, omit `--strict-uk` (runs will be transparently labelled `UK_LOCATION_UNVERIFIED`).

## 4. Many Scenarios Marked `INCONCLUSIVE`

Inconclusive results are an **intentional research safeguard**, not a software crash. Check the `inconclusive_reason` column in `summary.csv`:

| Reason | Meaning & Action |
| :--- | :--- |
| `NO_BANNER_OBSERVED` | No visible cookie banner appeared within `banner_wait_ms`. Increase `--banner-wait-ms 10000` if sites load slowly, or inspect `initial_page.png` to confirm whether the site displays a banner in the UK. |
| `CONSENT_NOT_VERIFIED` | A consent button was clicked, but no CMP API, consent cookie, storage change, or Consent Mode update confirmed the resulting state. Inspect `pre_interaction.png`, `post_interaction.png`, and `cookies.csv`. |
| `CONSENT_CONTRADICTORY` | Post-interaction CMP API/cookie/Consent Mode flags contradicted the requested action (e.g., non-essential categories remained granted after Reject). Preserve as high-interest research evidence. |
| `REJECT_OPTION_NOT_FOUND` | Banner had no allowlisted Reject button or preference save path (e.g., only Accept + Close `×`). ConsentWatch refuses to treat closing a banner as rejecting cookies. |
| `CAPTCHA_DETECTED` / `ACCESS_RESTRICTED` | Anti-bot challenge or HTTP 401/403/429 observed. ConsentWatch intentionally stops without bypassing. Inspect `error.png` and exclude or seek client IP allowlisting. |
| `NAVIGATION_TIMEOUT` | Site exceeded `navigation_timeout_ms`. Retry with `consentwatch retry --run-id <RUN_ID> --failed-only` or increase `CONSENTWATCH_NAVIGATION_TIMEOUT_MS=45000`. |

## 5. Resuming After a Crash, Reboot, or `Ctrl+C`

Every completed scenario is committed incrementally to `output/consentwatch.db`. Resume cleanly without repeating completed scenarios:

```bash
consentwatch resume --run-id <RUN_ID> --output output/
```

## 6. High Memory Usage on Large Batches

Keep `--concurrency 2` (default) on 4 GB RAM machines, or reduce to `--concurrency 1` on 2 GB VPS instances. Avoid setting concurrency above `4` unless your host has >= 16 GB RAM and plenty of CPU cores.
