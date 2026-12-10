# UK Browsing Environment Configuration Guide

Cookie banners, consent defaults, and CMP behaviour frequently change based on visitor geography (for example, UK/EEA consent rules versus US/rest-of-world defaults). ConsentWatch enforces explicit UK geolocation verification rather than relying on browser locale or timezone alone.

## Why Locale and Timezone Are Not Enough

ConsentWatch always configures every Playwright context with:

- `locale`: `en-GB`
- `timezone`: `Europe/London`
- `Accept-Language`: `en-GB,en;q=0.9`

However, most CMPs (OneTrust, Cookiebot, CookieYes, Complianz) determine jurisdiction from the visitor's **egress IP address**. Therefore, locale and timezone alone **never** prove UK-based browsing.

## Supported UK Execution Topologies

1. **UK-Hosted VPS (Recommended for 100-website batches):** Run ConsentWatch directly on a Linux/Windows VM hosted in a UK datacentre (e.g., London). No proxy required.
2. **Authorised UK Proxy:** Run ConsentWatch locally (e.g., on a consultant's Windows laptop) and route browser traffic plus preflight geolocation checks through a client-authorised UK HTTP/SOCKS5 proxy.
3. **Client's Existing UK Network:** Run ConsentWatch directly on a UK office workstation or UK VPN endpoint verified via `consentwatch doctor`.

## Configuring an Authorised UK Proxy Safely

**Never hardcode proxy credentials in code, CSVs, or YAML config files.** Set them in `.env` (git-ignored) or shell environment variables:

```env
CONSENTWATCH_PROXY_SERVER=http://uk-proxy.example.net:8080
CONSENTWATCH_PROXY_USERNAME=your_username
CONSENTWATCH_PROXY_PASSWORD=your_password
CONSENTWATCH_STRICT_UK=true
```

PowerShell session override example:

```powershell
$env:CONSENTWATCH_PROXY_SERVER = "http://uk-proxy.example.net:8080"
$env:CONSENTWATCH_PROXY_USERNAME = "your_username"
$env:CONSENTWATCH_PROXY_PASSWORD = "your_password"
consentwatch doctor
```

ConsentWatch automatically scrubs proxy credentials from logs, CSV exports, and `manifest.json`.

## Geolocation Preflight Check & Strict Mode

Before any batch starts, `verify_uk_environment()` queries `CONSENTWATCH_UK_GEO_PROVIDER_URL` (default `https://ipwho.is/`, configurable to any JSON endpoint returning `country_code` or `countryCode`) through the configured proxy when set.

Every run records in SQLite, `summary.csv`, `comparison.csv`, and `manifest.json`:

- `status`: `VERIFIED_UK` (country code `GB` or `UK`) or `UK_LOCATION_UNVERIFIED`
- `observed_country_code` and `observed_country_name`
- `observed_region` / `observed_city`
- `observed_ip_redacted` (last octet masked, e.g., `81.2.69.xxx`)
- `provider` and `verified_at` (UTC ISO 8601)
- `via_proxy` (`true`/`false`)

### Strict UK Mode (`--strict-uk`)

When `--strict-uk` (or `CONSENTWATCH_STRICT_UK=true`) is active:

- If `status != VERIFIED_UK` (non-UK exit IP, unreachable geolocation provider, or skipped check), ConsentWatch **aborts before auditing any website** with exit code `2` and records the failure in SQLite and `manifest.json`.
- For all formal UK client research runs (both the 10-site acceptance set and the 100-site research batch), run with `--strict-uk`.
