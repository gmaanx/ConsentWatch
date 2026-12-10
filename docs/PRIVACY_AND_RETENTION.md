# Privacy, Security & Data Retention Guide

ConsentWatch is designed to minimise personal data exposure and prevent security misuse during website auditing.

## 1. Secret Management

- Store proxy credentials (`CONSENTWATCH_PROXY_USERNAME`, `CONSENTWATCH_PROXY_PASSWORD`) and optional anonymisation salt (`CONSENTWATCH_ANONYMISATION_SALT`) **only** in environment variables or a local git-ignored `.env` file.
- `AuditSettings` stores sensitive strings as Pydantic `SecretStr` and excludes them from `safe_public_snapshot()`, SQLite, `manifest.json`, and CSV files.
- Structured logging passes every message through `SecretScrubbingFilter`, redacting inline credentials (`user:pass@host`) and configured secret values.

## 2. Target & Redirect Security Policy (SSRF Protection)

By default (`allow_private_targets=False`), `NetworkSecurityPolicy`:
- Permits only `http://` and `https://` URLs without embedded credentials.
- Rejects `localhost`, `*.local`, `*.internal`, `*.localhost`, single-label hostnames, and all private, loopback, link-local (`169.254.0.0/16` metadata), multicast, reserved, and non-global IPv4/IPv6 addresses (including IPv4-mapped IPv6 `::ffff:127.0.0.1`).
- Enforces the same check on DNS resolution AND live browser redirects via Playwright `context.route("**/*", ...)`.

> **Important:** `--allow-local-test-targets` exists exclusively for running controlled engineering fixtures in `tests/` and must **never** be enabled when auditing external or untrusted CSV lists.

## 3. Data Minimisation & Redaction

- **Cookies:** Raw cookie values are redacted by default (`[REDACTED:len=N,sha256=<10hex>]`), preserving length and a short hash prefix for change detection without storing authentication tokens, session IDs, or personal data.
- **Network URLs:** Request and response bodies, `Authorization`/`Cookie` headers, and non-allowlisted query parameters are not persisted. Only an explicit allowlist of research/consent query parameters (`v`, `tid`, `en`, `gtm`, `gcs`, `gcd`, `npa`, `dma`, `ev`, `id`, `hjid`, etc.) is retained, while emails, JWTs, click IDs (`gclid`, `fbclid`), and long opaque tokens are redacted.
- **CSV Formula Injection Defence:** All exported cells starting with `=`, `+`, `@`, `\t`, `\r`, or non-numeric `-` are escaped with a leading single quote (`'`) so opening CSVs in Excel/Calc/Google Sheets cannot execute formulas.
- **Path Traversal Prevention:** All output and screenshot serving paths are resolved strictly inside the run directory via `safe_resolve_under()`.

## 4. Local Dashboard Security

- `consentwatch serve` binds strictly to `127.0.0.1:8000` by default.
- Do **not** expose the optional dashboard API on a public network interface (`0.0.0.0`) because it is an unauthenticated local research tool.

## 5. Anonymised Research Exports

For the 100-website anonymised research phase:

```bash
consentwatch export --run-id <RUN_ID> --output output/ --anonymise
```

- Produces an anonymised dataset (`output/<RUN_ID>_anonymised/`) where `website_id`, URLs, and first-party registrable domains are replaced with stable HMAC-SHA256 pseudonyms (`ANON_<12HEX>`).
- Writes the re-identification lookup table (`output/anonymisation_map_<RUN_ID>.csv`) separately under client control. Never include `anonymisation_map_*.csv` when sharing research datasets or committing to Git (it is blocked in `.gitignore` and excluded from ZIP archives).

## 6. Screenshot & Audit Data Retention

Configure retention via `CONSENTWATCH_SCREENSHOT_RETENTION_DAYS` (default `30` days) and prune expired screenshots periodically:

```bash
consentwatch prune --output output/ --retention-days 30
```

To permanently delete an entire run's evidence directory, delete `output/<run_id>/` and remove or archive `output/consentwatch.db` according to your consultancy's client data retention schedule.
