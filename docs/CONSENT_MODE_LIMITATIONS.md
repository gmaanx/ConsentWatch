# Google Consent Mode Observation & Interpretation Limitations

ConsentWatch includes a dedicated Google Consent Mode observation module (`src/consentwatch/consent_mode/observer.py`) covering all 7 Consent Mode v2 storage parameters:

- `analytics_storage`
- `ad_storage`
- `ad_user_data`
- `ad_personalization`
- `functionality_storage`
- `personalization_storage`
- `security_storage`

## What ConsentWatch Observes

1. **Direct `window.dataLayer` Commands (`interpretation_status = OBSERVED`)**:
   - Before page scripts execute, ConsentWatch installs a read-only observer on `window.dataLayer.push` capturing timestamped `gtag('consent', 'default', {...})` and `gtag('consent', 'update', {...})` calls as well as consent-named custom dataLayer events.
   - ConsentWatch never modifies `dataLayer` values or invokes `gtag()`.
   - Timestamps are compared against `interaction_timestamp` to separate initial (`BEFORE_CONSENT` / `INITIAL_OBSERVATION`) vs post-interaction (`AFTER_CONSENT`) states.

2. **Network Consent Parameters (`interpretation_status = INFERRED` or `UNSUPPORTED`)**:
   - **`gcs`** (e.g., `G100`, `G111`, `G101`): Community-documented format mapping `ad_storage` and `analytics_storage` (`1` = granted, `0` = denied, `-` = not observed). Labelled `INFERRED` because Google does not guarantee the wire format as a stable public contract.
   - **`gcd`** (Consent Mode v2 encoded string): Raw value is always preserved in `raw_evidence_sanitised`. Standard v2 letter codes (`p`/`q`/`u`/`m` denied, `r`/`t`/`v`/`n`/`e`/`g` granted, `l` unset) are conservatively decoded and explicitly labelled `INFERRED`. Any unrecognised pattern is preserved raw with `interpretation_status = UNSUPPORTED` and states left `NOT_OBSERVED` — ConsentWatch never guesses or invents states.
   - **`npa=1`**: Preserved and labelled `INFERRED` (`ad_personalization = DENIED`).

## Critical Research Interpretation Rules

1. **Absence of a signal does NOT mean consent was denied.**
   - A website that does not implement Google Consent Mode (or blocks Google tags entirely before consent) emits `NOT_OBSERVED`, not `DENIED`.
2. **Cookieless pings under denied consent are NOT automatic consent violations.**
   - Under Google Consent Mode Advanced Implementation, `google-analytics.com/g/collect` may still fire cookieless measurement pings with `gcs=G100` (`analytics_storage=DENIED`). ConsentWatch explicitly attaches a `cookieless_ping_note` highlighting this behaviour so researchers do not misclassify cookieless pings as unlawful tracking.
3. **Contradictory signals are surfaced transparently.**
   - When direct `dataLayer` commands and network parameters disagree within the same phase (or conflicting network states occur), ConsentWatch marks the affected storage parameter and summary as `CONTRADICTORY`.
4. **Server-Side GTM / Custom Consent Wrappers:**
   - Custom tag managers or server-side GTM containers that translate consent state server-side without using `window.dataLayer` or standard `gcs`/`gcd` parameters will not appear in client-side Consent Mode telemetry.
