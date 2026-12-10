# Tracking Technology Rule Extension Guide

ConsentWatch loads versioned, declarative tracking rules from `src/consentwatch/trackers/rules_default.yaml` and supports merging client-maintained YAML or JSON rule files **without modifying engine source code**.

## Enabling Custom Rules

Set the environment variable in `.env` or your config YAML:

```env
CONSENTWATCH_CUSTOM_TRACKER_RULES_PATH=examples/custom_tracker_rules.example.yaml
```

If a custom rule shares a `rule_id` with a built-in rule, the custom rule cleanly overrides it. New `rule_id` entries are appended.

## Rule Schema

```yaml
schema_version: "1.0"
rules_version: "client-2026.2"

rules:
  - rule_id: "my_tracker_script"
    version: "1.0.0"
    technology: "My Analytics Platform"
    method: "script_url"           # script_url | hostname_path | event_param | cookie_name | page_object
    category: "SCRIPT_LOADED"      # SCRIPT_LOADED | ENDPOINT_CONTACTED | EVENT_OBSERVED | COOKIE_OBSERVED | PAGE_OBJECT_OBSERVED
    confidence: "HIGH"             # HIGH | MEDIUM | LOW
    host_patterns:
      - "(^|\\.)cdn\\.myanalytics\\.example$"
    path_pattern: "^/v2/tracker\\.js$"
    query_param_regex:
      site_id: "^[A-Z0-9-]+$"
    description: "My Analytics loader script fetched."
```

### Supported Rule Methods

1. **`script_url`** — Matches JS loader requests (`SCRIPT_LOADED`). Always pair `host_patterns` with a specific `path_pattern` (and `query_param_regex` when sharing a host like `googletagmanager.com`).
2. **`hostname_path` / `event_param`** — Matches telemetry beacons (`ENDPOINT_CONTACTED` or `EVENT_OBSERVED` when an event parameter such as `en` or `ev` is present).
3. **`cookie_name`** — Matches browser cookies via `cookie_pattern` (`COOKIE_OBSERVED`).
4. **`page_object`** — Read-only check for a global `window.<name>` object (`PAGE_OBJECT_OBSERVED`).

## Avoiding False Positives

- **Never** match broad apex domains such as `google.com` or `facebook.com` without an explicit `path_pattern` (otherwise Google Fonts, Google Maps, or social share links would trigger false detections).
- Separate loader scripts (`SCRIPT_LOADED`) from telemetry events (`EVENT_OBSERVED`) into distinct rules; place the more specific event rule **before** the generic endpoint rule.
- Validate custom rule files anytime with:
  ```bash
  consentwatch doctor
  ```
  `doctor` loads and compiles all default + custom rules and reports any syntax or regex errors immediately.
