"""Dedicated Google Consent Mode v1/v2 observation module.

Observes dataLayer consent default/update events and documented network parameters
(gcs, gcd, npa) without modifying site consent behaviour or fabricating states.
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import UTC, datetime
from typing import Any

from playwright.async_api import Page

from consentwatch.models import (
    ConsentModeSummary,
    ConsentSignalRecord,
    ConsentSignalState,
    NetworkRequestRecord,
    RequestPhase,
    ScenarioType,
    utc_now,
)

STORAGE_KEYS = (
    "analytics_storage",
    "ad_storage",
    "ad_user_data",
    "ad_personalization",
    "functionality_storage",
    "personalization_storage",
    "security_storage",
)

# Read-only browser init script capturing timestamped dataLayer consent commands
CONSENT_MODE_INIT_SCRIPT = """
(() => {
  if (window.__cwConsentEvents) return;
  const events = [];
  window.__cwConsentEvents = events;

  const sanitizePayload = (obj) => {
    const allowed = [
      'analytics_storage', 'ad_storage', 'ad_user_data', 'ad_personalization',
      'functionality_storage', 'personalization_storage', 'security_storage',
      'wait_for_update', 'region'
    ];
    const clean = {};
    if (!obj || typeof obj !== 'object') return clean;
    for (const k of allowed) {
      if (Object.prototype.hasOwnProperty.call(obj, k)) {
        clean[k] = obj[k];
      }
    }
    return clean;
  };

  const inspectEntry = (entry) => {
    try {
      if (!entry) return;
      // gtag('consent', 'default'|'update', {...}) pushes an Arguments object or Array
      if (typeof entry === 'object' && typeof entry.length === 'number') {
        const arr = Array.from(entry);
        if (arr.length >= 3 && String(arr[0]).toLowerCase() === 'consent') {
          const cmd = String(arr[1]).toLowerCase();
          if (cmd === 'default' || cmd === 'update') {
            events.push({
              source: 'dataLayer_' + cmd,
              command: cmd,
              ts_ms: Date.now(),
              payload: sanitizePayload(arr[2]),
            });
          }
        }
      } else if (typeof entry === 'object' && entry.event) {
        const evName = String(entry.event);
        if (/consent/i.test(evName)) {
          events.push({
            source: 'dataLayer_event',
            command: evName.slice(0, 64),
            ts_ms: Date.now(),
            payload: sanitizePayload(entry),
          });
        }
      }
    } catch (_) {}
  };

  const wrapArray = (arr) => {
    if (!Array.isArray(arr) || arr.__cwWrapped) return arr;
    for (const item of arr) inspectEntry(item);
    const origPush = arr.push.bind(arr);
    arr.push = function(...args) {
      for (const item of args) inspectEntry(item);
      return origPush(...args);
    };
    Object.defineProperty(arr, '__cwWrapped', { value: true, enumerable: false });
    return arr;
  };

  let currentDL = Array.isArray(window.dataLayer) ? wrapArray(window.dataLayer) : undefined;
  Object.defineProperty(window, 'dataLayer', {
    configurable: true,
    enumerable: true,
    get() { return currentDL; },
    set(val) {
      currentDL = Array.isArray(val) ? wrapArray(val) : val;
    },
  });
})();
"""

GOOGLE_MEASUREMENT_HOST_RE = re.compile(
    r"(^|\.)(google-analytics\.com|analytics\.google\.com|googletagmanager\.com|"
    r"googleadservices\.com|doubleclick\.net|google\.com|google\.co\.uk)$",
    re.IGNORECASE,
)


def _normalise_state(raw_val: Any) -> ConsentSignalState:
    if raw_val is None:
        return ConsentSignalState.NOT_OBSERVED
    s = str(raw_val).strip().lower()
    if s == "granted":
        return ConsentSignalState.GRANTED
    if s == "denied":
        return ConsentSignalState.DENIED
    return ConsentSignalState.UNKNOWN


def decode_gcs_param(gcs: str) -> tuple[dict[str, ConsentSignalState], str]:
    """Decode Google Consent Mode v1/v2 gcs parameter (e.g. G100, G111, G101, G110).

    Explicitly marked INFERRED because exact gcs wire syntax is not formally guaranteed by Google.
    """
    states: dict[str, ConsentSignalState] = {
        k: ConsentSignalState.NOT_OBSERVED for k in STORAGE_KEYS
    }
    match = re.match(r"^G1([01-])([01-])$", gcs.strip(), re.IGNORECASE)
    if not match:
        return states, f"Unsupported or non-standard gcs format '{gcs}'; left undecoded."

    ad_char, analytics_char = match.group(1), match.group(2)
    mapping = {
        "1": ConsentSignalState.GRANTED,
        "0": ConsentSignalState.DENIED,
        "-": ConsentSignalState.NOT_OBSERVED,
    }
    states["ad_storage"] = mapping[ad_char]
    states["analytics_storage"] = mapping[analytics_char]
    return (
        states,
        f"Inferred from gcs={gcs} (ad_storage={states['ad_storage'].value}, "
        f"analytics_storage={states['analytics_storage'].value}).",
    )


def decode_gcd_param(gcd: str) -> tuple[dict[str, ConsentSignalState], str, str]:
    """Conservatively inspect Google Consent Mode v2 gcd parameter.

    Standard v2 gcd strings follow `11<ad>1<analytics>1<ad_user_data>1<ad_personalization>5`
    where letter codes indicate default/update granted vs denied states. Because gcd encoding
    is undocumented by Google, any decoded fields are explicitly labelled INFERRED and
    unrecognised patterns are preserved raw with interpretation_status='UNSUPPORTED'.
    """
    states: dict[str, ConsentSignalState] = {
        k: ConsentSignalState.NOT_OBSERVED for k in STORAGE_KEYS
    }
    clean = gcd.strip()
    # Common documented community pattern: 13<ad>3<analytics>3<user_data>3<personalization>...
    match = re.match(r"^1\d([a-z])\d([a-z])\d([a-z])\d([a-z])", clean, re.IGNORECASE)
    if not match:
        return (
            states,
            "UNSUPPORTED",
            f"Raw gcd={clean} preserved; format is undocumented/unrecognised so no state was invented.",
        )

    # Known letter groups observed in Google gtag.js v2 (community-documented, labelled INFERRED):
    # Denied-at-eval letters: p, q, u, m (default/update denied)
    # Granted-at-eval letters: r, t, v, n, e, g (default/update granted)
    # Unset/not-configured letters: l
    denied_letters = {"p", "q", "u", "m"}
    granted_letters = {"r", "t", "v", "n", "e", "g"}
    unset_letters = {"l"}

    keys = ("ad_storage", "analytics_storage", "ad_user_data", "ad_personalization")
    for key, letter in zip(keys, match.groups(), strict=True):
        ch = letter.lower()
        if ch in granted_letters:
            states[key] = ConsentSignalState.GRANTED
        elif ch in denied_letters:
            states[key] = ConsentSignalState.DENIED
        elif ch in unset_letters:
            states[key] = ConsentSignalState.NOT_OBSERVED
        else:
            states[key] = ConsentSignalState.UNKNOWN

    return (
        states,
        "INFERRED",
        f"Inferred from community-documented gcd v2 pattern ({clean}); verify against dataLayer where available.",
    )


class ConsentModeObserver:
    """Collects and synthesizes Google Consent Mode signals across dataLayer and network traffic."""

    async def read_datalayer_events(self, page: Page) -> list[dict[str, Any]]:
        """Read captured dataLayer consent events plus a fallback scan of current window.dataLayer."""
        try:
            events: list[dict[str, Any]] = await page.evaluate(
                """() => {
                    const captured = Array.isArray(window.__cwConsentEvents) ? [...window.__cwConsentEvents] : [];
                    if (captured.length === 0 && Array.isArray(window.dataLayer)) {
                        const allowed = [
                          'analytics_storage', 'ad_storage', 'ad_user_data', 'ad_personalization',
                          'functionality_storage', 'personalization_storage', 'security_storage',
                          'wait_for_update', 'region'
                        ];
                        for (const entry of window.dataLayer) {
                            if (entry && typeof entry === 'object' && typeof entry.length === 'number') {
                                const arr = Array.from(entry);
                                if (arr.length >= 3 && String(arr[0]).toLowerCase() === 'consent') {
                                    const cmd = String(arr[1]).toLowerCase();
                                    if (cmd === 'default' || cmd === 'update') {
                                        const clean = {};
                                        if (arr[2] && typeof arr[2] === 'object') {
                                            for (const k of allowed) {
                                                if (Object.prototype.hasOwnProperty.call(arr[2], k)) clean[k] = arr[2][k];
                                            }
                                        }
                                        captured.push({ source: 'dataLayer_' + cmd, command: cmd, ts_ms: Date.now(), payload: clean });
                                    }
                                }
                            }
                        }
                    }
                    return captured;
                }"""
            )
            return events
        except Exception:  # noqa: BLE001
            return []

    def build_summary(
        self,
        *,
        run_id: str,
        website_id: str,
        scenario: ScenarioType,
        datalayer_events: list[dict[str, Any]],
        network_requests: list[NetworkRequestRecord],
        interaction_timestamp: datetime | None,
    ) -> ConsentModeSummary:
        """Synthesize dataLayer and network Consent Mode observations without inventing missing states."""
        signals: list[ConsentSignalRecord] = []
        default_observed = False
        update_observed = False
        network_param_observed = False

        # 1. Process dataLayer consent events
        for ev in datalayer_events:
            source = str(ev.get("source", "dataLayer_event"))
            ts_ms = ev.get("ts_ms")
            ts = (
                datetime.fromtimestamp(float(ts_ms) / 1000.0, tz=UTC)
                if isinstance(ts_ms, (int, float)) and ts_ms > 0
                else utc_now()
            )
            if scenario == ScenarioType.BEFORE:
                phase = RequestPhase.INITIAL_OBSERVATION
            elif interaction_timestamp is not None and ts >= interaction_timestamp:
                phase = RequestPhase.AFTER_CONSENT
            else:
                phase = RequestPhase.BEFORE_CONSENT

            raw_payload = ev.get("payload")
            payload: dict[str, Any] = raw_payload if isinstance(raw_payload, dict) else {}
            states = {k: _normalise_state(payload.get(k)) for k in STORAGE_KEYS}

            if source == "dataLayer_default":
                default_observed = True
            elif source == "dataLayer_update":
                update_observed = True

            has_any_storage = any(v != ConsentSignalState.NOT_OBSERVED for v in states.values())
            if not has_any_storage and source == "dataLayer_event":
                # Keep custom consent events explicitly labelled so researchers can see them
                interp = "OBSERVED"
                note = f"Observed dataLayer consent event '{ev.get('command')}' without explicit storage fields."
            else:
                interp = "OBSERVED"
                note = f"Directly observed via window.dataLayer ({source})."

            signals.append(
                ConsentSignalRecord(
                    signal_id=f"sig_{uuid.uuid4().hex[:14]}",
                    run_id=run_id,
                    website_id=website_id,
                    scenario=scenario,
                    source=source,
                    phase=phase,
                    timestamp=ts,
                    analytics_storage=states["analytics_storage"],
                    ad_storage=states["ad_storage"],
                    ad_user_data=states["ad_user_data"],
                    ad_personalization=states["ad_personalization"],
                    functionality_storage=states["functionality_storage"],
                    personalization_storage=states["personalization_storage"],
                    security_storage=states["security_storage"],
                    raw_evidence_sanitised=json.dumps(
                        {"command": ev.get("command"), "payload": payload}, ensure_ascii=False
                    )[:500],
                    interpretation_status=interp,
                    notes=note,
                )
            )

        # 2. Process Google network parameters (gcs, gcd, npa)
        seen_net_sigs: set[tuple[str, str, str]] = set()
        ga_collect_under_denied = False

        for req in network_requests:
            if not GOOGLE_MEASUREMENT_HOST_RE.search(req.hostname):
                continue
            params = req.consent_params_observed
            if not params:
                continue

            if "gcs" in params:
                network_param_observed = True
                sig_key = ("network_gcs", req.phase.value, params["gcs"])
                if sig_key not in seen_net_sigs:
                    seen_net_sigs.add(sig_key)
                    states, note = decode_gcs_param(params["gcs"])
                    if (
                        states["analytics_storage"] == ConsentSignalState.DENIED
                        and "/g/collect" in req.path
                    ):
                        ga_collect_under_denied = True
                    signals.append(
                        ConsentSignalRecord(
                            signal_id=f"sig_{uuid.uuid4().hex[:14]}",
                            run_id=run_id,
                            website_id=website_id,
                            scenario=scenario,
                            source="network_gcs",
                            phase=req.phase,
                            timestamp=req.timestamp,
                            analytics_storage=states["analytics_storage"],
                            ad_storage=states["ad_storage"],
                            ad_user_data=states["ad_user_data"],
                            ad_personalization=states["ad_personalization"],
                            functionality_storage=states["functionality_storage"],
                            personalization_storage=states["personalization_storage"],
                            security_storage=states["security_storage"],
                            raw_evidence_sanitised=f"host={req.hostname} path={req.path} gcs={params['gcs']}",
                            interpretation_status="INFERRED",
                            notes=note,
                        )
                    )

            if "gcd" in params:
                network_param_observed = True
                sig_key = ("network_gcd", req.phase.value, params["gcd"])
                if sig_key not in seen_net_sigs:
                    seen_net_sigs.add(sig_key)
                    states, interp_status, note = decode_gcd_param(params["gcd"])
                    if (
                        states["analytics_storage"] == ConsentSignalState.DENIED
                        and "/g/collect" in req.path
                    ):
                        ga_collect_under_denied = True
                    signals.append(
                        ConsentSignalRecord(
                            signal_id=f"sig_{uuid.uuid4().hex[:14]}",
                            run_id=run_id,
                            website_id=website_id,
                            scenario=scenario,
                            source="network_gcd",
                            phase=req.phase,
                            timestamp=req.timestamp,
                            analytics_storage=states["analytics_storage"],
                            ad_storage=states["ad_storage"],
                            ad_user_data=states["ad_user_data"],
                            ad_personalization=states["ad_personalization"],
                            functionality_storage=states["functionality_storage"],
                            personalization_storage=states["personalization_storage"],
                            security_storage=states["security_storage"],
                            raw_evidence_sanitised=f"host={req.hostname} path={req.path} gcd={params['gcd']}",
                            interpretation_status=interp_status,
                            notes=note,
                        )
                    )

            if params.get("npa") == "1":
                network_param_observed = True
                sig_key = ("network_npa", req.phase.value, "1")
                if sig_key not in seen_net_sigs:
                    seen_net_sigs.add(sig_key)
                    signals.append(
                        ConsentSignalRecord(
                            signal_id=f"sig_{uuid.uuid4().hex[:14]}",
                            run_id=run_id,
                            website_id=website_id,
                            scenario=scenario,
                            source="network_npa",
                            phase=req.phase,
                            timestamp=req.timestamp,
                            ad_personalization=ConsentSignalState.DENIED,
                            raw_evidence_sanitised=f"host={req.hostname} path={req.path} npa=1",
                            interpretation_status="INFERRED",
                            notes="Observed npa=1 (non-personalized ads parameter); inferred ad_personalization=DENIED.",
                        )
                    )

        # 3. Compute initial and post-interaction aggregate states with contradiction detection
        initial_states = self._aggregate_phase_states(
            [
                s
                for s in signals
                if s.phase in {RequestPhase.INITIAL_OBSERVATION, RequestPhase.BEFORE_CONSENT}
            ]
        )
        post_states = self._aggregate_phase_states(
            [
                s
                for s in signals
                if s.phase in {RequestPhase.DURING_CONSENT, RequestPhase.AFTER_CONSENT}
            ]
        )

        # Check cookieless measurement pings under denied analytics_storage
        cookieless_note: str | None = None
        if ga_collect_under_denied or (
            any("/g/collect" in r.path for r in network_requests)
            and (
                initial_states.get("analytics_storage") == ConsentSignalState.DENIED
                or post_states.get("analytics_storage") == ConsentSignalState.DENIED
            )
        ):
            cookieless_note = (
                "Google /g/collect measurement request observed alongside denied analytics_storage. "
                "Google Consent Mode may transmit cookieless pings under denied consent; "
                "this observation alone is NOT a consent violation determination."
            )

        has_contradiction = any(
            v == ConsentSignalState.CONTRADICTORY
            for v in (*initial_states.values(), *post_states.values())
        )
        if not signals:
            obs_status = "NOT_OBSERVED"
        elif has_contradiction:
            obs_status = "CONTRADICTORY"
        elif default_observed or update_observed:
            obs_status = "OBSERVED"
        else:
            obs_status = "PARTIAL_OR_INFERRED"

        return ConsentModeSummary(
            observation_status=obs_status,
            default_observed=default_observed,
            update_observed=update_observed,
            network_param_observed=network_param_observed,
            cookieless_ping_note=cookieless_note,
            initial_states=initial_states,
            post_interaction_states=post_states,
            signals=signals,
        )

    @staticmethod
    def _aggregate_phase_states(
        signals: list[ConsentSignalRecord],
    ) -> dict[str, ConsentSignalState]:
        """Combine signals within a phase, preferring direct dataLayer observations and flagging conflicts."""
        if not signals:
            return {}
        result: dict[str, ConsentSignalState] = {}
        for key in STORAGE_KEYS:
            # Separate direct OBSERVED values vs INFERRED network values
            direct_vals: list[ConsentSignalState] = []
            inferred_vals: list[ConsentSignalState] = []
            for sig in sorted(signals, key=lambda s: s.timestamp):
                val = getattr(sig, key)
                if val == ConsentSignalState.NOT_OBSERVED:
                    continue
                if sig.interpretation_status == "OBSERVED":
                    direct_vals.append(val)
                else:
                    inferred_vals.append(val)

            if direct_vals:
                # Latest direct dataLayer state wins sequentially, unless an inferred network param
                # in the exact same phase contradicts the final direct state
                latest_direct = direct_vals[-1]
                if (
                    inferred_vals
                    and inferred_vals[-1]
                    in {
                        ConsentSignalState.GRANTED,
                        ConsentSignalState.DENIED,
                    }
                    and latest_direct
                    in {
                        ConsentSignalState.GRANTED,
                        ConsentSignalState.DENIED,
                    }
                    and inferred_vals[-1] != latest_direct
                ):
                    result[key] = ConsentSignalState.CONTRADICTORY
                else:
                    result[key] = latest_direct
            elif inferred_vals:
                distinct = {
                    v
                    for v in inferred_vals
                    if v in {ConsentSignalState.GRANTED, ConsentSignalState.DENIED}
                }
                if len(distinct) > 1:
                    result[key] = ConsentSignalState.CONTRADICTORY
                else:
                    result[key] = inferred_vals[-1]
            else:
                result[key] = ConsentSignalState.NOT_OBSERVED
        return result
