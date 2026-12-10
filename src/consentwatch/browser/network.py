"""Pre-navigation Playwright network request listener with phase tagging and URL sanitisation."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from urllib.parse import urlsplit

from playwright.async_api import Page, Request, Response

from consentwatch.models import (
    NetworkRequestRecord,
    ObservationCategory,
    RequestPhase,
    ScenarioType,
    utc_now,
)
from consentwatch.security.redaction import extract_approved_consent_params, sanitise_url

STANDARD_VISIBILITY_LIMITATIONS = [
    "Service worker cache-served responses and opaque browser-internal fetches may not emit full network metadata.",
    "Server-side tagging and first-party reverse-proxied analytics endpoints cannot be distinguished reliably from standard first-party traffic without server-side access.",
    "Request and response bodies, cookies headers, and sensitive query parameters are omitted or redacted by default for privacy protection.",
]


@dataclass
class CapturedRawRequest:
    """In-memory pairing of sanitised record and transient raw URL (discarded after detection)."""

    record: NetworkRequestRecord
    raw_url: str


class NetworkCollector:
    """Collects network requests across main and accessible child frames with consent phase tags."""

    def __init__(
        self,
        *,
        run_id: str,
        website_id: str,
        scenario: ScenarioType,
        initial_phase: RequestPhase = RequestPhase.INITIAL_OBSERVATION,
    ) -> None:
        self.run_id = run_id
        self.website_id = website_id
        self.scenario = scenario
        self._phase = initial_phase
        self._by_pw_request: dict[int, CapturedRawRequest] = {}
        self._ordered: list[CapturedRawRequest] = []
        self._attached = False

    @property
    def phase(self) -> RequestPhase:
        return self._phase

    def set_phase(self, phase: RequestPhase) -> None:
        self._phase = phase

    def attach(self, page: Page) -> None:
        """Attach listeners BEFORE page.goto() so initial requests are never missed."""
        if self._attached:
            return
        self._attached = True
        page.on("request", self._on_request)
        page.on("response", self._on_response)
        page.on("requestfailed", self._on_request_failed)

    def _on_request(self, request: Request) -> None:
        raw_url = request.url
        if raw_url.startswith(("data:", "blob:", "about:")):
            return
        try:
            parts = urlsplit(raw_url)
        except ValueError:
            return

        hostname = (parts.hostname or "").lower()
        path = parts.path or "/"
        sanitised = sanitise_url(raw_url)
        consent_params = extract_approved_consent_params(raw_url)

        frame_url_sanitised: str | None = None
        is_main_frame = True
        try:
            frame = request.frame
            if frame is not None:
                is_main_frame = frame.parent_frame is None
                if frame.url and not frame.url.startswith("about:"):
                    frame_url_sanitised = sanitise_url(frame.url, max_length=300)
        except Exception:  # noqa: BLE001
            pass

        redirected_from_url: str | None = None
        try:
            if request.redirected_from is not None:
                redirected_from_url = sanitise_url(request.redirected_from.url, max_length=512)
                parent_entry = self._by_pw_request.get(id(request.redirected_from))
                if parent_entry is not None:
                    parent_entry.record.redirected_to_url = sanitised
        except Exception:  # noqa: BLE001
            pass

        record = NetworkRequestRecord(
            request_id=f"req_{uuid.uuid4().hex[:14]}",
            run_id=self.run_id,
            website_id=self.website_id,
            scenario=self.scenario,
            sanitised_url=sanitised,
            hostname=hostname,
            path=path,
            method=request.method,
            resource_type=request.resource_type,
            timestamp=utc_now(),
            phase=self._phase,
            frame_url_sanitised=frame_url_sanitised,
            is_main_frame=is_main_frame,
            redirected_from_url=redirected_from_url,
            consent_params_observed=consent_params,
        )
        entry = CapturedRawRequest(record=record, raw_url=raw_url)
        self._by_pw_request[id(request)] = entry
        self._ordered.append(entry)

    def _on_response(self, response: Response) -> None:
        entry = self._by_pw_request.get(id(response.request))
        if entry is not None:
            entry.record.response_status = response.status

    def _on_request_failed(self, request: Request) -> None:
        entry = self._by_pw_request.get(id(request))
        if entry is not None:
            entry.record.failed_reason = request.failure or "request_failed"
            if entry.record.observation_category is None:
                entry.record.observation_category = ObservationCategory.REQUEST_FAILED_OR_BLOCKED

    def entries(self) -> list[CapturedRawRequest]:
        return list(self._ordered)

    def records(self) -> list[NetworkRequestRecord]:
        return [e.record for e in self._ordered]
