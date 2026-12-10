"""Configuration settings loaded from environment, optional YAML/JSON file, and CLI flags."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml
from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)


class AuditSettings(BaseSettings):
    """Runtime settings for ConsentWatch."""

    model_config = SettingsConfigDict(
        env_prefix="CONSENTWATCH_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Paths & logging
    output_dir: Path = Field(default=Path("output"))
    log_level: str = Field(default="INFO")
    log_json: bool = Field(default=False)

    # Batch concurrency & resilience
    concurrency: int = Field(default=2, ge=1, le=10)
    per_domain_delay_s: float = Field(default=1.5, ge=0.0, le=60.0)
    max_transient_retries: int = Field(default=1, ge=0, le=5)
    retry_backoff_base_s: float = Field(default=2.0, ge=0.1, le=30.0)

    # Browser profile (kept identical across BEFORE / REJECT / ACCEPT)
    headless: bool = Field(default=True)
    browser_channel: str | None = Field(default=None)
    user_agent: str = Field(default=DEFAULT_USER_AGENT)
    locale: str = Field(default="en-GB")
    timezone: str = Field(default="Europe/London")
    accept_language: str = Field(default="en-GB,en;q=0.9")
    viewport_width: int = Field(default=1366, ge=800, le=3840)
    viewport_height: int = Field(default=768, ge=600, le=2160)

    # Observation windows and bounded timeouts
    navigation_timeout_ms: int = Field(default=30000, ge=2000, le=120000)
    banner_wait_ms: int = Field(default=6000, ge=500, le=30000)
    before_observation_s: float = Field(default=8.0, ge=0.5, le=60.0)
    post_consent_observation_s: float = Field(default=8.0, ge=0.5, le=60.0)
    interaction_timeout_ms: int = Field(default=10000, ge=1000, le=45000)

    # UK proxy configuration (never hardcode credentials)
    proxy_server: str | None = Field(default=None)
    proxy_username: str | None = Field(default=None)
    proxy_password: SecretStr | None = Field(default=None)
    proxy_bypass: str | None = Field(default=None)

    # UK geolocation preflight
    uk_geo_provider_url: str = Field(default="https://ipwho.is/")
    uk_geo_timeout_s: float = Field(default=10.0, ge=2.0, le=30.0)
    strict_uk: bool = Field(default=False)
    skip_uk_preflight: bool = Field(default=False)

    # Evidence, privacy & retention
    capture_screenshots: bool = Field(default=True)
    hash_evidence: bool = Field(default=True)
    redact_cookie_values: bool = Field(default=True)
    screenshot_retention_days: int = Field(default=30, ge=1, le=3650)
    anonymisation_salt: SecretStr | None = Field(default=None)

    # Extensibility
    custom_tracker_rules_path: Path | None = Field(default=None)

    # Security policy — MUST remain False for production audits.
    # Only set True explicitly in controlled local test suites.
    allow_private_targets: bool = Field(default=False)

    # Optional local API server (always localhost by default)
    api_host: str = Field(default="127.0.0.1")
    api_port: int = Field(default=8000, ge=1024, le=65535)

    @field_validator(
        "browser_channel",
        "proxy_server",
        "proxy_username",
        "proxy_bypass",
        mode="before",
    )
    @classmethod
    def _empty_str_to_none(cls, value: Any) -> Any:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("proxy_password", "anonymisation_salt", mode="before")
    @classmethod
    def _empty_secret_to_none(cls, value: Any) -> Any:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("custom_tracker_rules_path", mode="before")
    @classmethod
    def _empty_path_to_none(cls, value: Any) -> Any:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    def playwright_proxy_config(self) -> dict[str, str] | None:
        """Build Playwright proxy dict without exposing password in logs."""
        if not self.proxy_server:
            return None
        cfg: dict[str, str] = {"server": self.proxy_server}
        if self.proxy_username:
            cfg["username"] = self.proxy_username
        if self.proxy_password is not None:
            cfg["password"] = self.proxy_password.get_secret_value()
        if self.proxy_bypass:
            cfg["bypass"] = self.proxy_bypass
        return cfg

    def httpx_proxy_url(self) -> str | None:
        """Build an HTTPX proxy URL if proxy_server is configured."""
        if not self.proxy_server:
            return None
        if self.proxy_username and self.proxy_password is not None:
            from urllib.parse import quote, urlsplit, urlunsplit

            parts = urlsplit(self.proxy_server)
            user = quote(self.proxy_username, safe="")
            pwd = quote(self.proxy_password.get_secret_value(), safe="")
            host_port = parts.hostname or ""
            if parts.port:
                host_port = f"{host_port}:{parts.port}"
            return urlunsplit(
                (parts.scheme or "http", f"{user}:{pwd}@{host_port}", parts.path, "", "")
            )
        return self.proxy_server

    def safe_public_snapshot(self) -> dict[str, Any]:
        """Return a sanitised config dictionary safe to persist in manifest.json / SQLite."""
        return {
            "concurrency": self.concurrency,
            "per_domain_delay_s": self.per_domain_delay_s,
            "max_transient_retries": self.max_transient_retries,
            "headless": self.headless,
            "browser_channel": self.browser_channel,
            "locale": self.locale,
            "timezone": self.timezone,
            "accept_language": self.accept_language,
            "viewport": f"{self.viewport_width}x{self.viewport_height}",
            "navigation_timeout_ms": self.navigation_timeout_ms,
            "banner_wait_ms": self.banner_wait_ms,
            "before_observation_s": self.before_observation_s,
            "post_consent_observation_s": self.post_consent_observation_s,
            "interaction_timeout_ms": self.interaction_timeout_ms,
            "proxy_configured": bool(self.proxy_server),
            "uk_geo_provider_url": self.uk_geo_provider_url,
            "strict_uk": self.strict_uk,
            "skip_uk_preflight": self.skip_uk_preflight,
            "capture_screenshots": self.capture_screenshots,
            "hash_evidence": self.hash_evidence,
            "redact_cookie_values": self.redact_cookie_values,
            "screenshot_retention_days": self.screenshot_retention_days,
            "custom_tracker_rules_configured": self.custom_tracker_rules_path is not None,
            "allow_private_targets": self.allow_private_targets,
        }


def load_settings(
    config_file: Path | None = None,
    overrides: dict[str, Any] | None = None,
) -> AuditSettings:
    """Load AuditSettings from .env, optional YAML/JSON file, and explicit overrides."""
    merged: dict[str, Any] = {}
    if config_file is not None:
        if not config_file.exists():
            raise FileNotFoundError(f"Configuration file not found: {config_file}")
        raw_text = config_file.read_text(encoding="utf-8")
        if config_file.suffix.lower() in {".yaml", ".yml"}:
            parsed = yaml.safe_load(raw_text) or {}
        elif config_file.suffix.lower() == ".json":
            parsed = json.loads(raw_text)
        else:
            raise ValueError(f"Unsupported configuration file format: {config_file.suffix}")
        if not isinstance(parsed, dict):
            raise ValueError("Configuration file root must be a key/value mapping.")
        merged.update(parsed)

    if overrides:
        for key, value in overrides.items():
            if value is not None:
                merged[key] = value

    return AuditSettings(**merged)
