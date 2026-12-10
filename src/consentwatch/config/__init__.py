"""Configuration package for ConsentWatch."""

from consentwatch.config.settings import DEFAULT_USER_AGENT, AuditSettings, load_settings

__all__ = ["AuditSettings", "DEFAULT_USER_AGENT", "load_settings"]
