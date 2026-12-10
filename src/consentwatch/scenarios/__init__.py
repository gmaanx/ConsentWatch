"""Scenario execution and batch orchestration package."""

from consentwatch.scenarios.batch import (
    ALL_SCENARIOS,
    BatchAuditOrchestrator,
    StrictUKVerificationError,
    generate_run_id,
)
from consentwatch.scenarios.runner import (
    ScenarioRunner,
    classify_navigation_error,
    detect_captcha_or_access_block,
)

__all__ = [
    "ALL_SCENARIOS",
    "BatchAuditOrchestrator",
    "ScenarioRunner",
    "StrictUKVerificationError",
    "classify_navigation_error",
    "detect_captcha_or_access_block",
    "generate_run_id",
]
