"""Structured logging with automatic credential redaction."""

from __future__ import annotations

import json
import logging
import re
import sys
from datetime import UTC, datetime
from typing import Any

CREDENTIAL_URL_PATTERN = re.compile(r"(https?://)([^:@/\s]+):([^@/\s]+)@")


def scrub_secrets(text: str, extra_secrets: tuple[str, ...] = ()) -> str:
    """Remove proxy credentials and known secret strings from log messages."""
    scrubbed = CREDENTIAL_URL_PATTERN.sub(r"\1[REDACTED]:[REDACTED]@", text)
    for secret in extra_secrets:
        if secret and len(secret) >= 4:
            scrubbed = scrubbed.replace(secret, "[REDACTED]")
    return scrubbed


class SecretScrubbingFilter(logging.Filter):
    def __init__(self, secrets: tuple[str, ...] = ()) -> None:
        super().__init__()
        self._secrets = tuple(s for s in secrets if s)

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = scrub_secrets(record.msg, self._secrets)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(
                    scrub_secrets(str(a), self._secrets) if isinstance(a, str) else a
                    for a in record.args
                )
            elif isinstance(record.args, dict):
                record.args = {
                    k: scrub_secrets(str(v), self._secrets) if isinstance(v, str) else v
                    for k, v in record.args.items()
                }
        return True


class JsonLogFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)


class _SafeStderrHandler(logging.StreamHandler[Any]):
    """StreamHandler that resolves current sys.stderr dynamically so test runners never hit closed streams."""

    def emit(self, record: logging.LogRecord) -> None:
        self.stream = sys.stderr
        if getattr(self.stream, "closed", False):
            return
        super().emit(record)


def configure_logging(
    level: str = "INFO",
    json_format: bool = False,
    secrets: tuple[str, ...] = (),
) -> logging.Logger:
    """Configure root consentwatch logger cleanly without leaking credentials."""
    logger = logging.getLogger("consentwatch")
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    logger.handlers.clear()

    handler = _SafeStderrHandler()
    handler.addFilter(SecretScrubbingFilter(secrets))
    if json_format:
        handler.setFormatter(JsonLogFormatter())
    else:
        handler.setFormatter(
            logging.Formatter(
                fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
                datefmt="%Y-%m-%dT%H:%M:%S",
            )
        )
    logger.addHandler(handler)
    logger.propagate = False
    return logger
