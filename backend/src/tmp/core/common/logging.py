"""Structured JSON logging helpers with mandatory secret/PII redaction and metadata_only mode.

Requirements: NFR-11, NFR-12, 12-TEST-EVAL s4 (metadata_only logging mode).
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from typing import Any

from tmp.core.common.redaction import Redactor

_LOG_REDACTOR = Redactor()


class JsonFormatter(logging.Formatter):
    """Structured JSON formatter suppressing sensitive source/prompt attributes."""

    def __init__(self, *, metadata_only: bool = True) -> None:
        super().__init__()
        self._metadata_only = metadata_only

    def format(self, record: logging.LogRecord) -> str:
        raw_message = record.getMessage()
        redacted = _LOG_REDACTOR.redact(raw_message)
        payload: dict[str, Any] = {
            "ts": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redacted.text,
        }
        if redacted.counts:
            payload["redaction_counts"] = redacted.counts
        for key in ("run_id", "project_id", "tenant_id", "request_id"):
            value = getattr(record, key, None)
            if value is not None:
                payload[key] = value
        if self._metadata_only:
            payload["log_mode"] = "metadata_only"
        return json.dumps(payload, default=str)


def configure_logging(level: int = logging.INFO, *, metadata_only: bool = True) -> None:
    """Configure root logging handler to emit redacted structured JSON lines."""
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter(metadata_only=metadata_only))
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(level)
