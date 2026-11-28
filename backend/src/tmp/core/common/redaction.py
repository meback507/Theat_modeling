"""Shared secrets and PII redaction engine (FR-L-4, FR-C-13, NFR-7, 12-TEST-EVAL s4).

Uses detect-secrets detectors combined with regex patterns. Returns redacted
text and per-category counts only — never original secret or PII values.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field

from detect_secrets.core.scan import scan_line
from detect_secrets.settings import transient_settings

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bAKIA[0-9A-Z]{16}(?:_[A-Z0-9]+)?\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9_]{16,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"(?i)\b(?:bearer)\s+[A-Za-z0-9._\-]{20,}"),
    re.compile(
        r"(?i)\b(?:api_key|apikey|secret|password|passwd|token)\s*[:=]\s*['\"][^'\"]{8,}['\"]"
    ),
)

_PII_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "pii_email",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "PII_EMAIL",
    ),
    (
        "pii_ssn",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "PII_SSN",
    ),
    (
        "pii_phone",
        re.compile(r"(?<!\d)(?:\+?\d{1,3}[\s.-])?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\d)"),
        "PII_PHONE",
    ),
)


@dataclass
class RedactionResult:
    """Redacted text and non-sensitive category counts."""

    text: str
    counts: dict[str, int] = field(default_factory=dict)


def _detect_secrets_spans(text: str) -> list[str]:
    """Identify candidate secret substrings using detect-secrets plugins."""
    found: list[str] = []
    plugins_config = [
        {"name": "AWSKeyDetector"},
        {"name": "GitHubTokenDetector"},
        {"name": "JwtTokenDetector"},
        {"name": "PrivateKeyDetector"},
        {"name": "SlackDetector"},
        {"name": "StripeDetector"},
        {"name": "BasicAuthDetector"},
    ]
    with transient_settings({"plugins_used": plugins_config}):
        for line in text.splitlines():
            for secret in scan_line(line):
                if secret.secret_value and len(secret.secret_value) >= 8:
                    found.append(secret.secret_value)
    return found


class Redactor:
    """Redacts secrets and PII into indexed placeholders (`<SECRET_1>`, `<PII_EMAIL_1>`)."""

    def redact(self, text: str) -> RedactionResult:
        """Return redacted text and category counts only."""
        if not text:
            return RedactionResult(text="", counts={})

        counts: dict[str, int] = {}
        placeholders: dict[str, str] = {}
        updated = text

        def _replace_match(raw_value: str, category: str, prefix: str) -> str:
            existing = placeholders.get(raw_value)
            if existing is not None:
                return existing
            idx = counts.get(category, 0) + 1
            counts[category] = idx
            token = f"<{prefix}_{idx}>"
            placeholders[raw_value] = token
            return token

        def _make_sub(category: str, prefix: str) -> Callable[[re.Match[str]], str]:
            return lambda match: _replace_match(match.group(0), category, prefix)

        for pattern in _SECRET_PATTERNS:
            updated = pattern.sub(_make_sub("secret", "SECRET"), updated)

        for secret_val in _detect_secrets_spans(updated):
            if secret_val in updated and not secret_val.startswith("<SECRET_"):
                token = _replace_match(secret_val, "secret", "SECRET")
                updated = updated.replace(secret_val, token)

        for category, pattern, prefix in _PII_PATTERNS:
            updated = pattern.sub(_make_sub(category, prefix), updated)

        return RedactionResult(text=updated, counts=counts)
