"""Free-text sanitizer and prompt-injection defense helpers (FR-V-7).

Strips executable markup, forged delimiter tags, control/bidi characters, and
redacts leaked secrets or PII before storing or displaying threat text fields.
Requirements: FR-V-7, NFR-7.
"""

from __future__ import annotations

import re

from tmp.core.llm.redaction import Redactor

_CONTROL_OR_BIDI_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")
_SCRIPT_BLOCK_RE = re.compile(
    r"<\s*(script|style|iframe|object|embed|system)\b[^>]*>.*?<\s*/\s*\1\s*>",
    flags=re.IGNORECASE | re.DOTALL,
)
_DANGEROUS_TAG_RE = re.compile(
    r"</?\s*(script|style|iframe|object|embed|svg|img|system|assistant|user|tool|data)\b[^>]*>",
    flags=re.IGNORECASE,
)
_SCRIPT_URI_RE = re.compile(r"\b(?:javascript|vbscript|data:text/html)\s*:", flags=re.IGNORECASE)
_MULTI_SPACE_RE = re.compile(r"[ \t]{2,}")
_MULTI_NEWLINE_RE = re.compile(r"\n{3,}")

_REDACTOR = Redactor()


def sanitize_free_text(
    text: str | None,
    *,
    fallback: str = "",
    max_length: int | None = None,
) -> str:
    """Sanitize untrusted free-text threat fields against injection and secret leakage."""
    if not text:
        return fallback

    cleaned = _CONTROL_OR_BIDI_RE.sub("", text)
    cleaned = _SCRIPT_BLOCK_RE.sub(" ", cleaned)
    cleaned = _DANGEROUS_TAG_RE.sub(" ", cleaned)
    cleaned = _SCRIPT_URI_RE.sub("blocked:", cleaned)
    cleaned = _REDACTOR.redact(cleaned).text
    cleaned = _MULTI_SPACE_RE.sub(" ", cleaned)
    cleaned = _MULTI_NEWLINE_RE.sub("\n\n", cleaned).strip()

    if not cleaned:
        return fallback
    if max_length is not None and len(cleaned) > max_length:
        return cleaned[:max_length].rstrip()
    return cleaned
