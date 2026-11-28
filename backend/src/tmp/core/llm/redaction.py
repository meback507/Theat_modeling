"""Secrets and PII redaction before external LLM calls (FR-L-4).

Re-exports shared `Redactor` and `RedactionResult` from `tmp.core.common.redaction`.
Requirements: FR-L-4, FR-C-13.
"""

from __future__ import annotations

from tmp.core.common.redaction import RedactionResult, Redactor

__all__ = ["RedactionResult", "Redactor"]
