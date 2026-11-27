"""Schema, evidence-ID, line-range, and confidence-cap validator for LLM outputs.

Requirements: FR-L-3, FR-V-1, FR-V-7.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

import jsonschema

from tmp.core.common.exceptions import ValidationError
from tmp.core.llm.prompts import DataBlock

_QUOTE_RE = re.compile(r"^(E\d+):(\d+)(?:-(\d+))?$")


@dataclass(frozen=True)
class ValidationOutcome:
    """Validated and normalized LLM JSON output."""

    data: dict[str, Any]
    confidence_capped: bool


def _collect_evidence_refs(node: Any, ids: list[str], quotes: list[str]) -> None:
    if isinstance(node, dict):
        ev_list = node.get("evidence_ids")
        if isinstance(ev_list, list):
            ids.extend(str(item) for item in ev_list)
        ev_single = node.get("evidence_id")
        if isinstance(ev_single, str) and ev_single:
            ids.append(ev_single)
        quote_loc = node.get("quote_location")
        if isinstance(quote_loc, str) and quote_loc:
            quotes.append(quote_loc)
        for val in node.values():
            _collect_evidence_refs(val, ids, quotes)
    elif isinstance(node, list):
        for item in node:
            _collect_evidence_refs(item, ids, quotes)


def _apply_confidence_cap(node: Any, cap: float) -> bool:
    capped = False
    if isinstance(node, dict):
        if "confidence" in node and isinstance(node["confidence"], (int, float)):
            val = float(node["confidence"])
            if val > cap:
                node["confidence"] = cap
                capped = True
        for val in node.values():
            if _apply_confidence_cap(val, cap):
                capped = True
    elif isinstance(node, list):
        for item in node:
            if _apply_confidence_cap(item, cap):
                capped = True
    return capped


def validate_llm_output(
    *,
    raw_content: str,
    schema: dict[str, Any],
    evidence_blocks: dict[str, DataBlock],
    confidence_cap: float,
) -> ValidationOutcome:
    """Validate raw JSON text against JSON Schema, evidence IDs, line ranges, and caps."""
    stripped = raw_content.strip()
    if stripped.startswith("```"):
        raise ValidationError("Markdown fences are not permitted; output raw JSON only")
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError as exc:
        raise ValidationError(f"Output is not valid JSON: {exc.msg}") from exc

    if not isinstance(parsed, dict):
        raise ValidationError("Top-level LLM output must be a JSON object")

    try:
        jsonschema.validate(instance=parsed, schema=schema)
    except jsonschema.ValidationError as exc:
        raise ValidationError(f"Schema validation error: {exc.message}") from exc

    # Enforce searched[] when returning absent control (value is False)
    if parsed.get("value") is False:
        searched = parsed.get("searched")
        if not isinstance(searched, list) or len(searched) == 0:
            raise ValidationError("value=false requires a non-empty searched list")

    # Enforce cited evidence_ids and quote_location ranges exist in supplied data blocks
    cited_ids: list[str] = []
    quote_locs: list[str] = []
    _collect_evidence_refs(parsed, cited_ids, quote_locs)

    for ev_id in cited_ids:
        if ev_id not in evidence_blocks:
            raise ValidationError(f"Forged evidence_id referenced: {ev_id}")

    for quote in quote_locs:
        match = _QUOTE_RE.match(quote.strip())
        if not match:
            raise ValidationError(f"Invalid quote_location format: {quote}")
        ev_id = match.group(1)
        q_start = int(match.group(2))
        q_end = int(match.group(3) or match.group(2))
        block = evidence_blocks.get(ev_id)
        if block is None:
            raise ValidationError(f"Forged evidence_id in quote_location: {ev_id}")
        if block.start_line is not None and block.end_line is not None:
            if q_start < block.start_line or q_end > block.end_line or q_start > q_end:
                raise ValidationError(
                    f"quote_location {quote} outside excerpt range "
                    f"{block.start_line}-{block.end_line}"
                )

    capped = _apply_confidence_cap(parsed, confidence_cap)
    return ValidationOutcome(data=parsed, confidence_capped=capped)
