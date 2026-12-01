"""SARIF 2.1.0 exporter embedding threat locations, suppressions, and metadata (FR-O-5, FR-O-9).

Requirements: FR-O-5, FR-O-9, AGENTS.md Rule 7.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from typing import Any

from tmp.core.common.redaction import Redactor
from tmp.core.model.enums import Severity, ThreatState
from tmp.outputs.exporters import ExportBundleMetadata, ExportThreatRow

_SARIF_REDACTOR = Redactor()
_LINE_SUFFIX_RE = re.compile(r"^(?P<uri>.+?):(?P<start>\d+)(?:-(?P<end>\d+))?$")


def _clean(text: str) -> str:
    return _SARIF_REDACTOR.redact(text).text


def _sarif_level(row: ExportThreatRow) -> str:
    sev = row.residual_risk or row.risk_level
    if sev in {Severity.CRITICAL, Severity.HIGH}:
        return "error"
    if sev == Severity.MEDIUM:
        return "warning"
    return "note"


def _security_severity(row: ExportThreatRow) -> str:
    sev = row.residual_risk or row.risk_level
    if sev == Severity.CRITICAL:
        return "9.5"
    if sev == Severity.HIGH:
        return "7.5"
    if sev == Severity.MEDIUM:
        return "5.0"
    if sev == Severity.LOW:
        return "2.5"
    return "1.0"


def _parse_location(ev_ref: str) -> dict[str, Any] | None:
    cleaned = _clean(ev_ref).strip()
    if ":" not in cleaned:
        return None
    _, rest = cleaned.split(":", 1)
    m = _LINE_SUFFIX_RE.match(rest)
    if m:
        uri = m.group("uri")
        start = int(m.group("start"))
        end = int(m.group("end") or start)
        return {
            "physicalLocation": {
                "artifactLocation": {"uri": uri},
                "region": {"startLine": start, "endLine": end},
            }
        }
    return {"physicalLocation": {"artifactLocation": {"uri": rest}}}


def render_sarif_export(
    meta: ExportBundleMetadata,
    rows: Sequence[ExportThreatRow],
) -> tuple[bytes, str, str]:
    """Render valid SARIF v2.1.0 report embedding FR-O-9 provenance metadata (FR-O-5)."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    unconfirmed = meta.unconfirmed_model or not meta.is_confirmed

    for row in rows:
        rule_id = row.threat_key
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": _clean(row.title),
                "shortDescription": {"text": _clean(row.title)},
                "fullDescription": {"text": _clean(row.scenario)},
                "properties": {
                    "layer": row.layer.value,
                    "tags": [_clean(t) for t in row.tags],
                    "security-severity": _security_severity(row),
                },
            }

        locations = [loc for ev in row.evidence_refs if (loc := _parse_location(ev)) is not None]
        if not locations:
            locations = [{"physicalLocation": {"artifactLocation": {"uri": "architecture-model"}}}]

        prefix = "[UNCONFIRMED] " if (unconfirmed or row.unconfirmed_model) else ""
        res_entry: dict[str, Any] = {
            "ruleId": rule_id,
            "level": _sarif_level(row),
            "message": {"text": f"{prefix}{_clean(row.title)} -- {_clean(row.scenario)}"},
            "locations": locations,
            "properties": {
                "threat_key": _clean(row.threat_key),
                "state": row.state.value,
                "verification": row.verification.value,
                "confidence": round(row.confidence, 2),
                "risk_score": row.risk_score,
                "risk_level": row.risk_level.value if row.risk_level else None,
                "residual_risk": row.residual_risk.value if row.residual_risk else None,
                "unconfirmed_model": row.unconfirmed_model or unconfirmed,
                "controls": [_clean(c) for c in row.controls],
                "tags": [_clean(t) for t in row.tags],
                "layer": row.layer.value,
            },
        }
        if row.state in {ThreatState.REJECTED, ThreatState.RISK_ACCEPTED, ThreatState.MITIGATED}:
            res_entry["suppressions"] = [
                {
                    "kind": "external",
                    "status": "accepted" if row.state != ThreatState.REJECTED else "rejected",
                    "justification": f"Threat state: {row.state.value}",
                }
            ]
        results.append(res_entry)

    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Threat Modeling Platform",
                        "version": "0.1.0",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
                "properties": {
                    "tmp": {
                        "project_id": str(meta.project_id),
                        "project_name": _clean(meta.project_name),
                        "model_version_id": str(meta.version_id),
                        "version_label": _clean(meta.version_label) if meta.version_label else None,
                        "run_id": str(meta.run_id) if meta.run_id else None,
                        "is_confirmed": meta.is_confirmed,
                        "unconfirmed_model": unconfirmed,
                        "completeness": {
                            "score": round(meta.completeness_score, 4),
                            "assessed_layers": meta.assessed_layers,
                            "total_layers": meta.total_layers,
                        },
                        "confidence_summary": {
                            "min": meta.min_confidence,
                            "avg": meta.avg_confidence,
                            "max": meta.max_confidence,
                            "verified": meta.verified_count,
                            "plausible": meta.plausible_count,
                            "needs_info": meta.needs_info_count,
                        },
                        "exported_at": meta.exported_at.isoformat(),
                    }
                },
            }
        ],
    }
    return json.dumps(payload, indent=2).encode("utf-8"), "application/sarif+json", "sarif"
