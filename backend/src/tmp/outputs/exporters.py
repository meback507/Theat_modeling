"""Threat register exporters in CSV, JSON, and Markdown formats (FR-O-1, FR-O-9).

Every exported bundle embeds model version, run ID, completeness score,
confidence summary, and explicit unconfirmed-model banner when applicable.
Requirements: FR-O-1, FR-O-9.
"""

from __future__ import annotations

import csv
import datetime as dt
import io
import json
import uuid
from collections.abc import Sequence
from typing import Any, Literal

from pydantic import BaseModel, Field

from tmp.core.common.exceptions import ValidationError
from tmp.core.common.redaction import Redactor
from tmp.core.model.enums import Layer, Severity, ThreatState, VerificationState

ExportFormat = Literal[
    "csv",
    "json",
    "md",
    "otm",
    "sarif",
    "mermaid",
    "svg",
    "drawio",
    "pdf",
    "docx",
    "tests",
]

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_EXPORT_REDACTOR = Redactor()


def _redact_text(text: str) -> str:
    return _EXPORT_REDACTOR.redact(text).text


def _sanitize_meta(meta: ExportBundleMetadata) -> ExportBundleMetadata:
    return meta.model_copy(
        update={
            "project_name": _redact_text(meta.project_name),
            "version_label": _redact_text(meta.version_label) if meta.version_label else None,
        }
    )


def _sanitize_row(row: ExportThreatRow) -> ExportThreatRow:
    return row.model_copy(
        update={
            "threat_key": _redact_text(row.threat_key),
            "title": _redact_text(row.title),
            "scenario": _redact_text(row.scenario),
            "controls": [_redact_text(c) for c in row.controls],
            "tags": [_redact_text(t) for t in row.tags],
            "evidence_refs": [_redact_text(e) for e in row.evidence_refs],
        }
    )


class ExportBundleMetadata(BaseModel):
    """Metadata embedded inside every exported register artifact (FR-O-9)."""

    project_id: uuid.UUID
    project_name: str
    version_id: uuid.UUID
    version_label: str | None = None
    run_id: uuid.UUID | None = None
    is_confirmed: bool
    unconfirmed_model: bool
    completeness_score: float = Field(ge=0.0, le=1.0)
    assessed_layers: int = 0
    total_layers: int = 9
    min_confidence: float | None = None
    avg_confidence: float | None = None
    max_confidence: float | None = None
    verified_count: int = 0
    plausible_count: int = 0
    needs_info_count: int = 0
    exported_at: dt.datetime = Field(default_factory=lambda: dt.datetime.now(dt.UTC))


class ExportThreatRow(BaseModel):
    """Flattened threat record serialized across CSV, JSON, and Markdown exports."""

    threat_key: str
    title: str
    scenario: str
    layer: Layer
    state: ThreatState
    verification: VerificationState
    confidence: float
    risk_score: float | None = None
    risk_level: Severity | None = None
    residual_risk: Severity | None = None
    unconfirmed_model: bool = False
    controls: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)
    assignee: uuid.UUID | None = None
    due_date: dt.date | None = None


def _safe_csv_cell(text: str) -> str:
    """Prevent CSV formula injection when opened in spreadsheets."""
    if text and text[0] in _FORMULA_PREFIXES:
        return "'" + text
    return text


def _unconfirmed_warning_text(meta: ExportBundleMetadata) -> str | None:
    if meta.unconfirmed_model or not meta.is_confirmed:
        return (
            "UNCONFIRMED MODEL: Draft model assumptions/facts remain unconfirmed or skipped gate; "
            "treat exported findings accordingly."
        )
    return None


def _metadata_dict(meta: ExportBundleMetadata, threat_count: int) -> dict[str, Any]:
    return {
        "project_id": str(meta.project_id),
        "project_name": meta.project_name,
        "model_version_id": str(meta.version_id),
        "version_label": meta.version_label,
        "run_id": str(meta.run_id) if meta.run_id else None,
        "is_confirmed": meta.is_confirmed,
        "unconfirmed_model": meta.unconfirmed_model,
        "unconfirmed_warning": _unconfirmed_warning_text(meta),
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
        "total_threats": threat_count,
        "exported_at": meta.exported_at.isoformat(),
    }


def render_json_export(meta: ExportBundleMetadata, rows: Sequence[ExportThreatRow]) -> bytes:
    """Render structured JSON export embedding full metadata and threats (FR-O-1, FR-O-9)."""
    payload = {
        "metadata": _metadata_dict(meta, len(rows)),
        "threats": [r.model_dump(mode="json") for r in rows],
    }
    return json.dumps(payload, indent=2, sort_keys=False).encode("utf-8")


def render_csv_export(meta: ExportBundleMetadata, rows: Sequence[ExportThreatRow]) -> bytes:
    """Render RFC 4180 CSV register with embedded metadata comment headers (FR-O-1, FR-O-9)."""
    buf = io.StringIO()
    conf_str = (
        f"min={meta.min_confidence}, avg={meta.avg_confidence}, max={meta.max_confidence}, "
        f"verified={meta.verified_count}, plausible={meta.plausible_count}, "
        f"needs_info={meta.needs_info_count}"
    )
    buf.write(f"# project: {meta.project_name} ({meta.project_id})\n")
    buf.write(f"# model_version_id: {meta.version_id}\n")
    buf.write(f"# run_id: {meta.run_id or 'none'}\n")
    buf.write(
        f"# completeness_score: {round(meta.completeness_score, 4)} "
        f"({meta.assessed_layers}/{meta.total_layers} layers)\n"
    )
    buf.write(f"# confidence_summary: {conf_str}\n")
    buf.write(f"# is_confirmed: {'true' if meta.is_confirmed else 'false'}\n")
    buf.write(f"# unconfirmed_model: {'true' if meta.unconfirmed_model else 'false'}\n")
    warn = _unconfirmed_warning_text(meta)
    if warn:
        buf.write(f"# unconfirmed_warning: {warn}\n")

    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(
        [
            "threat_key",
            "title",
            "layer",
            "state",
            "verification",
            "confidence",
            "risk_score",
            "risk_level",
            "residual_risk",
            "unconfirmed_model",
            "assignee",
            "due_date",
            "controls",
            "tags",
            "evidence_refs",
            "scenario",
        ]
    )
    for r in rows:
        writer.writerow(
            [
                _safe_csv_cell(r.threat_key),
                _safe_csv_cell(r.title),
                r.layer.value,
                r.state.value,
                r.verification.value,
                f"{r.confidence:.2f}",
                f"{r.risk_score:.2f}" if r.risk_score is not None else "",
                r.risk_level.value if r.risk_level else "",
                r.residual_risk.value if r.residual_risk else "",
                "true" if r.unconfirmed_model else "false",
                str(r.assignee) if r.assignee else "",
                r.due_date.isoformat() if r.due_date else "",
                _safe_csv_cell("; ".join(r.controls)),
                _safe_csv_cell("; ".join(r.tags)),
                _safe_csv_cell("; ".join(r.evidence_refs)),
                _safe_csv_cell(r.scenario),
            ]
        )
    return buf.getvalue().encode("utf-8")


def render_markdown_export(meta: ExportBundleMetadata, rows: Sequence[ExportThreatRow]) -> bytes:
    """Render Markdown threat report embedding metadata banner and tables (FR-O-1, FR-O-9)."""
    lines: list[str] = [
        f"# Threat Register Export — {meta.project_name}",
        "",
    ]
    warn = _unconfirmed_warning_text(meta)
    if warn:
        lines.extend([f"> **WARNING — {warn}**", ""])

    lines.extend(
        [
            "## Export Metadata",
            "",
            f"- **Project:** `{meta.project_name}` (`{meta.project_id}`)",
            f"- **Model Version:** `{meta.version_id}` ({meta.version_label or 'unlabeled'})",
            f"- **Run ID:** `{meta.run_id}`" if meta.run_id else "- **Run ID:** `none`",
            f"- **Confirmed Model:** `{'yes' if meta.is_confirmed else 'no'}` "
            f"(`unconfirmed_model={str(meta.unconfirmed_model).lower()}`)",
            f"- **Completeness Score:** `{round(meta.completeness_score, 4)}` "
            f"({meta.assessed_layers}/{meta.total_layers} layers assessed)",
            f"- **Confidence Summary:** min={meta.min_confidence}, avg={meta.avg_confidence}, "
            f"max={meta.max_confidence} (verified={meta.verified_count}, "
            f"plausible={meta.plausible_count}, needs_info={meta.needs_info_count})",
            f"- **Exported At:** `{meta.exported_at.isoformat()}`",
            "",
            "## Threat Register Summary",
            "",
            "| Key | Title | Layer | State | Verification | Confidence | Risk | Residual |",
            "|---|---|---|---|---|---:|---|---|",
        ]
    )
    for r in rows:
        safe_title = r.title.replace("|", "\\|").replace("\n", " ")
        risk_lbl = r.risk_level.value if r.risk_level else "unscored"
        res_lbl = r.residual_risk.value if r.residual_risk else risk_lbl
        lines.append(
            f"| `{r.threat_key}` | {safe_title} | `{r.layer.value}` | `{r.state.value}` | "
            f"`{r.verification.value}` | {r.confidence:.2f} | `{risk_lbl}` | `{res_lbl}` |"
        )

    lines.append("")
    for r in rows:
        lines.extend(
            [
                f"### {r.threat_key}: {r.title}",
                "",
                r.scenario,
                "",
                f"- **Controls:** {', '.join(r.controls) if r.controls else 'none'}",
                f"- **Tags:** {', '.join(r.tags) if r.tags else 'none'}",
                f"- **Evidence:** {', '.join(r.evidence_refs) if r.evidence_refs else 'none'}",
                "",
            ]
        )
    return "\n".join(lines).encode("utf-8")


def render_export_bytes(
    *,
    fmt: str,
    meta: ExportBundleMetadata,
    rows: Sequence[ExportThreatRow],
) -> tuple[bytes, str, str]:
    """Render redacted export bytes and return `(payload_bytes, media_type, file_extension)`."""
    safe_meta = _sanitize_meta(meta)
    safe_rows = [_sanitize_row(r) for r in rows]
    norm = fmt.strip().lower()
    if norm == "json":
        return render_json_export(safe_meta, safe_rows), "application/json", "json"
    if norm == "csv":
        return render_csv_export(safe_meta, safe_rows), "text/csv; charset=utf-8", "csv"
    if norm == "md":
        return render_markdown_export(safe_meta, safe_rows), "text/markdown; charset=utf-8", "md"
    if norm == "sarif":
        from tmp.outputs.sarif import render_sarif_export

        return render_sarif_export(safe_meta, safe_rows)
    raise ValidationError(
        f"Unsupported or unimplemented export format '{fmt}' "
        "(use csv, json, md, sarif, otm, mermaid, svg, drawio, pdf, docx, tests)"
    )
