"""IT Estate report & export renderers (Markdown, JSON, CSV) (FR-IT-6, FR-IT-8)."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Sequence

from pydantic import BaseModel, ConfigDict

from tmp.core.common.exceptions import ValidationError
from tmp.estate.catalog import OPAQUE_APP_DISCLAIMER, EstateOriginConflict, EstateScope
from tmp.estate.coverage import EstateAttackCoverageMap
from tmp.estate.paths import RankedAttackPath

SUPPORTED_ESTATE_EXPORT_FORMATS: tuple[str, ...] = ("md", "json", "csv")
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


class EstateRenderedExport(BaseModel):
    """Rendered IT Estate export payload with content metadata."""

    model_config = ConfigDict(frozen=True)

    format: str
    media_type: str
    extension: str
    content_bytes: bytes


def _csv_safe(value: object) -> str:
    text = str(value)
    if text.startswith(_CSV_FORMULA_PREFIXES):
        return f"'{text}"
    return text


def _render_markdown(
    *,
    project_name: str,
    version_label: str | int,
    scope: EstateScope,
    paths: Sequence[RankedAttackPath],
    coverage: EstateAttackCoverageMap,
    conflicts: Sequence[EstateOriginConflict],
) -> bytes:
    lines: list[str] = [
        f"# IT Estate Threat Model Report — {project_name} ({version_label})",
        "",
        f"> **Scope & Depth Notice (FR-IT-6):** {OPAQUE_APP_DISCLAIMER}",
        "",
        "## 1. Ranked Attack Paths (Primary Output)",
        "",
        f"- **Environment Type:** `{scope.environment_type}`",
        f"- **Sites:** {', '.join(scope.sites) or 'none'}",
        f"- **Networks:** {', '.join(scope.networks) or 'none'}",
        f"- **Accounts:** {', '.join(scope.accounts) or 'none'}",
        f"- **Total Ranked Paths:** {len(paths)}",
        "",
    ]

    if paths:
        lines.extend(
            [
                "| Rank | Score | Severity | Hops | Path | MITRE ATT&CK | Summary |",
                "|---|---|---|---|---|---|---|",
            ]
        )
        for p in paths:
            techs = ", ".join(p.attack_techniques) or "none"
            chain = " -> ".join(p.path_keys)
            lines.append(
                f"| {p.rank} | {p.score:.2f} | {p.severity} | {p.hop_count} "
                f"| `{chain}` | {techs} | {p.summary} |"
            )
    else:
        lines.append("_No attack paths reaching crown-jewel assets were found in this version._")

    lines.extend(
        [
            "",
            "## 2. ATT&CK Control Coverage Map",
            "",
            f"- **Covered:** {coverage.covered_count} | "
            f"**Partial:** {coverage.partial_count} | "
            f"**Gap:** {coverage.gap_count} | "
            f"**Unknown:** {coverage.unknown_count}",
            "",
            "| Technique | Tactic | Status | Paths | Verified Controls | Gaps | Searched |",
            "|---|---|---|---|---|---|---|",
        ]
    )
    for item in coverage.items:
        ver = ", ".join(item.controls_verified) or "none"
        gaps = ", ".join(item.controls_gaps) or "none"
        searched = ", ".join(item.searched) or "none"
        lines.append(
            f"| {item.technique_id} ({item.technique_name}) | {item.tactic} | {item.status} "
            f"| {item.path_count} | {ver} | {gaps} | {searched} |"
        )

    lines.extend(["", "## 3. Design vs Observed Conflicts", ""])
    if conflicts:
        for c in conflicts:
            lines.append(
                f"- `{c.subject_key}` `{c.fact_key}`: design=`{c.design_value}` "
                f"({c.design_source}) vs observed=`{c.observed_value}` "
                f"({c.observed_source}) [observed wins]"
            )
    else:
        lines.append("_No design-vs-observed conflicts detected._")

    lines.append("")
    return "\n".join(lines).encode("utf-8")


def _render_json(
    *,
    project_name: str,
    version_label: str | int,
    scope: EstateScope,
    paths: Sequence[RankedAttackPath],
    coverage: EstateAttackCoverageMap,
    conflicts: Sequence[EstateOriginConflict],
) -> bytes:
    payload = {
        "primary_output_kind": "attack_path",
        "opaque_app_notice": OPAQUE_APP_DISCLAIMER,
        "project_name": project_name,
        "version_label": str(version_label),
        "scope": scope.model_dump(mode="json"),
        "ranked_attack_paths": [p.model_dump(mode="json") for p in paths],
        "coverage_map": coverage.model_dump(mode="json"),
        "design_vs_observed_conflicts": [c.model_dump(mode="json") for c in conflicts],
    }
    return (json.dumps(payload, indent=2, sort_keys=False) + "\n").encode("utf-8")


def _render_csv(
    *,
    paths: Sequence[RankedAttackPath],
) -> bytes:
    buf = io.StringIO()
    fieldnames = [
        "rank",
        "path_id",
        "score",
        "severity",
        "hop_count",
        "entry_key",
        "target_key",
        "attack_techniques",
        "verified_controls_count",
        "unknown_controls_count",
        "summary",
        "opaque_app_notice",
    ]
    writer = csv.DictWriter(buf, fieldnames=fieldnames, lineterminator="\n")
    writer.writeheader()
    if paths:
        for p in paths:
            writer.writerow(
                {
                    "rank": str(p.rank),
                    "path_id": _csv_safe(p.path_id),
                    "score": f"{p.score:.2f}",
                    "severity": _csv_safe(p.severity),
                    "hop_count": str(p.hop_count),
                    "entry_key": _csv_safe(p.entry_key),
                    "target_key": _csv_safe(p.target_key),
                    "attack_techniques": _csv_safe("; ".join(p.attack_techniques)),
                    "verified_controls_count": str(p.verified_controls_count),
                    "unknown_controls_count": str(p.unknown_controls_count),
                    "summary": _csv_safe(p.summary),
                    "opaque_app_notice": OPAQUE_APP_DISCLAIMER,
                }
            )
    else:
        writer.writerow(
            {
                "rank": "0",
                "path_id": "none",
                "score": "0.00",
                "severity": "info",
                "hop_count": "0",
                "entry_key": "",
                "target_key": "",
                "attack_techniques": "",
                "verified_controls_count": "0",
                "unknown_controls_count": "0",
                "summary": "No crown-jewel attack paths identified",
                "opaque_app_notice": OPAQUE_APP_DISCLAIMER,
            }
        )
    return buf.getvalue().encode("utf-8")


def render_estate_export(
    *,
    fmt: str,
    project_name: str,
    version_label: str | int,
    scope: EstateScope,
    paths: Sequence[RankedAttackPath],
    coverage: EstateAttackCoverageMap,
    conflicts: Sequence[EstateOriginConflict],
) -> EstateRenderedExport:
    """Render ranked attack-path-first IT Estate export in md, json, or csv."""
    clean_fmt = fmt.strip().lower()
    if clean_fmt == "markdown":
        clean_fmt = "md"

    if clean_fmt == "md":
        content = _render_markdown(
            project_name=project_name,
            version_label=version_label,
            scope=scope,
            paths=paths,
            coverage=coverage,
            conflicts=conflicts,
        )
        return EstateRenderedExport(
            format="md",
            media_type="text/markdown; charset=utf-8",
            extension="md",
            content_bytes=content,
        )
    if clean_fmt == "json":
        content = _render_json(
            project_name=project_name,
            version_label=version_label,
            scope=scope,
            paths=paths,
            coverage=coverage,
            conflicts=conflicts,
        )
        return EstateRenderedExport(
            format="json",
            media_type="application/json",
            extension="json",
            content_bytes=content,
        )
    if clean_fmt == "csv":
        content = _render_csv(paths=paths)
        return EstateRenderedExport(
            format="csv",
            media_type="text/csv; charset=utf-8",
            extension="csv",
            content_bytes=content,
        )

    raise ValidationError(f"Unsupported estate export format '{fmt}' (supported: md, json, csv)")
