"""Step 20 unit tests: CSV/JSON/Markdown exports metadata embedding and CLI parser/API routes.

Requirements: FR-O-1, FR-O-9, FR-I-1, NFR-12.
"""

from __future__ import annotations

import csv
import io
import json
import uuid

from tmp.api.app import create_app
from tmp.cli.main import build_parser
from tmp.core.model.enums import Layer, Severity, ThreatState, VerificationState
from tmp.outputs.exporters import (
    ExportBundleMetadata,
    ExportThreatRow,
    render_csv_export,
    render_json_export,
    render_markdown_export,
)


def _sample_metadata(*, unconfirmed: bool) -> ExportBundleMetadata:
    return ExportBundleMetadata(
        project_id=uuid.uuid4(),
        project_name="Orders API",
        version_id=uuid.uuid4(),
        version_label="v1.0",
        run_id=uuid.uuid4(),
        is_confirmed=not unconfirmed,
        unconfirmed_model=unconfirmed,
        completeness_score=0.67,
        assessed_layers=6,
        total_layers=9,
        min_confidence=0.45,
        avg_confidence=0.72,
        max_confidence=0.90,
        verified_count=1,
        plausible_count=1,
        needs_info_count=0,
    )


def _sample_rows() -> list[ExportThreatRow]:
    return [
        ExportThreatRow(
            threat_key="t-bola-1",
            title="=CMD injection style title on GET /orders/{id}",
            scenario="Caller swaps order ID without ownership check.",
            layer=Layer.IDENTITY_ACCESS,
            state=ThreatState.ACCEPTED,
            verification=VerificationState.VERIFIED,
            confidence=0.90,
            risk_score=20.0,
            risk_level=Severity.CRITICAL,
            residual_risk=Severity.HIGH,
            unconfirmed_model=True,
            controls=["MIT-AUTHZ-OBJ:present"],
            tags=["CWE:CWE-639", "OWASP-API:API1:2023"],
            evidence_refs=["file:app/orders.py:10-20"],
        ),
        ExportThreatRow(
            threat_key="t-tls-2",
            title="Cleartext internal callback",
            scenario="Outbound webhook uses HTTP instead of HTTPS.",
            layer=Layer.APIS_INTEGRATIONS,
            state=ThreatState.PROPOSED,
            verification=VerificationState.PLAUSIBLE,
            confidence=0.55,
            risk_score=12.0,
            risk_level=Severity.HIGH,
            residual_risk=Severity.HIGH,
            unconfirmed_model=True,
            controls=["MIT-TLS:proposed"],
            tags=["CWE:CWE-319"],
            evidence_refs=["file:app/hooks.py:5-8"],
        ),
    ]


def test_FR_O_1_FR_O_9_exports_contain_required_metadata_and_neutralize_csv_formulas() -> None:
    """FR-O-1, FR-O-9: CSV, JSON, Markdown exports embed metadata & unconfirmed banner."""
    meta = _sample_metadata(unconfirmed=True)
    rows = _sample_rows()

    # JSON export checks
    json_bytes = render_json_export(meta, rows)
    doc = json.loads(json_bytes.decode("utf-8"))
    jmeta = doc["metadata"]
    assert jmeta["model_version_id"] == str(meta.version_id)
    assert jmeta["run_id"] == str(meta.run_id)
    assert jmeta["completeness"]["score"] == 0.67
    assert jmeta["confidence_summary"]["avg"] == 0.72
    assert jmeta["unconfirmed_model"] is True
    assert "UNCONFIRMED" in str(jmeta["unconfirmed_warning"]).upper()
    assert len(doc["threats"]) == 2

    # CSV export checks (leading metadata comment headers + formula injection protection)
    csv_text = render_csv_export(meta, rows).decode("utf-8")
    assert f"# model_version_id: {meta.version_id}" in csv_text
    assert f"# run_id: {meta.run_id}" in csv_text
    assert "# completeness_score: 0.67" in csv_text
    assert "# confidence_summary:" in csv_text
    assert "# unconfirmed_model: true" in csv_text

    data_lines = [line for line in csv_text.splitlines() if not line.startswith("#")]
    parsed_rows = list(csv.DictReader(io.StringIO("\n".join(data_lines))))
    assert len(parsed_rows) == 2
    assert parsed_rows[0]["title"].startswith("'=CMD")

    # Markdown export checks
    md_text = render_markdown_export(meta, rows).decode("utf-8")
    assert str(meta.version_id) in md_text
    assert str(meta.run_id) in md_text
    assert "0.67" in md_text
    assert "0.72" in md_text
    assert "UNCONFIRMED MODEL" in md_text.upper()
    assert "t-bola-1" in md_text


def test_FR_O_1_I_1_openapi_section_7_routes_and_cli_subcommands() -> None:
    """FR-O-1, FR-I-1, NFR-12: Section 7 export routes exposed and CLI commands parse cleanly."""
    paths = create_app().openapi()["paths"]
    expected = {
        "/api/v1/versions/{version_id}/exports": {"post"},
        "/api/v1/exports/{export_id}": {"get"},
        "/api/v1/exports/{export_id}/download": {"get"},
    }
    for path, methods in expected.items():
        assert path in paths, f"Missing OpenAPI export route: {path}"
        assert methods <= set(paths[path].keys())

    parser = build_parser()
    assert (
        parser.parse_args(["login", "--server", "http://localhost:8000", "--token", "tok"]).command
        == "login"
    )
    assert parser.parse_args(["project", "create", "--file", "proj.yaml"]).subcommand == "create"
    assert (
        parser.parse_args(
            [
                "input",
                "add",
                "--project",
                "p1",
                "--repo",
                "https://github.com/org/app",
                "--ref",
                "main",
            ]
        ).subcommand
        == "add"
    )
    rs = parser.parse_args(["run", "start", "--project", "p1", "--wait"])
    assert rs.subcommand == "start" and rs.wait is True
    assert parser.parse_args(["run", "wait", "--run", "r1"]).subcommand == "wait"
    exp = parser.parse_args(
        ["export", "--version", "v1", "--format", "csv", "--out", "threats.csv"]
    )
    assert exp.command == "export" and exp.format == "csv"
