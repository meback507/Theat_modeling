"""Unit tests for Step 45: Signed rule packs, pinning & output template branding.

Requirements: FR-K-3, FR-O-8.
"""

from __future__ import annotations

import datetime as dt
import io
import re
import uuid
import zipfile
import zlib

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tmp.core.common.exceptions import ValidationError
from tmp.core.kb.rules_loader import (
    RulePackManifest,
    RulePackManifestSet,
    assert_rule_pack_pin_matches,
    sign_rule_pack_manifest,
    verify_rule_pack_manifest,
)
from tmp.core.model.enums import Layer, Severity, ThreatState, VerificationState
from tmp.outputs.exporters import ExportBundleMetadata, ExportThreatRow
from tmp.outputs.reports import (
    AssumptionSummaryRow,
    CoverageLayerEntry,
    ReportBranding,
    ReportBundle,
    ReportExecutiveSummary,
    render_docx_report,
    render_pdf_report,
    render_rich_markdown_report,
)


def _sample_manifests() -> RulePackManifestSet:
    return RulePackManifestSet(
        packs=[
            RulePackManifest(
                id="starter-stride",
                version="v1",
                manifest_hash="a" * 64,
                rule_count=10,
                enabled=True,
            ),
            RulePackManifest(
                id="starter-owasp-api",
                version="v2",
                manifest_hash="b" * 64,
                rule_count=5,
                enabled=True,
            ),
        ],
        combined_hash="c" * 64,
    )


def test_FR_K_3_rule_pack_signing_verification_and_pin_enforcement() -> None:
    """Verify HMAC & Ed25519 rule-pack manifest signatures reject tampering & pin mismatch."""
    manifests = _sample_manifests()
    hmac_key = b"rule-pack-signing-secret-32bytes"

    signed_hmac = sign_rule_pack_manifest(manifests, hmac_key=hmac_key, signer_id="ci-signer")
    assert signed_hmac.algorithm == "hmac-sha256"
    verify_rule_pack_manifest(manifests=manifests, signed=signed_hmac, hmac_key=hmac_key)

    # Wrong HMAC key fails
    with pytest.raises(ValidationError):
        verify_rule_pack_manifest(manifests=manifests, signed=signed_hmac, hmac_key=b"wrong-key")

    # Tampered pack list fails
    tampered_manifests = manifests.model_copy(update={"combined_hash": "d" * 64})
    with pytest.raises(ValidationError):
        verify_rule_pack_manifest(
            manifests=tampered_manifests, signed=signed_hmac, hmac_key=hmac_key
        )

    # Ed25519 asymmetric signing & verification
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    signed_ed = sign_rule_pack_manifest(
        manifests, ed25519_private_key=priv, signer_id="release-key-1"
    )
    assert signed_ed.algorithm == "ed25519"
    verify_rule_pack_manifest(manifests=manifests, signed=signed_ed, ed25519_public_key=pub)

    other_pub = Ed25519PrivateKey.generate().public_key()
    with pytest.raises(ValidationError):
        verify_rule_pack_manifest(
            manifests=manifests, signed=signed_ed, ed25519_public_key=other_pub
        )

    # Pin enforcement passes when matching & fails on hash or pack-version drift
    assert_rule_pack_pin_matches(
        manifests=manifests,
        pinned_combined_hash=manifests.combined_hash,
        pinned_packs={"starter-stride": "v1"},
    )
    with pytest.raises(ValidationError, match=r"(?i)pin"):
        assert_rule_pack_pin_matches(
            manifests=manifests,
            pinned_combined_hash="f" * 64,
        )
    with pytest.raises(ValidationError, match=r"(?i)pin"):
        assert_rule_pack_pin_matches(
            manifests=manifests,
            pinned_packs={"starter-stride": "v99"},
        )


def test_FR_O_8_report_branding_renders_across_md_docx_pdf_preserving_invariants() -> None:
    """Admin report branding appears cleanly in MD, DOCX, and PDF alongside required warnings."""
    meta = ExportBundleMetadata(
        project_id=uuid.uuid4(),
        project_name="Payments API",
        version_id=uuid.uuid4(),
        version_label="v1",
        run_id=uuid.uuid4(),
        is_confirmed=False,
        unconfirmed_model=True,
        completeness_score=0.5,
        assessed_layers=2,
        total_layers=9,
        min_confidence=0.6,
        avg_confidence=0.8,
        max_confidence=0.9,
        verified_count=1,
        plausible_count=0,
        needs_info_count=0,
        exported_at=dt.datetime(2026, 12, 6, 12, 0, tzinfo=dt.UTC),
    )
    branding = ReportBranding(
        organization_name="Northstar SecOps",
        report_title_prefix="[CONFIDENTIAL]",
        header_text="Internal AppSec Review Board",
        footer_text="Copyright Northstar Corp - Do Not Distribute",
        classification_label="CONFIDENTIAL",
        accent_color="#1E3A8A",
    )
    bundle = ReportBundle(
        meta=meta,
        branding=branding,
        summary=ReportExecutiveSummary(
            summary="Executive summary",
            key_risks=["Broken Auth"],
            limitations=["Not assessed layers: physical"],
        ),
        coverage_layers=[
            CoverageLayerEntry(
                layer=Layer.DESIGN_CODE,
                status="covered",
                threat_count=1,
                evidence_count=1,
            ),
            CoverageLayerEntry(
                layer=Layer.DATA,
                status="not_assessed",
                threat_count=0,
                evidence_count=0,
            ),
        ],
        assumptions=[AssumptionSummaryRow(text="TLS at LB", status="proposed")],
        threats=[
            ExportThreatRow(
                threat_key="tk:01",
                title="Missing auth on /pay",
                scenario="Anonymous access to checkout endpoint.",
                layer=Layer.DESIGN_CODE,
                state=ThreatState.PROPOSED,
                verification=VerificationState.VERIFIED,
                confidence=0.9,
                risk_score=16.0,
                risk_level=Severity.CRITICAL,
                residual_risk=Severity.CRITICAL,
                unconfirmed_model=True,
                controls=[],
                tags=["STRIDE:E"],
                evidence_refs=["file:app/routes.py:12-18"],
            )
        ],
    )

    md_bytes, _, _ = render_rich_markdown_report(bundle)
    md_text = md_bytes.decode("utf-8")
    assert "Northstar SecOps" in md_text
    assert "[CONFIDENTIAL]" in md_text
    assert "Internal AppSec Review Board" in md_text
    assert "Copyright Northstar Corp - Do Not Distribute" in md_text
    assert "UNCONFIRMED MODEL" in md_text
    assert "file:app/routes.py:12-18" in md_text

    docx_bytes, _, _ = render_docx_report(bundle)
    with zipfile.ZipFile(io.BytesIO(docx_bytes)) as zf:
        doc_xml = zf.read("word/document.xml").decode("utf-8")
    assert "Northstar SecOps" in doc_xml
    assert "CONFIDENTIAL" in doc_xml
    assert "Copyright Northstar Corp - Do Not Distribute" in doc_xml
    assert "UNCONFIRMED MODEL" in doc_xml

    pdf_bytes, _, _ = render_pdf_report(bundle)
    streams = re.findall(rb"stream\n(.*?)\nendstream", pdf_bytes, flags=re.DOTALL)
    pdf_decoded = "\n".join(zlib.decompress(s).decode("latin-1") for s in streams)
    assert "Northstar SecOps" in pdf_decoded
    assert "Copyright Northstar Corp - Do Not Distribute" in pdf_decoded
    assert "UNCONFIRMED MODEL" in pdf_decoded
