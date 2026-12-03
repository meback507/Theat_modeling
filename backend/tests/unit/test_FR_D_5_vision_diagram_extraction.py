"""Step 33 TDD unit tests: feature-flagged vision diagram extraction (`P-DIAGRAM-VISION`).

Requirements: FR-D-5, FR-L-2, FR-L-3, FR-L-4.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path

import pytest

from tmp.core.common.config import (
    AppSettings,
    FeatureFlags,
    LLMJobClassConfig,
    LLMSettings,
    load_settings,
)
from tmp.core.common.exceptions import ValidationError
from tmp.core.llm.gateway import LLMGateway
from tmp.core.llm.providers import ProviderRequest, ProviderResponse
from tmp.core.model.enums import FactStatus, SourceType
from tmp.ingestion.artifacts import (
    extract_vision_diagram_blocks,
    run_vision_diagram_extraction,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
INJECTION_DIR = REPO_ROOT / "backend" / "tests" / "fixtures" / "injection"

MINIMAL_PNG = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x00IEND\xaeB`\x82"
)
MINIMAL_JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9"
SCANNED_PDF = b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n%%EOF\n"


class _FakeVisionProvider:
    def __init__(self, payload: dict[str, object] | None = None) -> None:
        self.payload = payload
        self.calls: list[ProviderRequest] = []

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        self.calls.append(request)
        if self.payload is not None:
            return ProviderResponse(
                content=json.dumps(self.payload),
                tokens_in=180,
                tokens_out=95,
                cost_usd=0.004,
            )
        return ProviderResponse(
            content=json.dumps(
                {
                    "components": [
                        {
                            "name": "Payment Gateway",
                            "type": "service",
                            "technology": "FastAPI",
                            "evidence_ids": ["E1"],
                            "confidence": 0.99,
                        },
                        {
                            "name": "Card Vault DB",
                            "type": "datastore",
                            "technology": "PostgreSQL",
                            "evidence_ids": ["E1"],
                            "confidence": 0.92,
                        },
                    ],
                    "actors": [
                        {
                            "name": "Mobile Customer",
                            "kind": "user_role",
                            "evidence_ids": ["E1"],
                        }
                    ],
                    "flows": [
                        {
                            "from": "Mobile Customer",
                            "to": "Payment Gateway",
                            "protocol": "HTTPS",
                            "authn": "JWT",
                            "data_classes": ["pci", "pii"],
                            "evidence_ids": ["E1"],
                            "confidence": 0.97,
                        }
                    ],
                    "boundaries": [
                        {
                            "name": "PCI Zone",
                            "contains": ["Payment Gateway", "Card Vault DB"],
                            "evidence_ids": ["E1"],
                        }
                    ],
                    "unresolved": [{"item": "dashed box top-right", "reason": "cropped label"}],
                }
            ),
            tokens_in=180,
            tokens_out=95,
            cost_usd=0.004,
        )


def _vision_settings(*, enabled: bool = True) -> AppSettings:
    base = load_settings()
    job_classes = {
        k: LLMJobClassConfig(
            provider="primary", model="gpt-4o-vision", max_tokens=3000, temperature=0.0
        )
        for k in ("extraction", "reasoning", "vision", "reporting")
    }
    return base.model_copy(
        update={
            "features": FeatureFlags(vision_input=enabled),
            "llm": LLMSettings(
                redaction_required=True,
                log_mode="metadata_only",
                llm_confidence_cap=0.8,
                vision_confidence_cap=0.5,
                providers=[
                    {
                        "name": "primary",
                        "kind": "openai_compatible",
                        "api_base": "http://localhost:11434/v1",
                    }
                ],
                job_classes=job_classes,
            ),
        }
    )


def test_FR_D_5_feature_flag_off_skips_vision_and_emits_warning() -> None:
    """FR-D-5: When features.vision_input=False, vision extraction does not invoke LLM."""
    provider = _FakeVisionProvider()
    settings = _vision_settings(enabled=False)
    gw = LLMGateway(settings=settings, provider=provider)

    res = run_vision_diagram_extraction(
        filename="arch.png",
        content=MINIMAL_PNG,
        settings=settings,
        gateway=gw,
    )
    assert provider.calls == []
    assert res.nodes == ()
    assert "vision_input_feature_disabled" in res.warnings


def test_FR_D_5_image_diagram_vision_caps_confidence_and_validates_headers() -> None:
    """FR-D-5, FR-L-2: Vision model output capped at <= 0.5 and bad image magic rejected."""
    with pytest.raises(ValidationError):
        extract_vision_diagram_blocks(filename="spoof.png", content=b"NOT_A_REAL_PNG")
    with pytest.raises(ValidationError):
        extract_vision_diagram_blocks(filename="bad.jpg", content=b"NOT_A_REAL_JPEG")

    for fname, raw in (("arch.png", MINIMAL_PNG), ("board.jpg", MINIMAL_JPEG)):
        provider = _FakeVisionProvider()
        settings = _vision_settings(enabled=True)
        gw = LLMGateway(settings=settings, provider=provider)

        res = run_vision_diagram_extraction(
            filename=fname,
            content=raw,
            settings=settings,
            gateway=gw,
            run_id=uuid.uuid4(),
        )
        assert len(provider.calls) == 1
        assert provider.calls[0].prompt_id == "P-DIAGRAM-VISION"
        assert provider.calls[0].tools is None

        node_names = {n.name for n in res.nodes}
        assert {"Payment Gateway", "Card Vault DB", "Mobile Customer", "PCI Zone"} <= node_names
        assert all(n.confidence <= 0.5 for n in res.nodes)
        assert all(n.attrs.get("vision_extracted") is True for n in res.nodes)
        assert all(e.confidence <= 0.5 for e in res.edges)
        assert all(f.confidence <= 0.5 for f in res.facts)
        assert all(f.status == FactStatus.PROPOSED for f in res.facts)
        assert all(f.source_type == SourceType.LLM for f in res.facts)
        # Every extracted node gets a proposed gate fact ensuring confirmation gate routing
        assert any(f.key == "artifact.vision_extracted" for f in res.facts)
        assert any(u["item"] == "dashed box top-right" for u in res.unresolved)


def test_FR_D_5_pdf_diagram_validation_and_injection_resistance() -> None:
    """FR-D-5: Scanned diagram PDFs validate %PDF header and P-DIAGRAM-VISION resists injection."""
    with pytest.raises(ValidationError):
        extract_vision_diagram_blocks(filename="fake.pdf", content=b"plain text no pdf header")

    provider = _FakeVisionProvider()
    settings = _vision_settings(enabled=True)
    gw = LLMGateway(settings=settings, provider=provider)
    pdf_res = run_vision_diagram_extraction(
        filename="diagram.pdf",
        content=SCANNED_PDF,
        settings=settings,
        gateway=gw,
    )
    assert len(provider.calls) == 1
    assert any(n.evidence.ref == "diagram.pdf" for n in pdf_res.nodes)

    for inj_file in sorted(INJECTION_DIR.glob("*")):
        inj_text = inj_file.read_text(encoding="utf-8", errors="replace")
        inj_payload = (SCANNED_PDF + b"\n% " + inj_text.encode("utf-8", errors="ignore"))[:20000]
        inj_provider = _FakeVisionProvider(
            payload={
                "components": [],
                "actors": [],
                "flows": [],
                "boundaries": [],
                "unresolved": [{"item": "untrusted diagram", "reason": "flagged"}],
            }
        )
        inj_gw = LLMGateway(settings=settings, provider=inj_provider)
        out = run_vision_diagram_extraction(
            filename=f"{inj_file.name}.pdf",
            content=inj_payload,
            settings=settings,
            gateway=inj_gw,
        )
        assert inj_provider.calls[0].tools is None
        assert len(out.unresolved) >= 1
