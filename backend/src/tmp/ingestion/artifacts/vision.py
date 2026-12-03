"""Feature-flagged image and diagram-PDF vision extraction via P-DIAGRAM-VISION (FR-D-5).

Requirements: FR-D-5, FR-L-2, FR-L-3, FR-L-4, FR-M-2, AGENTS.md Rules 1, 5, 6, 7.
Every extracted item is capped at `vision_confidence_cap` (<= 0.5, "low") and
routed unconditionally as `PROPOSED` through the confirmation gate.
"""

from __future__ import annotations

import base64
import hashlib
import uuid
from typing import Any

from sqlalchemy.orm import Session

from tmp.core.common.config import AppSettings, load_settings
from tmp.core.common.exceptions import ValidationError
from tmp.core.common.redaction import Redactor
from tmp.core.llm.gateway import GatewayRequest, LLMGateway
from tmp.core.llm.prompts import DataBlock
from tmp.core.llm.providers import LLMProvider
from tmp.ingestion.artifacts.documents import (
    DocumentExtractionResult,
    DocumentPassage,
    apply_extraction_payload,
)
from tmp.ingestion.artifacts.models import (
    DEFAULT_MAX_ARTIFACT_BYTES,
    ParsedArtifactEdge,
    ParsedArtifactFact,
    ParsedArtifactNode,
)

VISION_IMAGE_SUFFIXES = (".png", ".jpg", ".jpeg")
_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_JPEG_MAGIC = b"\xff\xd8\xff"
_PDF_MAGIC = b"%PDF-"
_MAX_B64_PREVIEW_CHARS = 4096


def is_vision_image_filename(filename: str) -> bool:
    """Return True for supported raster diagram image extensions."""
    return filename.strip().lower().endswith(VISION_IMAGE_SUFFIXES)


def _validate_diagram_media(
    *,
    filename: str,
    content: bytes,
    max_bytes: int,
) -> tuple[str, str]:
    if not filename or not filename.strip():
        raise ValidationError("Vision diagram filename must not be empty")
    if not content:
        raise ValidationError(f"Vision diagram '{filename}' is empty")
    if len(content) > max_bytes:
        raise ValidationError(
            f"Vision diagram '{filename}' exceeds maximum allowed size of {max_bytes} bytes"
        )

    lower = filename.strip().lower()
    if lower.endswith(".png"):
        if not content.startswith(_PNG_MAGIC):
            raise ValidationError(f"File '{filename}' does not have a valid PNG signature")
        return "image/png", "png_image"
    if lower.endswith((".jpg", ".jpeg")):
        if not content.startswith(_JPEG_MAGIC):
            raise ValidationError(f"File '{filename}' does not have a valid JPEG signature")
        return "image/jpeg", "jpeg_image"
    if lower.endswith(".pdf"):
        if not content[:64].lstrip().startswith(_PDF_MAGIC):
            raise ValidationError(f"File '{filename}' does not have a valid %PDF header")
        return "application/pdf", "pdf_diagram"

    raise ValidationError(f"Unsupported vision diagram format for '{filename}'")


def extract_vision_diagram_blocks(
    *,
    filename: str,
    content: bytes,
    max_bytes: int = DEFAULT_MAX_ARTIFACT_BYTES,
) -> list[DocumentPassage]:
    """Validate untrusted diagram media and package safe DataBlock passages for P-DIAGRAM-VISION."""
    mime_type, media_kind = _validate_diagram_media(
        filename=filename,
        content=content,
        max_bytes=max_bytes,
    )
    sha256_hex = hashlib.sha256(content).hexdigest()
    encoded = base64.b64encode(content).decode("ascii")[:_MAX_B64_PREVIEW_CHARS]
    descriptor = (
        f"media_kind={media_kind}; mime={mime_type}; bytes={len(content)}; "
        f"sha256={sha256_hex}; preview_b64={encoded}"
    )
    return [
        DocumentPassage(
            passage_id="V1",
            filename=filename,
            start_line=1,
            end_line=1,
            page=1,
            text=descriptor,
        )
    ]


def run_vision_diagram_extraction(
    *,
    filename: str,
    content: bytes,
    settings: AppSettings | None = None,
    gateway: LLMGateway | None = None,
    provider: LLMProvider | None = None,
    session: Session | None = None,
    run_id: uuid.UUID | None = None,
) -> DocumentExtractionResult:
    """Invoke P-DIAGRAM-VISION when `features.vision_input` is enabled (confidence <= 0.5)."""
    active_settings = settings or load_settings()
    if not active_settings.features.vision_input:
        return DocumentExtractionResult(
            filename=filename,
            warnings=("vision_input_feature_disabled",),
        )

    max_bytes = max(1, active_settings.ingest_limits.max_size_mb) * 1024 * 1024
    passages = extract_vision_diagram_blocks(
        filename=filename,
        content=content,
        max_bytes=max_bytes,
    )
    active_gw = gateway or LLMGateway(settings=active_settings, provider=provider)
    redactor = Redactor()
    blocks = [
        DataBlock(
            kind="diagram",
            ref=filename,
            start_line=p.start_line,
            end_line=p.end_line,
            content=p.text,
        )
        for p in passages
    ]
    outcome = active_gw.invoke(
        GatewayRequest(
            prompt_id="P-DIAGRAM-VISION",
            prompt_version="v1",
            variables={},
            data_blocks=blocks,
            run_id=run_id,
            stage="extract_documents",
        ),
        session=session,
    )

    nodes: list[ParsedArtifactNode] = []
    edges: list[ParsedArtifactEdge] = []
    facts: list[ParsedArtifactFact] = []
    unresolved: list[dict[str, str]] = []
    name_to_node: dict[str, tuple[str, str]] = {}
    data: dict[str, Any] = dict(outcome.data or {})

    if outcome.status != "ok":
        for u_item in data.get("unresolved", []):
            if isinstance(u_item, dict):
                unresolved.append(
                    {
                        "item": str(u_item.get("item", filename)),
                        "reason": str(u_item.get("reason", outcome.reason or "validation_failed")),
                    }
                )
    else:
        vision_cap = min(0.5, float(active_settings.llm.vision_confidence_cap))
        apply_extraction_payload(
            data=data,
            batch=passages,
            filename=filename,
            redactor=redactor,
            confidence_cap=vision_cap,
            extractor="vision:P-DIAGRAM-VISION",
            evidence_kind="diagram",
            mark_vision=True,
            nodes=nodes,
            edges=edges,
            facts=facts,
            unresolved=unresolved,
            name_to_node=name_to_node,
        )

    return DocumentExtractionResult(
        filename=filename,
        nodes=tuple(nodes),
        edges=tuple(edges),
        facts=tuple(facts),
        unresolved=tuple(unresolved),
        tokens_in=outcome.tokens_in,
        tokens_out=outcome.tokens_out,
        cost_usd=round(outcome.cost_usd, 6),
        name_to_node=name_to_node,
    )
