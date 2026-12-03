"""Shared typed data models and deterministic classification helpers for artifact parsers.

Requirements: FR-D-1, FR-D-2, FR-M-1, FR-M-2, AGENTS.md Rules 1, 2, 5.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import uuid
import zipfile
from collections.abc import Sequence
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from tmp.core.common.exceptions import ValidationError
from tmp.core.model.enums import FactStatus, Layer, SourceType
from tmp.core.model.provenance import EvidenceInput, EvidenceKind

ArtifactFormat = Literal[
    "drawio",
    "mermaid",
    "plantuml",
    "structurizr",
    "otm",
    "openapi",
    "graphql",
    "visio",
    "lucidchart",
]

DEFAULT_MAX_ARTIFACT_BYTES = 10 * 1024 * 1024

_KNOWN_TYPE_MAP: dict[str, str] = {
    # Trust boundaries / zones
    "trust_boundary": "trust_boundary",
    "trustboundary": "trust_boundary",
    "trustzone": "trust_boundary",
    "trust_zone": "trust_boundary",
    "boundary": "trust_boundary",
    "swimlane": "trust_boundary",
    "vpc": "trust_boundary",
    "zone": "trust_boundary",
    "dmz": "trust_boundary",
    "security_zone": "trust_boundary",
    "enterprise_boundary": "trust_boundary",
    "system_boundary": "trust_boundary",
    "container_boundary": "trust_boundary",
    # Actors / humans
    "actor": "actor",
    "user": "actor",
    "person": "actor",
    "human": "actor",
    "customer": "actor",
    "client_user": "actor",
    "umlactor": "actor",
    # Datastores / caches / object stores
    "datastore": "datastore",
    "database": "datastore",
    "db": "datastore",
    "sql": "datastore",
    "postgres": "datastore",
    "postgresql": "datastore",
    "mysql": "datastore",
    "rds": "datastore",
    "dynamodb": "datastore",
    "mongo": "datastore",
    "mongodb": "datastore",
    "storage": "datastore",
    "s3": "datastore",
    "bucket": "datastore",
    "cylinder": "datastore",
    "cylinder3": "datastore",
    "cache": "datastore",
    "redis": "datastore",
    "containerdb": "datastore",
    # Queues / event streams
    "queue": "queue",
    "topic": "queue",
    "broker": "queue",
    "kafka": "queue",
    "sqs": "queue",
    "pubsub": "queue",
    "rabbitmq": "queue",
    "amqp": "queue",
    "messagechannel": "queue",
    "eventbus": "queue",
    "event_bus": "queue",
    "collections": "queue",
    # External systems / third parties
    "external": "external_system",
    "external_system": "external_system",
    "external-system": "external_system",
    "ext": "external_system",
    "cloud": "external_system",
    "third_party": "external_system",
    "third-party": "external_system",
    "3rd_party": "external_system",
    "vendor": "external_system",
    "saas": "external_system",
    "person_ext": "external_system",
    "system_ext": "external_system",
    "container_ext": "external_system",
    # Security controls
    "control": "control",
    "waf": "control",
    "firewall": "control",
    "security_control": "control",
    # Systems & application components
    "system": "system",
    "software_system": "system",
    "softwaresystem": "system",
    "component": "component",
    "service": "component",
    "microservice": "component",
    "application": "component",
    "app": "component",
    "api": "component",
    "gateway": "component",
    "api_gateway": "component",
    "worker": "component",
    "lambda": "component",
    "function": "component",
    "container": "component",
    "backend": "component",
    "frontend": "component",
    "web": "component",
    "mobile": "component",
    "client": "component",
    "server": "component",
    "participant": "component",
    "rectangle": "component",
    "process": "component",
    "subroutine": "component",
    "stadium": "component",
    "agent": "component",
    # Environment / infrastructure deployment nodes
    "env_item": "env_item",
    "deployment_node": "env_item",
    "deploymentnode": "env_item",
    "infrastructure": "env_item",
    # Data assets
    "data_asset": "data_asset",
    "asset": "data_asset",
}

_PROTOCOL_HINTS: tuple[tuple[str, str], ...] = (
    ("grpc", "gRPC"),
    ("pgwire", "PGWire"),
    ("amqp", "AMQP"),
    ("kafka", "Kafka"),
    ("graphql", "GraphQL"),
    ("https", "HTTPS"),
    ("http", "HTTP"),
    ("sql", "SQL"),
    ("ssh", "SSH"),
    ("sftp", "SFTP"),
    ("tcp", "TCP"),
    ("mtls", "mTLS"),
    ("tls", "TLS"),
    ("ssl", "TLS"),
    ("oidc", "OIDC"),
)

_ENCRYPTED_PROTOCOLS: frozenset[str] = frozenset(
    {"mtls", "tls", "https", "ssl", "ssh", "sftp", "oidc"}
)

_AUTH_HINTS: tuple[str, ...] = ("jwt", "oidc", "oauth2", "bearer", "mtls", "api_key", "apikey")

_PCI_TOKENS = ("card_number", "cardnumber", "cardtoken", "card_token", "pan", "cvv", "cvc", "iban")
_PII_TOKENS = (
    "email",
    "ssn",
    "social_security",
    "phone",
    "address",
    "dob",
    "birth",
    "passport",
    "national_id",
)
_CREDENTIAL_TOKENS = (
    "password",
    "passwd",
    "secret",
    "private_key",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
)


class ArtifactEvidenceSpec(BaseModel):
    """Typed evidence pointer created by structured artifact parsers."""

    model_config = ConfigDict(frozen=True)

    kind: EvidenceKind
    ref: str
    element_id: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    spec_path: str | None = None
    excerpt: str | None = None

    def to_evidence_input(
        self,
        *,
        input_id: uuid.UUID | None = None,
        content_hash: str | None = None,
    ) -> EvidenceInput:
        """Convert to canonical EvidenceInput suitable for ModelService storage."""
        range_meta: dict[str, Any] = {}
        if self.element_id:
            range_meta["element_id"] = self.element_id
        if self.line_start is not None:
            range_meta["start_line"] = self.line_start
            range_meta["end_line"] = self.line_end or self.line_start
        if self.spec_path:
            range_meta["spec_path"] = self.spec_path
        safe_excerpt = self.excerpt.strip()[:580] if self.excerpt else None
        return EvidenceInput(
            kind=self.kind,
            ref=self.ref,
            range=range_meta or None,
            input_id=input_id,
            content_hash=content_hash,
            excerpt_redacted=safe_excerpt,
        )


class ParsedArtifactNode(BaseModel):
    """Canonical node extracted deterministically from a structured artifact."""

    model_config = ConfigDict(frozen=True)

    stable_identity: str
    node_type: str
    name: str
    parent_identity: str | None = None
    parent_node_type: str | None = None
    layer: Layer = Layer.DESIGN_CODE
    attrs: dict[str, Any] = Field(default_factory=dict)
    evidence: ArtifactEvidenceSpec
    confidence: float = 0.85
    resolved: bool = True
    unresolved_reason: str | None = None


class ParsedArtifactEdge(BaseModel):
    """Canonical edge extracted deterministically from a structured artifact."""

    model_config = ConfigDict(frozen=True)

    edge_type: str
    src_node_type: str
    src_identity: str
    dst_node_type: str
    dst_identity: str
    attrs: dict[str, Any] = Field(default_factory=dict)
    evidence: ArtifactEvidenceSpec
    confidence: float = 0.85


class ParsedArtifactFact(BaseModel):
    """Canonical provenance-validated fact extracted from a structured artifact."""

    model_config = ConfigDict(frozen=True)

    subject_kind: Literal["node", "edge", "project"]
    subject_node_type: str | None = None
    subject_identity: str | None = None
    edge_src_type: str | None = None
    edge_src_identity: str | None = None
    edge_dst_type: str | None = None
    edge_dst_identity: str | None = None
    edge_type: str | None = None
    key: str
    value: Any
    status: FactStatus = FactStatus.PROPOSED
    confidence: float = 0.85
    source_type: SourceType = SourceType.DETERMINISTIC
    extractor: str
    layer: Layer = Layer.DESIGN_CODE
    evidence: tuple[ArtifactEvidenceSpec, ...] = ()
    searched: tuple[str, ...] | None = None


class UnresolvedArtifactShape(BaseModel):
    """Unrecognized diagram element or shape explicitly flagged instead of guessed."""

    model_config = ConfigDict(frozen=True)

    element_id: str
    raw_shape: str
    label: str
    reason: str
    evidence: ArtifactEvidenceSpec


class ArtifactParseResult(BaseModel):
    """Complete deterministic extraction output from one structured artifact."""

    model_config = ConfigDict(frozen=True)

    format: ArtifactFormat
    filename: str
    nodes: tuple[ParsedArtifactNode, ...]
    edges: tuple[ParsedArtifactEdge, ...]
    facts: tuple[ParsedArtifactFact, ...]
    unresolved: tuple[UnresolvedArtifactShape, ...]
    warnings: tuple[str, ...] = ()


def validate_artifact_bytes(
    content: bytes,
    *,
    filename: str,
    max_bytes: int = DEFAULT_MAX_ARTIFACT_BYTES,
) -> str:
    """Validate artifact payload bounds and decode UTF-8 text without executing or trusting it."""
    if not filename or not filename.strip():
        raise ValidationError("Artifact filename must not be empty")
    if len(content) == 0:
        raise ValidationError(f"Artifact '{filename}' is empty")
    if len(content) > max_bytes:
        raise ValidationError(
            f"Artifact '{filename}' exceeds maximum allowed size of {max_bytes} bytes"
        )
    if b"\x00" in content[:8192]:
        raise ValidationError(f"Artifact '{filename}' appears to be binary rather than text")
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationError(f"Artifact '{filename}' is not valid UTF-8 text") from exc
    return text.lstrip("\ufeff")


def content_sha256(text: str) -> str:
    """Return lowercase SHA-256 hex digest for UTF-8 content."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def layer_for_node_type(node_type: str) -> Layer:
    """Map canonical or namespaced node types to their default 360 layer."""
    if node_type in {"datastore", "data_asset"}:
        return Layer.DATA
    if node_type in {"trust_boundary", "env_item"}:
        return Layer.DEPLOYMENT_ENV
    if node_type == "control":
        return Layer.IDENTITY_ACCESS
    if (
        node_type in {"actor", "external_system", "queue"}
        or node_type.startswith("entry_point")
        or node_type == "app.http_endpoint"
    ):
        return Layer.APIS_INTEGRATIONS
    return Layer.DESIGN_CODE


def classify_known_element_token(token: str) -> str | None:
    """Resolve an explicit known diagram shape/stereotype/type token, or None if unknown."""
    cleaned = re.sub(r"[^a-z0-9_.-]+", "_", token.strip().lower()).strip("_")
    if not cleaned:
        return None
    if cleaned in _KNOWN_TYPE_MAP:
        return _KNOWN_TYPE_MAP[cleaned]
    if "." in cleaned:
        tail = cleaned.rsplit(".", 1)[-1]
        if tail in _KNOWN_TYPE_MAP:
            return _KNOWN_TYPE_MAP[tail]
    return None


def make_unresolved_node_and_fact(
    *,
    filename: str,
    element_id: str,
    label: str,
    raw_shape: str,
    reason: str,
    extractor: str,
    searched: Sequence[str],
    line_start: int | None = None,
    line_end: int | None = None,
    excerpt: str | None = None,
    parent_identity: str | None = None,
    parent_node_type: str | None = None,
) -> tuple[UnresolvedArtifactShape, ParsedArtifactNode, ParsedArtifactFact]:
    """Build synchronized unresolved shape, placeholder node, and unknown fact (never guessed)."""
    ev = ArtifactEvidenceSpec(
        kind="diagram",
        ref=f"{filename}#{element_id}",
        element_id=element_id,
        line_start=line_start,
        line_end=line_end,
        excerpt=excerpt or f"{element_id}: {raw_shape} ({label})",
    )
    unresolved = UnresolvedArtifactShape(
        element_id=element_id,
        raw_shape=raw_shape,
        label=label or element_id,
        reason=reason,
        evidence=ev,
    )
    node = ParsedArtifactNode(
        stable_identity=element_id,
        node_type="artifact.unresolved_shape",
        name=label or element_id,
        parent_identity=parent_identity,
        parent_node_type=parent_node_type,
        layer=Layer.DESIGN_CODE,
        attrs={
            "element_id": element_id,
            "raw_shape": raw_shape,
            "unresolved": True,
            "reason": reason,
        },
        evidence=ev,
        confidence=0.25,
        resolved=False,
        unresolved_reason=reason,
    )
    fact = ParsedArtifactFact(
        subject_kind="node",
        subject_node_type="artifact.unresolved_shape",
        subject_identity=element_id,
        key="artifact.element_kind",
        value={"unknown": True, "raw_shape": raw_shape},
        status=FactStatus.UNKNOWN,
        confidence=0.25,
        source_type=SourceType.DETERMINISTIC,
        extractor=extractor,
        layer=Layer.DESIGN_CODE,
        evidence=(ev,),
        searched=tuple(searched),
    )
    return unresolved, node, fact


def extract_flow_attributes(label: str) -> dict[str, Any]:
    """Extract explicit protocol, encryption, and auth hints from an edge/flow label."""
    attrs: dict[str, Any] = {}
    cleaned = " ".join(label.strip().split())
    if not cleaned:
        return attrs
    attrs["label"] = cleaned
    lowered = cleaned.lower()
    for needle, protocol in _PROTOCOL_HINTS:
        if re.search(rf"\b{re.escape(needle)}\b", lowered):
            attrs["protocol"] = protocol
            break
    if any(re.search(rf"\b{re.escape(tok)}\b", lowered) for tok in _ENCRYPTED_PROTOCOLS):
        attrs["encrypted"] = True
    for auth_needle in _AUTH_HINTS:
        if re.search(rf"\b{re.escape(auth_needle)}\b", lowered):
            attrs["authn_hint"] = auth_needle.replace("apikey", "api_key")
            break
    return attrs


def classify_data_field_classes(field_names: Sequence[str]) -> list[str]:
    """Classify schema field identifiers into coarse sensitive data classes."""
    classes: set[str] = set()
    for name in field_names:
        low = name.strip().lower()
        if any(tok in low for tok in _PCI_TOKENS):
            classes.add("pci")
        if any(tok in low for tok in _PII_TOKENS):
            classes.add("pii")
        if any(tok in low for tok in _CREDENTIAL_TOKENS):
            classes.add("credentials")
    return sorted(classes)


def sort_parse_result(
    *,
    fmt: ArtifactFormat,
    filename: str,
    nodes: Sequence[ParsedArtifactNode],
    edges: Sequence[ParsedArtifactEdge],
    facts: Sequence[ParsedArtifactFact],
    unresolved: Sequence[UnresolvedArtifactShape],
    warnings: Sequence[str] = (),
) -> ArtifactParseResult:
    """Deduplicate and deterministically sort parsed artifact output (NFR-12)."""
    uniq_nodes: dict[tuple[str, str], ParsedArtifactNode] = {}
    for node in nodes:
        uniq_nodes.setdefault((node.node_type, node.stable_identity), node)

    uniq_edges: dict[tuple[str, str, str, str, str], ParsedArtifactEdge] = {}
    for edge in edges:
        key = (
            edge.edge_type,
            edge.src_node_type,
            edge.src_identity,
            edge.dst_node_type,
            edge.dst_identity,
        )
        uniq_edges.setdefault(key, edge)

    sorted_nodes = tuple(
        sorted(uniq_nodes.values(), key=lambda n: (n.node_type, n.stable_identity))
    )
    sorted_edges = tuple(
        sorted(
            uniq_edges.values(),
            key=lambda e: (
                e.edge_type,
                e.src_node_type,
                e.src_identity,
                e.dst_node_type,
                e.dst_identity,
            ),
        )
    )
    sorted_facts = tuple(
        sorted(
            facts,
            key=lambda f: (
                f.subject_kind,
                f.subject_node_type or "",
                f.subject_identity or "",
                f.key,
            ),
        )
    )
    sorted_unresolved = tuple(sorted(unresolved, key=lambda u: u.element_id))
    return ArtifactParseResult(
        format=fmt,
        filename=filename,
        nodes=sorted_nodes,
        edges=sorted_edges,
        facts=sorted_facts,
        unresolved=sorted_unresolved,
        warnings=tuple(sorted(set(warnings))),
    )


def _try_parse_mapping(text: str) -> dict[str, Any] | None:
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            loaded = json.loads(text)
            return loaded if isinstance(loaded, dict) else None
        except json.JSONDecodeError:
            return None
    if ":" in text and not stripped.startswith("<"):
        try:
            loaded = yaml.safe_load(text)
            return loaded if isinstance(loaded, dict) else None
        except yaml.YAMLError:
            return None
    return None


def detect_artifact_format(
    filename: str,
    content: str,
    *,
    kind: str | None = None,
) -> ArtifactFormat | None:
    """Detect structured artifact format conservatively; return None for prose documents."""
    ext = "." + filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    stripped = content.strip()
    if not stripped:
        return None

    lowered = stripped.lower()
    if ext in {".vsdx", ".vdx"} or "<visiodocument" in lowered:
        return "visio"
    if ext == ".lucid" or filename.lower().endswith(".lucid.json"):
        return "lucidchart"
    if ext == ".csv":
        first_line = stripped.splitlines()[0].lower()
        if "line source" in first_line and "line destination" in first_line:
            return "lucidchart"
    if "<mxfile" in lowered or "<mxgraphmodel" in lowered or ext == ".drawio":
        return "drawio"
    if "@startuml" in lowered or ext in {".puml", ".pu", ".plantuml"}:
        return "plantuml"
    if re.search(r"(?m)^\s*workspace\b.*\{", stripped) and re.search(r"\bmodel\s*\{", stripped):
        return "structurizr"
    if ext == ".dsl" and ("workspace" in lowered or "model" in lowered):
        return "structurizr"
    if ext in {".mmd", ".mermaid"} or re.match(
        r"(?is)^(?:flowchart|graph\s+(?:LR|RL|TD|TB|BT)|sequencediagram|c4context|c4container)\b",
        stripped,
    ):
        return "mermaid"
    if ext in {".graphql", ".gql"} or re.search(
        r"(?m)^\s*(?:type\s+(?:Query|Mutation|Subscription)\b|schema\s*\{|directive\s+@)",
        stripped,
    ):
        return "graphql"

    if ext in {".json", ".yaml", ".yml", ".otm"} or kind in {"openapi", "diagram"}:
        mapping = _try_parse_mapping(stripped)
        if mapping is not None:
            if "otmVersion" in mapping or ext == ".otm":
                return "otm"
            openapi_ver = str(mapping.get("openapi", ""))
            if openapi_ver.startswith("3.") or ("openapi" in mapping and "paths" in mapping):
                return "openapi"
            if isinstance(mapping.get("pages"), list) and any(
                isinstance(p, dict) and ("shapes" in p or "lines" in p) for p in mapping["pages"]
            ):
                return "lucidchart"
            if isinstance(mapping.get("shapes"), list) or isinstance(mapping.get("lines"), list):
                return "lucidchart"

    return None


def safe_read_zip_entries(
    content: bytes,
    *,
    filename: str,
    max_bytes: int = DEFAULT_MAX_ARTIFACT_BYTES,
    max_members: int = 200,
    max_uncompressed_bytes: int = 25 * 1024 * 1024,
    max_compression_ratio: int = 50,
) -> dict[str, bytes]:
    """Safely inspect and decompress an untrusted diagram ZIP archive (Rules 5)."""
    if not content:
        raise ValidationError(f"Archive '{filename}' is empty")
    if len(content) > max_bytes:
        raise ValidationError(
            f"Archive '{filename}' exceeds maximum allowed size of {max_bytes} bytes"
        )
    if not zipfile.is_zipfile(io.BytesIO(content)):
        raise ValidationError(f"Archive '{filename}' is not a valid ZIP container")

    entries: dict[str, bytes] = {}
    total_uncompressed = 0
    try:
        with zipfile.ZipFile(io.BytesIO(content), "r") as zf:
            infos = zf.infolist()
            if len(infos) > max_members:
                raise ValidationError(f"Archive '{filename}' exceeds member limit ({max_members})")
            for info in infos:
                norm_name = info.filename.replace("\\", "/")
                if norm_name.endswith("/"):
                    continue
                parts = [p for p in norm_name.split("/") if p]
                if norm_name.startswith("/") or ".." in parts or (":" in norm_name):
                    raise ValidationError(
                        f"Path traversal or unsafe entry '{info.filename}' rejected in '{filename}'"
                    )
                if info.file_size < 0 or info.file_size > max_uncompressed_bytes:
                    raise ValidationError(
                        f"Archive member '{info.filename}' in '{filename}' exceeds size limit"
                    )
                comp_size = max(info.compress_size, 1)
                if info.file_size / comp_size > max_compression_ratio and info.file_size > 4096:
                    raise ValidationError(
                        f"Compression ratio anomaly detected for '{info.filename}' in '{filename}'"
                    )
                raw = zf.read(info.filename)
                total_uncompressed += len(raw)
                if total_uncompressed > max_uncompressed_bytes:
                    raise ValidationError(f"Archive '{filename}' exceeds total uncompressed limit")
                if (
                    total_uncompressed / max(len(content), 1) > max_compression_ratio
                    and total_uncompressed > 16384
                ):
                    raise ValidationError(
                        f"Archive '{filename}' exceeds overall compression ratio limit"
                    )
                entries[norm_name] = raw
    except zipfile.BadZipFile as exc:
        raise ValidationError(f"Corrupt ZIP archive '{filename}': {exc}") from exc
    return entries


def finalize_diagram_elements(
    *,
    fmt: ArtifactFormat,
    filename: str,
    extractor: str,
    nodes: Sequence[ParsedArtifactNode],
    raw_edges: Sequence[tuple[str, str, str, str, dict[str, Any], ArtifactEvidenceSpec]],
    unresolved: Sequence[UnresolvedArtifactShape],
    extra_facts: Sequence[ParsedArtifactFact] = (),
    warnings: Sequence[str] = (),
) -> ArtifactParseResult:
    """Resolve containment, build data_flow edges and transport facts, and sort result."""
    vertex_records: dict[str, ParsedArtifactNode] = {n.stable_identity: n for n in nodes}
    edges: list[ParsedArtifactEdge] = []
    facts: list[ParsedArtifactFact] = list(extra_facts)
    updated_nodes: list[ParsedArtifactNode] = []

    for node in nodes:
        pid = node.parent_identity
        if pid and pid in vertex_records and pid != node.stable_identity:
            parent_node = vertex_records[pid]
            updated_nodes.append(
                node.model_copy(update={"parent_node_type": parent_node.node_type})
            )
            edges.append(
                ParsedArtifactEdge(
                    edge_type="contains",
                    src_node_type=parent_node.node_type,
                    src_identity=parent_node.stable_identity,
                    dst_node_type=node.node_type,
                    dst_identity=node.stable_identity,
                    attrs={"element_id": node.stable_identity},
                    evidence=node.evidence,
                    confidence=0.9,
                )
            )
        else:
            updated_nodes.append(node.model_copy(update={"parent_identity": None}))

    for edge_id, src_id, dst_id, flow_label, extra_attrs, ev in raw_edges:
        src_node = vertex_records.get(src_id)
        dst_node = vertex_records.get(dst_id)
        if src_node is None or dst_node is None:
            continue
        flow_attrs: dict[str, Any] = {
            "element_id": edge_id,
            "diagram_format": fmt,
        }
        flow_attrs.update(extract_flow_attributes(flow_label))
        flow_attrs.update(extra_attrs)
        edges.append(
            ParsedArtifactEdge(
                edge_type="data_flow",
                src_node_type=src_node.node_type,
                src_identity=src_node.stable_identity,
                dst_node_type=dst_node.node_type,
                dst_identity=dst_node.stable_identity,
                attrs=flow_attrs,
                evidence=ev,
                confidence=0.85,
            )
        )
        if "encrypted" in flow_attrs:
            facts.append(
                ParsedArtifactFact(
                    subject_kind="edge",
                    edge_type="data_flow",
                    edge_src_type=src_node.node_type,
                    edge_src_identity=src_node.stable_identity,
                    edge_dst_type=dst_node.node_type,
                    edge_dst_identity=dst_node.stable_identity,
                    key="transport.encrypted",
                    value=bool(flow_attrs["encrypted"]),
                    status=FactStatus.PROPOSED,
                    confidence=0.8,
                    source_type=SourceType.DETERMINISTIC,
                    extractor=extractor,
                    layer=Layer.APIS_INTEGRATIONS,
                    evidence=(ev,),
                )
            )
        if "protocol" in flow_attrs:
            facts.append(
                ParsedArtifactFact(
                    subject_kind="edge",
                    edge_type="data_flow",
                    edge_src_type=src_node.node_type,
                    edge_src_identity=src_node.stable_identity,
                    edge_dst_type=dst_node.node_type,
                    edge_dst_identity=dst_node.stable_identity,
                    key="transport.protocol",
                    value=str(flow_attrs["protocol"]),
                    status=FactStatus.PROPOSED,
                    confidence=0.8,
                    source_type=SourceType.DETERMINISTIC,
                    extractor=extractor,
                    layer=Layer.DATA,
                    evidence=(ev,),
                )
            )

    return sort_parse_result(
        fmt=fmt,
        filename=filename,
        nodes=updated_nodes,
        edges=edges,
        facts=facts,
        unresolved=unresolved,
        warnings=warnings,
    )
