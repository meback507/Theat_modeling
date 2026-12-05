"""Offline static ingestors for IT Estate sources (FR-IT-2, FR-IT-6, FR-IT-7).

Supports six domain source classes without code execution or external network calls:
- firewall (CSV / JSON ACLs and routes)
- ad_entra (AD / Entra ID JSON exports)
- cmdb (CMDB / asset inventory CSV)
- cloud_snapshot (read-only cloud posture JSON)
- flow_log (VPC / firewall flow log summaries CSV / JSON)
- iac (Terraform / Kubernetes / Helm design intent via extract_deployment_artifacts)
"""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Mapping, Sequence
from pathlib import PurePosixPath
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from tmp.core.common.exceptions import ValidationError
from tmp.core.llm.redaction import Redactor
from tmp.core.model.enums import FactStatus, Layer, SourceType
from tmp.core.model.provenance import EvidenceInput
from tmp.estate.catalog import (
    ESTATE_NODE_TYPES,
    OPAQUE_APP_DISCLAIMER,
    CriticalityLevel,
    EstateOriginConflict,
    EstateProvenanceFact,
    ProvenanceOrigin,
    annotate_estate_fact,
    build_opaque_application_asset,
    detect_design_vs_observed_conflicts,
    normalize_estate_edge_type,
    normalize_estate_node_type,
    validate_estate_fact_subject_depth,
)
from tmp.ingestion.code.deploy_artifacts import extract_deployment_artifacts
from tmp.ingestion.code.file_tree import FileTree

ESTATE_SOURCE_KINDS: tuple[str, ...] = (
    "firewall",
    "ad_entra",
    "cmdb",
    "cloud_snapshot",
    "flow_log",
    "iac",
)

DEFAULT_ORIGIN_BY_SOURCE: dict[str, ProvenanceOrigin] = {
    "firewall": "design",
    "iac": "design",
    "ad_entra": "observed",
    "cmdb": "observed",
    "cloud_snapshot": "observed",
    "flow_log": "observed",
}

MAX_ESTATE_SOURCE_BYTES = 10 * 1024 * 1024
MAX_ESTATE_ROWS = 50_000

_REDACTOR = Redactor()
_SENSITIVE_PORTS = {22: "network.ssh_exposed", 3389: "network.rdp_exposed"}
_ALLOW_ACTIONS = frozenset({"allow", "permit", "accept", "pass"})
_DENY_ACTIONS = frozenset({"deny", "drop", "reject", "block"})


class EstateNodeRecord(BaseModel):
    """Normalized node extracted by an IT Estate ingestor."""

    model_config = ConfigDict(frozen=True)

    node_type: str
    identity: str
    stable_key: str
    name: str
    layer: Layer = Layer.DEPLOYMENT_ENV
    attrs: dict[str, Any] = Field(default_factory=dict)
    evidence: EvidenceInput


class EstateEdgeRecord(BaseModel):
    """Normalized edge extracted by an IT Estate ingestor."""

    model_config = ConfigDict(frozen=True)

    edge_type: str
    src_key: str
    dst_key: str
    attrs: dict[str, Any] = Field(default_factory=dict)
    evidence: EvidenceInput


class EstateFactRecord(BaseModel):
    """Normalized provenance-validated fact extracted by an IT Estate ingestor."""

    model_config = ConfigDict(frozen=True)

    subject_key: str
    key: str
    value: Any
    origin: ProvenanceOrigin
    source_kind: str
    status: FactStatus = FactStatus.PROPOSED
    confidence: float = 0.85
    source_type: SourceType = SourceType.DETERMINISTIC
    extractor: str
    layer: Layer = Layer.DEPLOYMENT_ENV
    evidence: tuple[EvidenceInput, ...] = ()
    searched: tuple[str, ...] | None = None


class EstateIngestResult(BaseModel):
    """Output produced by parsing a single IT Estate source artifact."""

    model_config = ConfigDict(frozen=True)

    source_kind: str
    filename: str
    origin: ProvenanceOrigin
    nodes: tuple[EstateNodeRecord, ...] = ()
    edges: tuple[EstateEdgeRecord, ...] = ()
    facts: tuple[EstateFactRecord, ...] = ()
    warnings: tuple[str, ...] = ()


class MergedEstateGraph(BaseModel):
    """Merged multi-source estate topology with design-vs-observed conflicts and opaque guards."""

    model_config = ConfigDict(frozen=True)

    nodes: tuple[EstateNodeRecord, ...] = ()
    edges: tuple[EstateEdgeRecord, ...] = ()
    facts: tuple[EstateFactRecord, ...] = ()
    conflicts: tuple[EstateOriginConflict, ...] = ()
    opaque_app_count: int = 0
    opaque_app_notice: str = OPAQUE_APP_DISCLAIMER


def _safe_filename(filename: str) -> str:
    clean = filename.strip().replace("\\", "/")
    if not clean or ".." in clean.split("/"):
        raise ValidationError("Invalid estate source filename")
    return clean


def _make_evidence(
    *,
    filename: str,
    line_no: int = 1,
    excerpt: str = "",
) -> EvidenceInput:
    redacted = _REDACTOR.redact(excerpt).text.strip()[:240] if excerpt else None
    return EvidenceInput(
        kind="file",
        ref=filename,
        range={"start_line": max(1, line_no), "end_line": max(1, line_no)},
        excerpt_redacted=redacted,
    )


def _decode_text(content: bytes, *, filename: str) -> str:
    if len(content) > MAX_ESTATE_SOURCE_BYTES:
        raise ValidationError(
            f"Estate source '{filename}' exceeds max allowed size ({MAX_ESTATE_SOURCE_BYTES} bytes)"
        )
    try:
        return content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationError(f"Estate source '{filename}' must be valid UTF-8 text") from exc


def _decode_json_dict(content: bytes, *, filename: str) -> dict[str, Any]:
    text = _decode_text(content, filename=filename)
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValidationError(f"Invalid JSON in estate source '{filename}': {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValidationError(f"Estate JSON source '{filename}' must be a JSON object")
    return parsed


def _decode_csv_rows(content: bytes, *, filename: str) -> list[tuple[int, dict[str, str]]]:
    text = _decode_text(content, filename=filename)
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ValidationError(f"Estate CSV source '{filename}' is missing header columns")
    rows: list[tuple[int, dict[str, str]]] = []
    for idx, raw in enumerate(reader, start=2):
        if idx > MAX_ESTATE_ROWS + 1:
            raise ValidationError(f"Estate CSV '{filename}' exceeds {MAX_ESTATE_ROWS} row limit")
        cleaned = {str(k or "").strip().lower(): str(v or "").strip() for k, v in raw.items()}
        if any(cleaned.values()):
            rows.append((idx, cleaned))
    return rows


def _split_endpoint(raw: str, *, default_type: str = "subnet") -> tuple[str, str]:
    token = raw.strip()
    if not token:
        raise ValidationError("Endpoint reference must not be empty")
    if ":" in token:
        raw_t, raw_id = token.split(":", 1)
        norm_t = normalize_estate_node_type(raw_t)
        return norm_t, raw_id.strip() or token
    return normalize_estate_node_type(default_type), token


def _layer_for_node(node_type: str) -> Layer:
    if node_type in {"identity_provider", "privileged_account"}:
        return Layer.IDENTITY_ACCESS
    if node_type in {"saas_tenant", "application_asset"}:
        return Layer.APIS_INTEGRATIONS
    return Layer.DEPLOYMENT_ENV


class _IngestBuilder:
    def __init__(self, *, source_kind: str, filename: str, origin: ProvenanceOrigin) -> None:
        self.source_kind = source_kind
        self.filename = filename
        self.origin = origin
        self.nodes: dict[str, EstateNodeRecord] = {}
        self.edges: dict[tuple[str, str, str], EstateEdgeRecord] = {}
        self.facts: list[EstateFactRecord] = []
        self.warnings: list[str] = []

    def add_node(
        self,
        *,
        node_type: str,
        identity: str,
        name: str | None = None,
        attrs: Mapping[str, Any] | None = None,
        evidence: EvidenceInput,
    ) -> str:
        norm_type = normalize_estate_node_type(node_type)
        clean_id = identity.strip()
        if not clean_id:
            raise ValidationError("Estate node identity must not be empty")
        if norm_type == "application_asset":
            raw_crit = str((attrs or {}).get("criticality", "medium")).lower()
            crit_map: dict[str, CriticalityLevel] = {
                "critical": "critical",
                "high": "high",
                "medium": "medium",
                "low": "low",
            }
            crit = crit_map.get(raw_crit, "medium")
            raw_dc = (attrs or {}).get("data_classes", ())
            data_classes = [str(x) for x in raw_dc] if isinstance(raw_dc, (list, tuple)) else []
            extra = {
                k: v for k, v in (attrs or {}).items() if k not in {"criticality", "data_classes"}
            }
            opaque_spec = build_opaque_application_asset(
                identity=clean_id,
                name=name or clean_id,
                criticality=crit,
                data_classes=data_classes,
                extra_attrs=extra,
            )
            stable_key = str(opaque_spec["stable_key"])
            node_name = str(opaque_spec["name"])
            node_attrs = dict(opaque_spec["attrs"])
        else:
            stable_key = f"{norm_type}:{clean_id}"
            node_name = (name or clean_id).strip()
            node_attrs = dict(attrs or {})

        if stable_key not in self.nodes:
            self.nodes[stable_key] = EstateNodeRecord(
                node_type=norm_type,
                identity=clean_id,
                stable_key=stable_key,
                name=node_name,
                layer=_layer_for_node(norm_type),
                attrs=node_attrs,
                evidence=evidence,
            )
        return stable_key

    def add_edge(
        self,
        *,
        edge_type: str,
        src_key: str,
        dst_key: str,
        attrs: Mapping[str, Any] | None = None,
        evidence: EvidenceInput,
    ) -> None:
        norm_edge = normalize_estate_edge_type(edge_type)
        key = (norm_edge, src_key, dst_key)
        if key not in self.edges:
            self.edges[key] = EstateEdgeRecord(
                edge_type=norm_edge,
                src_key=src_key,
                dst_key=dst_key,
                attrs=dict(attrs or {}),
                evidence=evidence,
            )

    def add_fact(
        self,
        *,
        subject_key: str,
        key: str,
        value: Any,
        extractor: str,
        evidence: Sequence[EvidenceInput] = (),
        searched: Sequence[str] | None = None,
        status: FactStatus | None = None,
        confidence: float = 0.85,
        layer: Layer = Layer.DEPLOYMENT_ENV,
    ) -> None:
        if ":" in subject_key:
            subj_type = subject_key.split(":", 1)[0]
            if subj_type in ESTATE_NODE_TYPES:
                validate_estate_fact_subject_depth(subject_node_type=subj_type, fact_key=key)

        is_unknown = status == FactStatus.UNKNOWN or (
            isinstance(value, Mapping) and value.get("unknown") is True
        )
        eff_status = FactStatus.UNKNOWN if is_unknown else (status or FactStatus.PROPOSED)
        eff_searched = (
            list(searched)
            if searched is not None
            else ([extractor] if (value is False or is_unknown) else None)
        )
        annotate_estate_fact(
            key=key,
            value=value,
            origin=self.origin,
            source_kind=self.source_kind,
            searched=eff_searched,
        )
        self.facts.append(
            EstateFactRecord(
                subject_key=subject_key,
                key=key,
                value=value,
                origin=self.origin,
                source_kind=self.source_kind,
                status=eff_status,
                confidence=confidence,
                extractor=extractor,
                layer=layer,
                evidence=tuple(evidence),
                searched=tuple(eff_searched) if eff_searched is not None else None,
            )
        )

    def build(self) -> EstateIngestResult:
        return EstateIngestResult(
            source_kind=self.source_kind,
            filename=self.filename,
            origin=self.origin,
            nodes=tuple(self.nodes.values()),
            edges=tuple(self.edges.values()),
            facts=tuple(self.facts),
            warnings=tuple(self.warnings),
        )


def _ingest_firewall(
    *,
    filename: str,
    content: bytes,
    origin: ProvenanceOrigin,
) -> EstateIngestResult:
    b = _IngestBuilder(source_kind="firewall", filename=filename, origin=origin)
    fw_id = PurePosixPath(filename).stem or "edge-firewall"
    b.add_node(
        node_type="firewall",
        identity=fw_id,
        name=f"Firewall ({filename})",
        attrs={"origin": origin},
        evidence=_make_evidence(filename=filename, line_no=1, excerpt=f"firewall:{fw_id}"),
    )

    stripped = _decode_text(content, filename=filename).lstrip()
    records: list[tuple[int, dict[str, Any]]] = []
    if stripped.startswith("{"):
        payload = _decode_json_dict(content, filename=filename)
        for idx, item in enumerate(payload.get("rules") or payload.get("routes") or (), start=1):
            if isinstance(item, Mapping):
                records.append((idx, dict(item)))
    else:
        for line_no, row in _decode_csv_rows(content, filename=filename):
            records.append((line_no, row))

    for line_no, row in records:
        src_raw = str(row.get("src_zone") or row.get("src") or "").strip()
        dst_raw = str(row.get("dst_zone") or row.get("dst") or "").strip()
        if not src_raw or not dst_raw:
            continue
        action = str(row.get("action", "allow")).strip().lower()
        proto = str(row.get("protocol", "tcp")).strip().lower()
        port_raw = row.get("port")
        port_num: int | None = None
        if port_raw is not None and str(port_raw).strip().isdigit():
            port_num = int(str(port_raw).strip())

        src_type, src_id = _split_endpoint(src_raw, default_type="subnet")
        dst_type, dst_id = _split_endpoint(dst_raw, default_type="subnet")
        ev = _make_evidence(filename=filename, line_no=line_no, excerpt=json.dumps(row)[:200])
        src_key = b.add_node(node_type=src_type, identity=src_id, evidence=ev)
        dst_key = b.add_node(node_type=dst_type, identity=dst_id, evidence=ev)

        if action in _ALLOW_ACTIONS:
            b.add_edge(
                edge_type="reachability",
                src_key=src_key,
                dst_key=dst_key,
                attrs={"protocol": proto, "port": port_num, "origin": origin},
                evidence=ev,
            )
            if port_num in _SENSITIVE_PORTS:
                b.add_fact(
                    subject_key=dst_key,
                    key=_SENSITIVE_PORTS[port_num],
                    value=True,
                    extractor="estate:firewall",
                    evidence=[ev],
                )
        elif action in _DENY_ACTIONS:
            fact_key = (
                _SENSITIVE_PORTS[port_num]
                if port_num in _SENSITIVE_PORTS
                else "network.firewall_deny_present"
            )
            val = False if port_num in _SENSITIVE_PORTS else True
            b.add_fact(
                subject_key=dst_key,
                key=fact_key,
                value=val,
                extractor="estate:firewall",
                evidence=[ev],
                searched=[f"firewall_rules:{filename}"],
            )
    return b.build()


def _ingest_ad_entra(
    *,
    filename: str,
    content: bytes,
    origin: ProvenanceOrigin,
) -> EstateIngestResult:
    payload = _decode_json_dict(content, filename=filename)
    b = _IngestBuilder(source_kind="ad_entra", filename=filename, origin=origin)
    base_ev = _make_evidence(filename=filename, line_no=1, excerpt="ad_entra export")

    idp = payload.get("idp")
    if isinstance(idp, Mapping) and idp.get("id"):
        b.add_node(
            node_type="identity_provider",
            identity=str(idp["id"]),
            name=str(idp.get("name", idp["id"])),
            attrs={"origin": origin},
            evidence=base_ev,
        )

    for acct in payload.get("accounts") or ():
        if not isinstance(acct, Mapping) or not acct.get("id"):
            continue
        acct_id = str(acct["id"])
        acct_type = str(acct.get("node_type") or "privileged_account")
        ev = _make_evidence(filename=filename, line_no=1, excerpt=json.dumps(dict(acct))[:200])
        subj = b.add_node(
            node_type=acct_type,
            identity=acct_id,
            name=str(acct.get("name", acct_id)),
            attrs={"tier": acct.get("tier"), "origin": origin},
            evidence=ev,
        )
        mfa_val = acct.get("mfa")
        if isinstance(mfa_val, bool):
            b.add_fact(
                subject_key=subj,
                key="authn.mfa_enforced",
                value=mfa_val,
                extractor="estate:ad_entra",
                evidence=[ev],
                searched=["ad_entra_conditional_access", "account_mfa_status"]
                if not mfa_val
                else None,
                layer=Layer.IDENTITY_ACCESS,
            )
        else:
            b.add_fact(
                subject_key=subj,
                key="authn.mfa_enforced",
                value={"unknown": True},
                extractor="estate:ad_entra",
                evidence=(),
                searched=["ad_entra_conditional_access", "account_mfa_status"],
                status=FactStatus.UNKNOWN,
                confidence=0.3,
                layer=Layer.IDENTITY_ACCESS,
            )

    for trust in payload.get("trusts") or payload.get("role_assignments") or ():
        if not isinstance(trust, Mapping):
            continue
        src_raw = str(trust.get("src") or "").strip()
        dst_raw = str(trust.get("dst") or "").strip()
        if not src_raw or not dst_raw:
            continue
        ev = _make_evidence(filename=filename, line_no=1, excerpt=json.dumps(dict(trust))[:200])
        src_t, src_id = _split_endpoint(src_raw, default_type="privileged_account")
        dst_t, dst_id = _split_endpoint(dst_raw, default_type="cloud_account")
        src_key = b.add_node(node_type=src_t, identity=src_id, evidence=ev)
        dst_key = b.add_node(node_type=dst_t, identity=dst_id, evidence=ev)
        raw_edge = str(trust.get("edge_type") or "permission_trust")
        b.add_edge(
            edge_type=raw_edge,
            src_key=src_key,
            dst_key=dst_key,
            attrs={
                "role": trust.get("role"),
                "protocol": trust.get("protocol"),
                "origin": origin,
            },
            evidence=ev,
        )
    return b.build()


def _ingest_cmdb(
    *,
    filename: str,
    content: bytes,
    origin: ProvenanceOrigin,
) -> EstateIngestResult:
    rows = _decode_csv_rows(content, filename=filename)
    b = _IngestBuilder(source_kind="cmdb", filename=filename, origin=origin)
    for line_no, row in rows:
        asset_id = row.get("asset_id") or row.get("id") or ""
        if not asset_id:
            continue
        asset_type = normalize_estate_node_type(row.get("asset_type") or "server")
        dc_list = [
            d.strip().lower() for d in (row.get("data_classes") or "").split("|") if d.strip()
        ]
        is_cj = (row.get("crown_jewel") or "").lower() in {"true", "1", "yes"}
        ev = _make_evidence(filename=filename, line_no=line_no, excerpt=json.dumps(row)[:200])
        asset_key = b.add_node(
            node_type=asset_type,
            identity=asset_id,
            name=row.get("name") or asset_id,
            attrs={
                "criticality": row.get("criticality") or "medium",
                "data_classes": dc_list,
                "crown_jewel": is_cj,
                "origin": origin,
            },
            evidence=ev,
        )
        subnet_id = (row.get("subnet") or "").strip()
        if subnet_id:
            sub_t, sub_clean = _split_endpoint(subnet_id, default_type="subnet")
            sub_key = b.add_node(node_type=sub_t, identity=sub_clean, evidence=ev)
            b.add_edge(
                edge_type="reachability",
                src_key=sub_key,
                dst_key=asset_key,
                attrs={"placement": "cmdb_subnet", "origin": origin},
                evidence=ev,
            )
    return b.build()


def _ingest_cloud_snapshot(
    *,
    filename: str,
    content: bytes,
    origin: ProvenanceOrigin,
) -> EstateIngestResult:
    payload = _decode_json_dict(content, filename=filename)
    b = _IngestBuilder(source_kind="cloud_snapshot", filename=filename, origin=origin)
    ev = _make_evidence(filename=filename, line_no=1, excerpt=f"cloud_snapshot:{filename}")

    acc_id = str(payload.get("account_id") or "").strip()
    if acc_id:
        b.add_node(
            node_type="cloud_account",
            identity=acc_id,
            name=str(payload.get("account_name") or acc_id),
            attrs={"origin": origin},
            evidence=ev,
        )
    for cl in payload.get("clusters") or ():
        if isinstance(cl, Mapping) and cl.get("id"):
            b.add_node(
                node_type="cluster",
                identity=str(cl["id"]),
                name=str(cl.get("name", cl["id"])),
                attrs={"origin": origin},
                evidence=ev,
            )
    for tenant in payload.get("saas_tenants") or ():
        if isinstance(tenant, Mapping) and tenant.get("id"):
            b.add_node(
                node_type="saas_tenant",
                identity=str(tenant["id"]),
                name=str(tenant.get("name", tenant["id"])),
                attrs={"origin": origin},
                evidence=ev,
            )
    for sub in payload.get("subnets") or ():
        if isinstance(sub, Mapping) and sub.get("id"):
            b.add_node(
                node_type="subnet",
                identity=str(sub["id"]),
                name=str(sub.get("name", sub["id"])),
                attrs={"origin": origin},
                evidence=ev,
            )
    for item in payload.get("findings") or ():
        if not isinstance(item, Mapping):
            continue
        subj_raw = str(item.get("subject_key") or "").strip()
        key = str(item.get("key") or "").strip()
        if not subj_raw or not key:
            continue
        s_t, s_id = _split_endpoint(subj_raw, default_type="cloud_account")
        subj_key = b.add_node(node_type=s_t, identity=s_id, evidence=ev)
        val = item.get("value")
        searched = ["cloud_snapshot_posture"] if val is False else None
        b.add_fact(
            subject_key=subj_key,
            key=key,
            value=val,
            extractor="estate:cloud_snapshot",
            evidence=[ev],
            searched=searched,
        )
    return b.build()


def _ingest_flow_logs(
    *,
    filename: str,
    content: bytes,
    origin: ProvenanceOrigin,
) -> EstateIngestResult:
    b = _IngestBuilder(source_kind="flow_log", filename=filename, origin=origin)
    stripped = _decode_text(content, filename=filename).lstrip()
    records: list[tuple[int, dict[str, Any]]] = []
    if stripped.startswith("{"):
        payload = _decode_json_dict(content, filename=filename)
        for idx, item in enumerate(payload.get("flows") or (), start=1):
            if isinstance(item, Mapping):
                records.append((idx, dict(item)))
    else:
        for line_no, row in _decode_csv_rows(content, filename=filename):
            records.append((line_no, row))

    for line_no, row in records:
        action = str(row.get("action", "ACCEPT")).strip().lower()
        if action not in _ALLOW_ACTIONS:
            continue
        src_raw = str(row.get("src") or "").strip()
        dst_raw = str(row.get("dst") or "").strip()
        if not src_raw or not dst_raw:
            continue
        proto = str(row.get("protocol", "tcp")).strip().lower()
        port_raw = row.get("port")
        port_num = int(str(port_raw).strip()) if str(port_raw or "").strip().isdigit() else None
        bytes_val = (
            int(str(row.get("bytes", 0)).strip() or "0")
            if str(row.get("bytes", "")).strip().isdigit()
            else 0
        )

        ev = _make_evidence(filename=filename, line_no=line_no, excerpt=json.dumps(row)[:200])
        src_t, src_id = _split_endpoint(src_raw, default_type="subnet")
        dst_t, dst_id = _split_endpoint(dst_raw, default_type="server")
        src_key = b.add_node(node_type=src_t, identity=src_id, evidence=ev)
        dst_key = b.add_node(node_type=dst_t, identity=dst_id, evidence=ev)
        b.add_edge(
            edge_type="reachability",
            src_key=src_key,
            dst_key=dst_key,
            attrs={"protocol": proto, "port": port_num, "bytes": bytes_val, "origin": origin},
            evidence=ev,
        )
        if port_num in _SENSITIVE_PORTS:
            b.add_fact(
                subject_key=dst_key,
                key=_SENSITIVE_PORTS[port_num],
                value=True,
                extractor="estate:flow_log",
                evidence=[ev],
            )
    return b.build()


def _ingest_iac(
    *,
    filename: str,
    content: bytes,
    origin: ProvenanceOrigin,
) -> EstateIngestResult:
    text = _decode_text(content, filename=filename)
    tree = FileTree.from_dict({filename: text})
    dep = extract_deployment_artifacts(tree)
    b = _IngestBuilder(source_kind="iac", filename=filename, origin=origin)
    ev_fallback = _make_evidence(filename=filename, line_no=1, excerpt=text[:180])

    # Always register the IaC subnet/cluster baseline so IaC artifacts produce grounded estate nodes
    stem = PurePosixPath(filename).stem or "iac-env"
    default_node_type = (
        "cluster" if "k8s" in filename.lower() or filename.endswith(".yaml") else "subnet"
    )
    anchor_key = b.add_node(
        node_type=default_node_type,
        identity=stem,
        name=f"IaC ({filename})",
        attrs={"origin": origin, "parsers": list(dep.parsers_matched)},
        evidence=ev_fallback,
    )
    for fspec in dep.facts:
        evs = [
            _make_evidence(
                filename=ev.ref,
                line_no=ev.start_line,
                excerpt=ev.excerpt,
            )
            for ev in fspec.evidence
        ]
        b.add_fact(
            subject_key=anchor_key,
            key=fspec.key,
            value=fspec.value,
            extractor=fspec.extractor,
            evidence=evs or [ev_fallback],
            searched=list(fspec.searched) if fspec.searched is not None else None,
            status=fspec.status,
            confidence=fspec.confidence,
            layer=fspec.layer,
        )
    return b.build()


def parse_estate_source(
    *,
    source_kind: str,
    filename: str,
    content: bytes,
    origin: ProvenanceOrigin | None = None,
) -> EstateIngestResult:
    """Parse one static IT Estate input artifact into normalized nodes, edges, and facts."""
    kind = source_kind.strip().lower()
    if kind not in ESTATE_SOURCE_KINDS:
        raise ValidationError(
            f"Unsupported estate source_kind '{source_kind}'",
            details=[{"field": "source_kind", "value": source_kind, "issue": "unsupported"}],
        )
    clean_name = _safe_filename(filename)
    eff_origin: ProvenanceOrigin = origin or DEFAULT_ORIGIN_BY_SOURCE[kind]
    if kind == "firewall":
        return _ingest_firewall(filename=clean_name, content=content, origin=eff_origin)
    if kind == "ad_entra":
        return _ingest_ad_entra(filename=clean_name, content=content, origin=eff_origin)
    if kind == "cmdb":
        return _ingest_cmdb(filename=clean_name, content=content, origin=eff_origin)
    if kind == "cloud_snapshot":
        return _ingest_cloud_snapshot(filename=clean_name, content=content, origin=eff_origin)
    if kind == "flow_log":
        return _ingest_flow_logs(filename=clean_name, content=content, origin=eff_origin)
    return _ingest_iac(filename=clean_name, content=content, origin=eff_origin)


def merge_estate_ingestions(results: Sequence[EstateIngestResult]) -> MergedEstateGraph:
    """Merge multi-source ingestion outputs, detecting design-vs-observed conflicts (FR-IT-7)."""
    nodes: dict[str, EstateNodeRecord] = {}
    edges: dict[tuple[str, str, str], EstateEdgeRecord] = {}
    all_facts: list[EstateFactRecord] = []
    by_subject_prov: dict[str, list[EstateProvenanceFact]] = {}

    for res in results:
        for node in res.nodes:
            existing = nodes.get(node.stable_key)
            if existing is None:
                nodes[node.stable_key] = node
            else:
                merged_attrs = {**existing.attrs, **node.attrs}
                if node.node_type == "application_asset":
                    merged_attrs["opaque"] = True
                    merged_attrs["application_depth"] = "none"
                    merged_attrs["opaque_notice"] = OPAQUE_APP_DISCLAIMER
                nodes[node.stable_key] = existing.model_copy(
                    update={"attrs": merged_attrs, "name": node.name or existing.name}
                )
        for edge in res.edges:
            edges.setdefault((edge.edge_type, edge.src_key, edge.dst_key), edge)
        for fact in res.facts:
            all_facts.append(fact)
            by_subject_prov.setdefault(fact.subject_key, []).append(
                EstateProvenanceFact(
                    key=fact.key,
                    value=fact.value,
                    origin=fact.origin,
                    source_kind=fact.source_kind,
                    searched=list(fact.searched) if fact.searched is not None else None,
                )
            )

    conflicts: list[EstateOriginConflict] = []
    for subj_key, prov_facts in sorted(by_subject_prov.items()):
        conflicts.extend(detect_design_vs_observed_conflicts(prov_facts, subject_key=subj_key))

    opaque_apps = sum(1 for n in nodes.values() if n.node_type == "application_asset")
    return MergedEstateGraph(
        nodes=tuple(nodes.values()),
        edges=tuple(edges.values()),
        facts=tuple(all_facts),
        conflicts=tuple(conflicts),
        opaque_app_count=opaque_apps,
        opaque_app_notice=OPAQUE_APP_DISCLAIMER,
    )
