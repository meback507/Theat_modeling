"""Vulnerability Context exporters & VEX schema validators (FR-X-12, FR-X-13, FR-X-14).

Operates strictly over frozen snapshots and `vuln_*` data; never imports
from model feature pipelines or `tmp.outputs`.
"""

from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import json
import uuid
from dataclasses import dataclass, field
from typing import Any

import jsonschema

from tmp.core.common.exceptions import ValidationError
from tmp.core.common.redaction import Redactor
from tmp.core.model.enums import Severity
from tmp.vuln.models import VulnDecisionDTO, VulnFindingDTO

_REDACTOR = Redactor()
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_NO_CONTEXT_BANNER = "No architectural context. Ranking uses exploit data only."

VULN_EXPORT_FORMATS = frozenset(
    {"csv", "json", "sarif", "vex_openvex", "vex_cyclonedx", "report", "feedback"}
)

OPENVEX_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": ["@context", "@id", "author", "timestamp", "version", "statements"],
    "properties": {
        "@context": {"type": "string", "minLength": 1},
        "@id": {"type": "string", "minLength": 1},
        "author": {"type": "string", "minLength": 1},
        "timestamp": {"type": "string", "minLength": 10},
        "version": {"type": "integer", "minimum": 1},
        "tooling": {"type": "string"},
        "statements": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["vulnerability", "products", "status"],
                "properties": {
                    "vulnerability": {
                        "type": "object",
                        "required": ["name"],
                        "properties": {
                            "@id": {"type": "string"},
                            "name": {"type": "string", "minLength": 1},
                            "description": {"type": "string"},
                        },
                    },
                    "products": {
                        "type": "array",
                        "minItems": 1,
                        "items": {
                            "type": "object",
                            "required": ["@id"],
                            "properties": {
                                "@id": {"type": "string", "minLength": 1},
                                "identifiers": {"type": "object"},
                            },
                        },
                    },
                    "status": {
                        "type": "string",
                        "enum": ["not_affected", "affected", "fixed", "under_investigation"],
                    },
                    "justification": {
                        "type": "string",
                        "enum": [
                            "component_not_present",
                            "vulnerable_code_not_present",
                            "vulnerable_code_not_in_execute_path",
                            "vulnerable_code_cannot_be_controlled_by_adversary",
                            "inline_mitigations_already_exist",
                        ],
                    },
                    "impact_statement": {"type": "string", "minLength": 1},
                    "action_statement": {"type": "string", "minLength": 1},
                    "action_statement_timestamp": {"type": "string"},
                    "status_notes": {"type": "string"},
                    "timestamp": {"type": "string"},
                },
                "allOf": [
                    {
                        "if": {"properties": {"status": {"const": "not_affected"}}},
                        "then": {"required": ["justification", "impact_statement"]},
                    },
                    {
                        "if": {"properties": {"status": {"const": "affected"}}},
                        "then": {"required": ["action_statement"]},
                    },
                ],
            },
        },
    },
}

CYCLONEDX_VEX_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": ["bomFormat", "specVersion", "serialNumber", "version", "vulnerabilities"],
    "properties": {
        "bomFormat": {"const": "CycloneDX"},
        "specVersion": {"const": "1.5"},
        "serialNumber": {"type": "string", "pattern": r"^urn:uuid:[0-9a-fA-F-]{36}$"},
        "version": {"type": "integer", "minimum": 1},
        "metadata": {
            "type": "object",
            "required": ["timestamp"],
            "properties": {
                "timestamp": {"type": "string", "minLength": 10},
                "tools": {"type": "array"},
            },
        },
        "components": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["type", "name", "bom-ref"],
                "properties": {
                    "type": {"type": "string"},
                    "name": {"type": "string", "minLength": 1},
                    "version": {"type": "string"},
                    "purl": {"type": "string"},
                    "bom-ref": {"type": "string", "minLength": 1},
                },
            },
        },
        "vulnerabilities": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["id", "analysis", "affects"],
                "properties": {
                    "id": {"type": "string", "minLength": 1},
                    "description": {"type": "string"},
                    "analysis": {
                        "type": "object",
                        "required": ["state"],
                        "properties": {
                            "state": {
                                "type": "string",
                                "enum": [
                                    "exploitable",
                                    "in_triage",
                                    "resolved",
                                    "resolved_with_pedigree",
                                    "false_positive",
                                    "not_affected",
                                ],
                            },
                            "justification": {
                                "type": "string",
                                "enum": [
                                    "code_not_present",
                                    "code_not_reachable",
                                    "requires_configuration",
                                    "requires_dependency",
                                    "requires_environment",
                                    "protected_by_compiler",
                                    "protected_at_runtime",
                                    "protected_at_perimeter",
                                    "protected_by_mitigating_control",
                                ],
                            },
                            "response": {"type": "array", "items": {"type": "string"}},
                            "detail": {"type": "string"},
                        },
                        "allOf": [
                            {
                                "if": {"properties": {"state": {"const": "not_affected"}}},
                                "then": {"required": ["justification", "detail"]},
                            }
                        ],
                    },
                    "affects": {
                        "type": "array",
                        "minItems": 1,
                        "items": {
                            "type": "object",
                            "required": ["ref"],
                            "properties": {"ref": {"type": "string", "minLength": 1}},
                        },
                    },
                },
            },
        },
    },
}


@dataclass(frozen=True, slots=True)
class VulnExportSnapshotInput:
    """Snapshot context supplied to Vulnerability Context exporters."""

    id: uuid.UUID
    tenant_id: uuid.UUID
    project_id: uuid.UUID | None
    source: str
    content_hash: str
    frozen_at: dt.datetime
    otm: dict[str, Any] = field(default_factory=dict)
    banner: str | None = None


@dataclass(frozen=True, slots=True)
class VulnExportGroupInput:
    """Joined group, member findings, assessment factors, and decisions for export."""

    id: uuid.UUID
    root_cause_key: str
    title: str
    original_severity: Severity
    tier: str | None
    mapped_node_key: str | None
    mapped_node_name: str | None
    mapping_status: str
    linked_threat_key: str | None
    re_review_required: bool
    architectural_context: bool
    explanation: str | None
    cwes: list[str]
    cves: list[str]
    tools: list[str]
    factors: dict[str, Any]
    decisions: list[VulnDecisionDTO]
    findings: list[VulnFindingDTO]


@dataclass(frozen=True, slots=True)
class RenderedVulnExport:
    """Binary export payload with content metadata."""

    format: str
    filename: str
    media_type: str
    content: bytes
    sha256: str


def _clean(text: Any) -> str:
    return _REDACTOR.redact(str(text or "")).text


def _csv_safe(value: Any) -> str:
    cleaned = _clean(value)
    if cleaned and cleaned[0] in _FORMULA_PREFIXES:
        return "'" + cleaned
    return cleaned


def validate_openvex_document(doc: dict[str, Any]) -> None:
    """Validate an OpenVEX v0.2.0 payload against strict JSON Schema rules."""
    try:
        jsonschema.validate(instance=doc, schema=OPENVEX_SCHEMA)
    except jsonschema.ValidationError as exc:
        raise ValidationError(f"Invalid OpenVEX document: {exc.message}") from exc


def validate_cyclonedx_vex_document(doc: dict[str, Any]) -> None:
    """Validate a CycloneDX 1.5 JSON VEX payload against strict JSON Schema rules."""
    try:
        jsonschema.validate(instance=doc, schema=CYCLONEDX_VEX_SCHEMA)
    except jsonschema.ValidationError as exc:
        raise ValidationError(f"Invalid CycloneDX VEX document: {exc.message}") from exc


def _is_dependency_group(group: VulnExportGroupInput) -> bool:
    if group.root_cause_key.startswith("pkg:") or bool(group.cves):
        return True
    for f in group.findings:
        if f.location.get("package") or f.location.get("purl"):
            return True
    return False


def _product_refs(group: VulnExportGroupInput) -> list[dict[str, Any]]:
    products: list[dict[str, Any]] = []
    seen: set[str] = set()
    for f in group.findings:
        purl = str(f.location.get("purl") or "").strip()
        pkg = str(f.location.get("package") or "").strip()
        ver = str(f.location.get("version") or "").strip()
        pid = purl or (f"pkg:generic/{pkg}@{ver}" if pkg and ver else pkg)
        if pid and pid not in seen:
            seen.add(pid)
            prod: dict[str, Any] = {"@id": _clean(pid)}
            if purl:
                prod["identifiers"] = {"purl": _clean(purl)}
            products.append(prod)
    if not products:
        fallback_id = group.mapped_node_key or f"group:{group.root_cause_key}"
        products.append({"@id": _clean(fallback_id)})
    return products


def _vex_determination(group: VulnExportGroupInput) -> tuple[str, str, str, str]:
    """Return `(openvex_status, openvex_just, cdx_state, cdx_just)` per FR-X-12."""
    reach = str((group.factors.get("reachability") or {}).get("value") or "unknown")
    verified_ctrls = list(group.factors.get("verified_controls") or [])
    has_approved_dg = any(d.action == "downgrade_approved" for d in group.decisions)
    kev = bool((group.factors.get("known_exploitation") or {}).get("kev"))

    if not group.re_review_required and (
        (group.tier == "deprioritized" and (has_approved_dg or verified_ctrls))
        or (reach == "unreachable" and group.tier in {"deprioritized", "track"})
    ):
        if reach == "unreachable":
            return (
                "not_affected",
                "vulnerable_code_not_in_execute_path",
                "not_affected",
                "code_not_reachable",
            )
        return (
            "not_affected",
            "inline_mitigations_already_exist",
            "not_affected",
            "protected_by_mitigating_control",
        )

    if group.tier in {"act_now", "fix_soon"} or kev:
        cdx_st = "exploitable" if (group.tier == "act_now" or kev) else "in_triage"
        return ("affected", "", cdx_st, "")

    return ("under_investigation", "", "in_triage", "")


def _render_csv(snapshot: VulnExportSnapshotInput, groups: list[VulnExportGroupInput]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "snapshot_id",
            "snapshot_source",
            "group_id",
            "root_cause_key",
            "title",
            "tier",
            "original_severity",
            "mapped_node_key",
            "mapping_status",
            "linked_threat_key",
            "epss",
            "kev",
            "verified_controls",
            "re_review_required",
            "architectural_context",
            "explanation",
        ]
    )
    for g in groups:
        intel = dict(g.factors.get("known_exploitation") or {})
        ctrls = [
            str(c.get("control_key") or "") for c in (g.factors.get("verified_controls") or [])
        ]
        writer.writerow(
            [
                str(snapshot.id),
                snapshot.source,
                str(g.id),
                _csv_safe(g.root_cause_key),
                _csv_safe(g.title),
                _csv_safe(g.tier or "unassessed"),
                g.original_severity.value,
                _csv_safe(g.mapped_node_key or ""),
                g.mapping_status,
                _csv_safe(g.linked_threat_key or ""),
                intel.get("max_epss") if intel.get("max_epss") is not None else "",
                bool(intel.get("kev")),
                _csv_safe(";".join(c for c in ctrls if c)),
                g.re_review_required,
                g.architectural_context,
                _csv_safe(g.explanation or ""),
            ]
        )
    return buf.getvalue().encode("utf-8")


def _render_json(snapshot: VulnExportSnapshotInput, groups: list[VulnExportGroupInput]) -> bytes:
    tier_counts: dict[str, int] = {}
    sev_counts: dict[str, int] = {}
    items: list[dict[str, Any]] = []
    for g in groups:
        t_key = g.tier or "unassessed"
        tier_counts[t_key] = tier_counts.get(t_key, 0) + 1
        sev_counts[g.original_severity.value] = sev_counts.get(g.original_severity.value, 0) + 1
        items.append(
            {
                "id": str(g.id),
                "root_cause_key": _clean(g.root_cause_key),
                "title": _clean(g.title),
                "tier": g.tier,
                "original_severity": g.original_severity.value,
                "mapped_node_key": _clean(g.mapped_node_key) if g.mapped_node_key else None,
                "mapped_node_name": _clean(g.mapped_node_name) if g.mapped_node_name else None,
                "mapping_status": g.mapping_status,
                "linked_threat_key": _clean(g.linked_threat_key) if g.linked_threat_key else None,
                "re_review_required": g.re_review_required,
                "architectural_context": g.architectural_context,
                "cwes": g.cwes,
                "cves": g.cves,
                "tools": g.tools,
                "factors": json.loads(_clean(json.dumps(g.factors, default=str))),
                "explanation": _clean(g.explanation) if g.explanation else None,
                "decisions": [json.loads(_clean(d.model_dump_json())) for d in g.decisions],
            }
        )
    payload: dict[str, Any] = {
        "snapshot": {
            "id": str(snapshot.id),
            "project_id": str(snapshot.project_id) if snapshot.project_id else None,
            "source": snapshot.source,
            "content_hash": snapshot.content_hash,
            "frozen_at": snapshot.frozen_at.isoformat(),
            "architectural_context": snapshot.source != "none",
            "banner": snapshot.banner
            or (_NO_CONTEXT_BANNER if snapshot.source == "none" else None),
        },
        "total_groups": len(groups),
        "by_tier": tier_counts,
        "by_original_severity": sev_counts,
        "items": items,
    }
    return json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")


def _sarif_level(tier: str | None, sev: Severity) -> str:
    if tier == "act_now":
        return "error"
    if tier == "fix_soon":
        return "warning"
    if tier in {"track", "deprioritized"}:
        return "note"
    return "error" if sev in {Severity.CRITICAL, Severity.HIGH} else "warning"


def _render_sarif(snapshot: VulnExportSnapshotInput, groups: list[VulnExportGroupInput]) -> bytes:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for g in groups:
        rule_id = _clean(g.root_cause_key)
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": _clean(g.title),
                "shortDescription": {"text": _clean(g.title)},
                "properties": {
                    "cwes": g.cwes,
                    "cves": g.cves,
                    "originalSeverity": g.original_severity.value,
                },
            }

        locs: list[dict[str, Any]] = []
        for f in g.findings:
            uri = str(
                f.location.get("file")
                or f.location.get("url")
                or f.location.get("resource")
                or f.location.get("package")
                or "findings"
            )
            phys: dict[str, Any] = {"artifactLocation": {"uri": _clean(uri)}}
            start_line = f.location.get("start_line")
            if isinstance(start_line, int) and start_line >= 1:
                phys["region"] = {"startLine": start_line}
            locs.append({"physicalLocation": phys})
        if not locs:
            locs.append({"physicalLocation": {"artifactLocation": {"uri": "findings"}}})

        intel = dict(g.factors.get("known_exploitation") or {})
        ctrls = [
            str(c.get("control_key") or "") for c in (g.factors.get("verified_controls") or [])
        ]
        results.append(
            {
                "ruleId": rule_id,
                "level": _sarif_level(g.tier, g.original_severity),
                "message": {
                    "text": _clean(
                        g.explanation
                        or f"{g.title} (tier={g.tier or 'unassessed'}, "
                        f"originalSeverity={g.original_severity.value})"
                    )
                },
                "locations": locs[:5],
                "properties": {
                    "tmp": {
                        "groupId": str(g.id),
                        "snapshotId": str(snapshot.id),
                        "tier": g.tier,
                        "originalSeverity": g.original_severity.value,
                        "mappedNodeKey": _clean(g.mapped_node_key) if g.mapped_node_key else None,
                        "mappingStatus": g.mapping_status,
                        "linkedThreatKey": _clean(g.linked_threat_key)
                        if g.linked_threat_key
                        else None,
                        "kev": bool(intel.get("kev")),
                        "epss": intel.get("max_epss"),
                        "verifiedControls": [c for c in ctrls if c],
                        "reReviewRequired": g.re_review_required,
                        "architecturalContext": g.architectural_context,
                        "tools": g.tools,
                    }
                },
            }
        )

    doc: dict[str, Any] = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Threat Modeling Platform Vulnerability Context",
                        "version": "1.0.0",
                        "rules": list(rules.values()),
                    }
                },
                "properties": {
                    "snapshotId": str(snapshot.id),
                    "snapshotSource": snapshot.source,
                    "contentHash": snapshot.content_hash,
                    "architecturalContext": snapshot.source != "none",
                },
                "results": results,
            }
        ],
    }
    return json.dumps(doc, indent=2).encode("utf-8")


def _render_openvex(snapshot: VulnExportSnapshotInput, groups: list[VulnExportGroupInput]) -> bytes:
    now_iso = dt.datetime.now(dt.UTC).isoformat()
    dep_groups = [g for g in groups if _is_dependency_group(g)]
    statements: list[dict[str, Any]] = []

    for g in dep_groups:
        ov_status, ov_just, _, _ = _vex_determination(g)
        products = _product_refs(g)
        vuln_names = g.cves or [g.root_cause_key]
        ctrls = [
            str(c.get("control_key") or "") for c in (g.factors.get("verified_controls") or [])
        ]
        impact = _clean(
            g.explanation
            or f"Verified controls {', '.join(ctrls) or 'none'} / reachability evidence "
            f"supporting '{ov_status}' (original severity {g.original_severity.value})."
        )
        for v_name in vuln_names:
            stmt: dict[str, Any] = {
                "vulnerability": {
                    "@id": (
                        f"https://nvd.nist.gov/vuln/detail/{v_name}"
                        if v_name.upper().startswith("CVE-")
                        else f"urn:tmp:finding:{_clean(v_name)}"
                    ),
                    "name": _clean(v_name),
                    "description": _clean(g.title),
                },
                "products": products,
                "status": ov_status,
                "timestamp": now_iso,
            }
            if ov_status == "not_affected":
                stmt["justification"] = ov_just
                stmt["impact_statement"] = impact
                if ctrls:
                    stmt["status_notes"] = f"Verified controls: {', '.join(ctrls)}"
            elif ov_status == "affected":
                stmt["action_statement"] = (
                    f"Remediate finding under tier '{g.tier or g.original_severity.value}' "
                    f"(original severity: {g.original_severity.value})."
                )
                stmt["action_statement_timestamp"] = now_iso
            else:
                stmt["status_notes"] = impact
            statements.append(stmt)

    doc: dict[str, Any] = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://tmp.local/openvex/{snapshot.id}",
        "author": "Threat Modeling Platform",
        "timestamp": now_iso,
        "version": 1,
        "tooling": "threat-modeling-platform/vuln-context",
        "statements": statements,
    }
    validate_openvex_document(doc)
    return json.dumps(doc, indent=2).encode("utf-8")


def _render_cyclonedx_vex(
    snapshot: VulnExportSnapshotInput, groups: list[VulnExportGroupInput]
) -> bytes:
    now_iso = dt.datetime.now(dt.UTC).isoformat()
    dep_groups = [g for g in groups if _is_dependency_group(g)]
    components_by_ref: dict[str, dict[str, Any]] = {}
    vulns: list[dict[str, Any]] = []

    for g in dep_groups:
        _, _, cdx_state, cdx_just = _vex_determination(g)
        affects_refs: list[dict[str, str]] = []
        for prod in _product_refs(g):
            ref_id = str(prod["@id"])
            if ref_id not in components_by_ref:
                purl_str = str((prod.get("identifiers") or {}).get("purl") or "")
                comp_name = ref_id.rsplit("/", 1)[-1].split("@", 1)[0] or ref_id
                comp_entry: dict[str, Any] = {
                    "type": "library",
                    "name": _clean(comp_name),
                    "bom-ref": _clean(ref_id),
                }
                if purl_str:
                    comp_entry["purl"] = _clean(purl_str)
                components_by_ref[ref_id] = comp_entry
            affects_refs.append({"ref": _clean(ref_id)})

        detail_txt = _clean(
            g.explanation
            or f"Tier '{g.tier or 'unassessed'}' (original severity '{g.original_severity.value}')."
        )
        analysis_obj: dict[str, Any] = {
            "state": cdx_state,
            "detail": detail_txt,
        }
        if cdx_state == "not_affected":
            analysis_obj["justification"] = cdx_just
        elif cdx_state == "exploitable":
            analysis_obj["response"] = ["update", "workaround_available"]

        for v_name in g.cves or [g.root_cause_key]:
            vulns.append(
                {
                    "id": _clean(v_name),
                    "description": _clean(g.title),
                    "analysis": analysis_obj,
                    "affects": affects_refs,
                }
            )

    doc: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{snapshot.id}",
        "version": 1,
        "metadata": {
            "timestamp": now_iso,
            "tools": [{"name": "Threat Modeling Platform", "version": "1.0.0"}],
        },
        "components": list(components_by_ref.values()),
        "vulnerabilities": vulns,
    }
    validate_cyclonedx_vex_document(doc)
    return json.dumps(doc, indent=2).encode("utf-8")


def _render_management_report(
    snapshot: VulnExportSnapshotInput, groups: list[VulnExportGroupInput]
) -> bytes:
    tier_counts: dict[str, int] = {}
    sev_counts: dict[str, int] = {}
    re_reviews = 0
    downgrades = 0
    for g in groups:
        t = g.tier or "unassessed"
        tier_counts[t] = tier_counts.get(t, 0) + 1
        sev_counts[g.original_severity.value] = sev_counts.get(g.original_severity.value, 0) + 1
        if g.re_review_required:
            re_reviews += 1
        if any(d.action == "downgrade_approved" for d in g.decisions):
            downgrades += 1

    lines: list[str] = [
        "# Vulnerability Context Management Report",
        "",
        f"- **Snapshot ID:** `{snapshot.id}`",
        f"- **Source:** `{snapshot.source}` (`content_hash={snapshot.content_hash}`)",
        f"- **Frozen At:** `{snapshot.frozen_at.isoformat()}`",
        f"- **Total Root-Cause Groups:** {len(groups)}",
        f"- **Guarded Downgrades Approved:** {downgrades}",
        f"- **Re-Review Required:** {re_reviews}",
    ]
    if snapshot.source == "none":
        lines.extend(["", f"> **Warning:** {snapshot.banner or _NO_CONTEXT_BANNER}"])

    lines.extend(["", "## Prioritization Summary (Tier vs Original Severity)", ""])
    lines.append("| Tier | Count |")
    lines.append("|---|---:|")
    for tier_name in ("act_now", "fix_soon", "track", "deprioritized", "unassessed"):
        lines.append(f"| `{tier_name}` | {tier_counts.get(tier_name, 0)} |")

    lines.extend(["", "| Original Severity | Count |", "|---|---:|"])
    for sev_name in ("critical", "high", "medium", "low", "info"):
        lines.append(f"| `{sev_name}` | {sev_counts.get(sev_name, 0)} |")

    lines.extend(["", "## Top Findings", ""])
    for g in groups[:25]:
        lines.append(
            f"- **[{g.tier or 'unassessed'}]** (original `{g.original_severity.value}`) "
            f"`{_clean(g.title)}` — node `{_clean(g.mapped_node_key or 'unmapped')}`"
            + (f", threat `{_clean(g.linked_threat_key)}`" if g.linked_threat_key else "")
            + (" **[RE-REVIEW REQUIRED]**" if g.re_review_required else "")
        )
    return ("\n".join(lines) + "\n").encode("utf-8")


def _render_feedback_report(
    snapshot: VulnExportSnapshotInput, groups: list[VulnExportGroupInput]
) -> bytes:
    confirmed_exploits: list[dict[str, Any]] = []
    covered_threat_keys: set[str] = set()
    covered_node_cwe_pairs: set[tuple[str, str]] = set()
    unmapped_findings: list[dict[str, Any]] = []

    for g in groups:
        if g.linked_threat_key:
            covered_threat_keys.add(g.linked_threat_key)
        if g.mapped_node_key:
            for cwe in g.cwes:
                covered_node_cwe_pairs.add((g.mapped_node_key, cwe.upper()))
        if g.mapping_status == "unmapped" and not g.mapped_node_key:
            unmapped_findings.append(
                {
                    "group_id": str(g.id),
                    "root_cause_key": _clean(g.root_cause_key),
                    "title": _clean(g.title),
                    "severity": g.original_severity.value,
                    "tier": g.tier,
                }
            )

        intel = dict(g.factors.get("known_exploitation") or {})
        has_dast_hit = any("zap" in t.lower() for t in g.tools)
        if bool(intel.get("kev")) or g.tier == "act_now" or has_dast_hit:
            confirmed_exploits.append(
                {
                    "group_id": str(g.id),
                    "root_cause_key": _clean(g.root_cause_key),
                    "title": _clean(g.title),
                    "tier": g.tier,
                    "original_severity": g.original_severity.value,
                    "cves": g.cves,
                    "kev": bool(intel.get("kev")),
                    "epss": intel.get("max_epss"),
                    "dast_confirmed": has_dast_hit,
                    "mapped_node_key": _clean(g.mapped_node_key) if g.mapped_node_key else None,
                    "linked_threat_key": _clean(g.linked_threat_key)
                    if g.linked_threat_key
                    else None,
                    "evidence_refs": [_clean(r) for r in (g.factors.get("evidence_refs") or [])],
                }
            )

    threats_without_coverage: list[dict[str, Any]] = []
    for th in snapshot.otm.get("threats") or []:
        if not isinstance(th, dict):
            continue
        attrs_raw = th.get("attributes")
        attrs_dict: dict[str, Any] = dict(attrs_raw) if isinstance(attrs_raw, dict) else {}
        tmp_raw = attrs_dict.get("tmp")
        tmp_meta: dict[str, Any] = dict(tmp_raw) if isinstance(tmp_raw, dict) else {}

        t_key = str(tmp_meta.get("threat_key") or th.get("threat_key") or th.get("id") or "")
        wc = str(tmp_meta.get("weakness_class") or th.get("weakness_class") or "").upper()
        targets = [str(t) for t in (tmp_meta.get("target_node_keys") or th.get("targets") or [])]

        is_covered = t_key in covered_threat_keys or any(
            (tgt, wc) in covered_node_cwe_pairs for tgt in targets if wc
        )
        if not is_covered:
            threats_without_coverage.append(
                {
                    "threat_key": _clean(t_key),
                    "title": _clean(th.get("name") or th.get("title") or t_key),
                    "weakness_class": wc or None,
                    "state": th.get("state"),
                    "verification": tmp_meta.get("verification") or th.get("verification"),
                    "target_node_keys": targets,
                }
            )

    payload: dict[str, Any] = {
        "snapshot_id": str(snapshot.id),
        "snapshot_source": snapshot.source,
        "architectural_context": snapshot.source != "none",
        "banner": snapshot.banner or (_NO_CONTEXT_BANNER if snapshot.source == "none" else None),
        "summary": {
            "confirmed_exploits_count": len(confirmed_exploits),
            "threats_without_coverage_count": len(threats_without_coverage),
            "unmapped_findings_count": len(unmapped_findings),
        },
        "confirmed_exploits": confirmed_exploits,
        "threats_with_no_scanner_coverage": threats_without_coverage,
        "unmapped_findings": unmapped_findings,
    }
    return json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")


_FORMAT_META: dict[str, tuple[str, str]] = {
    "csv": ("csv", "text/csv; charset=utf-8"),
    "json": ("json", "application/json"),
    "sarif": ("sarif", "application/sarif+json"),
    "vex_openvex": ("openvex.json", "application/vnd.openvex+json"),
    "vex_cyclonedx": ("cyclonedx.vex.json", "application/vnd.cyclonedx+json"),
    "report": ("management-report.md", "text/markdown; charset=utf-8"),
    "feedback": ("model-feedback.json", "application/json"),
}


def render_vuln_export(
    *,
    fmt: str,
    snapshot: VulnExportSnapshotInput,
    groups: list[VulnExportGroupInput],
) -> RenderedVulnExport:
    """Render and validate one downloadable Vulnerability Context export (FR-X-12, FR-X-13)."""
    clean_fmt = fmt.strip().lower()
    if clean_fmt not in VULN_EXPORT_FORMATS:
        raise ValidationError(
            f"Unsupported vulnerability export format '{fmt}' "
            f"(supported: {sorted(VULN_EXPORT_FORMATS)})"
        )

    renderers = {
        "csv": _render_csv,
        "json": _render_json,
        "sarif": _render_sarif,
        "vex_openvex": _render_openvex,
        "vex_cyclonedx": _render_cyclonedx_vex,
        "report": _render_management_report,
        "feedback": _render_feedback_report,
    }
    content = renderers[clean_fmt](snapshot, groups)
    ext, media_type = _FORMAT_META[clean_fmt]
    snap_short = str(snapshot.id)[:8]
    sha = hashlib.sha256(content).hexdigest()
    return RenderedVulnExport(
        format=clean_fmt,
        filename=f"vuln-{snap_short}.{ext}",
        media_type=media_type,
        content=content,
        sha256=sha,
    )


__all__ = [
    "CYCLONEDX_VEX_SCHEMA",
    "OPENVEX_SCHEMA",
    "VULN_EXPORT_FORMATS",
    "RenderedVulnExport",
    "VulnExportGroupInput",
    "VulnExportSnapshotInput",
    "render_vuln_export",
    "validate_cyclonedx_vex_document",
    "validate_openvex_document",
]
