"""Shared HTTP client, env-var credential ref, redaction, and SARIF helpers for optional adapters.

Requirements: FR-O-7, FR-X-15, AGENTS.md Rule 11.
Must NEVER import sqlalchemy, core.model, ingestion, engine, verification, or vuln.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Mapping, Sequence
from typing import Any

import httpx
from pydantic import BaseModel, ConfigDict, Field

from tmp.core.common.exceptions import ConfigurationError, ExternalServiceError
from tmp.core.common.redaction import Redactor

_ENV_VAR_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,127}$")
_INLINE_SECRET_RE = re.compile(
    r"(sk-[A-Za-z0-9_-]{8,}|AIza[0-9A-Za-z_-]{10,}|ghp_[A-Za-z0-9]{10,}|Bearer\s+[A-Za-z0-9._-]{8,})",
    re.IGNORECASE,
)
_REDACTOR = Redactor()

_SARIF_LEVEL_BY_SEVERITY: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "blocker": "error",
    "medium": "warning",
    "major": "warning",
    "low": "note",
    "minor": "note",
    "info": "none",
}


class ThreatExportItem(BaseModel):
    """Public threat payload pushed to optional Jira or DefectDojo adapters (FR-O-7)."""

    model_config = ConfigDict(frozen=True)

    id: str
    threat_key: str
    title: str
    scenario: str
    risk_level: str | None = "medium"
    state: str = "proposed"
    weakness_class: str | None = None
    evidence_refs: list[str] = Field(default_factory=list)


class NormalizedExternalFinding(BaseModel):
    """Canonical finding payload produced by external tool pull adapters (FR-X-15)."""

    tool: str
    rule_id: str
    cwe: list[str] = Field(default_factory=list)
    cve_ids: list[str] = Field(default_factory=list)
    title: str
    description: str = ""
    severity: str = "medium"
    file: str | None = None
    line: int | None = None
    url: str | None = None
    external_id: str | None = None


def validate_env_ref(
    value: str | None,
    field_name: str,
    *,
    required: bool = True,
    raise_value_error: bool = False,
) -> str | None:
    """Validate that a credential field names an env var rather than holding an inline secret."""
    err_cls: type[Exception] = ValueError if raise_value_error else ConfigurationError
    if value is None or not value.strip():
        if required:
            raise err_cls(f"{field_name} environment variable reference is required")
        return None
    clean = value.strip()
    if _INLINE_SECRET_RE.search(clean) or not _ENV_VAR_RE.match(clean):
        raise err_cls(
            f"{field_name} must reference an env var name (^[A-Z][A-Z0-9_]+$), "
            "never an inline secret"
        )
    return clean


def validate_http_url(
    value: str | None,
    field_name: str,
    *,
    required: bool = True,
    raise_value_error: bool = False,
) -> str | None:
    """Ensure adapter base_url uses http:// or https:// without inline secrets."""
    err_cls: type[Exception] = ValueError if raise_value_error else ConfigurationError
    if value is None or not value.strip():
        if required:
            raise err_cls(f"{field_name} URL is required")
        return None
    clean = value.strip().rstrip("/")
    if _INLINE_SECRET_RE.search(clean):
        raise err_cls(f"{field_name} must not contain inline secrets")
    if not (clean.startswith("https://") or clean.startswith("http://")):
        raise err_cls(f"{field_name} must start with http:// or https://")
    return clean


def read_env_secret(
    env_var_name: str | None,
    *,
    environ: Mapping[str, str] | None = None,
) -> str:
    """Resolve an env-var credential ref without ever persisting or logging secrets."""
    validated = validate_env_ref(env_var_name, "credential_env", required=True)
    source = environ if environ is not None else os.environ
    secret = source.get(validated or "", "").strip()
    if not secret:
        raise ConfigurationError(f"Configured credential env var '{validated}' is empty or not set")
    return secret


def redact_text(raw: str | None) -> str:
    """Strip secret/PII patterns cleanly before forwarding to external systems or exceptions."""
    if not raw:
        return ""
    return _REDACTOR.redact(raw).text


def send_adapter_request(
    *,
    client: httpx.Client,
    method: str,
    path: str,
    adapter_name: str,
    **kwargs: Any,
) -> httpx.Response:
    """Execute an adapter HTTP request and convert failures to redacted ExternalServiceError."""
    try:
        resp = client.request(method, path, **kwargs)
    except httpx.HTTPError as exc:
        safe_msg = redact_text(str(exc))
        raise ExternalServiceError(
            f"{adapter_name} HTTP transport failed: {safe_msg[:240]}"
        ) from exc

    if resp.status_code >= 400:
        safe_body = redact_text(resp.text)[:240]
        raise ExternalServiceError(
            f"{adapter_name} API returned status {resp.status_code}: {safe_body}"
        )
    return resp


def normalized_findings_to_sarif_bytes(
    *,
    tool_name: str,
    findings: Sequence[NormalizedExternalFinding],
) -> bytes:
    """Serialize normalized findings or pushed threats into standard SARIF v2.1.0 JSON bytes."""
    results: list[dict[str, Any]] = []
    for f in findings:
        sev = f.severity.strip().lower()
        level = _SARIF_LEVEL_BY_SEVERITY.get(sev, "warning")
        locs: list[dict[str, Any]] = []
        if f.file:
            region = {"startLine": max(1, int(f.line))} if f.line else {"startLine": 1}
            locs.append(
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file},
                        "region": region,
                    }
                }
            )
        elif f.url:
            locs.append({"physicalLocation": {"artifactLocation": {"uri": f.url}}})
        else:
            locs.append({"physicalLocation": {"artifactLocation": {"uri": "architecture/model"}}})

        msg_text = redact_text(f.title)
        if f.description:
            desc_clean = redact_text(f.description)
            if desc_clean and desc_clean != msg_text:
                msg_text = f"{msg_text} — {desc_clean}"

        fp_basis = (
            f"{tool_name}|{f.rule_id}|{f.file or f.url or ''}|"
            f"{f.line or 0}|{f.external_id or f.title}"
        )
        fp = hashlib.sha256(fp_basis.encode("utf-8")).hexdigest()[:32]
        tags = [*f.cwe, *f.cve_ids]
        results.append(
            {
                "ruleId": f.rule_id,
                "level": level,
                "message": {"text": msg_text[:1000]},
                "locations": locs,
                "partialFingerprints": {"primaryLocationLineHash": fp},
                "properties": {
                    "severity": sev,
                    "cwe": f.cwe,
                    "cve_ids": f.cve_ids,
                    "tags": tags,
                    "external_id": f.external_id,
                },
            }
        )

    sarif_doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "informationUri": "https://threat-modeling-platform.local/adapters",
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, sort_keys=True).encode("utf-8")


def threats_to_sarif_bytes(
    *,
    tool_name: str,
    threats: Sequence[ThreatExportItem],
) -> bytes:
    """Convert platform ThreatExportItem payloads into redacted SARIF v2.1.0 bytes."""
    converted = [
        NormalizedExternalFinding(
            tool=tool_name,
            rule_id=t.weakness_class or t.threat_key,
            cwe=[t.weakness_class]
            if t.weakness_class and t.weakness_class.upper().startswith("CWE-")
            else [],
            title=t.title,
            description=t.scenario,
            severity=(t.risk_level or "medium").lower(),
            file=t.evidence_refs[0].split(":", 1)[0] if t.evidence_refs else None,
            line=None,
            external_id=t.threat_key,
        )
        for t in threats
    ]
    return normalized_findings_to_sarif_bytes(tool_name=tool_name, findings=converted)
