"""Optional DefectDojo adapter supporting engagement push & live findings pull (FR-O-7, FR-X-15)."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

import httpx
from pydantic import BaseModel, Field, field_validator

from tmp.adapters.http_base import (
    NormalizedExternalFinding,
    ThreatExportItem,
    read_env_secret,
    redact_text,
    send_adapter_request,
    threats_to_sarif_bytes,
    validate_env_ref,
    validate_http_url,
)

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


class DefectDojoAdapterConfig(BaseModel):
    """Typed DefectDojo settings storing env-var API key references only."""

    enabled: bool = True
    base_url: str
    engagement_id: int = Field(ge=1)
    token_env: str = Field(min_length=2, max_length=128)
    product_id: int | None = None

    @field_validator("base_url")
    @classmethod
    def _check_url(cls, value: str) -> str:
        return str(validate_http_url(value, "defectdojo.base_url", required=True))

    @field_validator("token_env")
    @classmethod
    def _check_env(cls, value: str) -> str:
        return str(validate_env_ref(value, "defectdojo.token_env", required=True))


class DefectDojoPushResult(BaseModel):
    engagement_id: int
    test_id: int | None = None
    pushed_count: int


def _dd_severity(raw: str | None) -> str:
    val = str(raw or "medium").strip().lower()
    if val in {"critical", "high", "medium", "low", "info"}:
        return val
    if val in {"informational"}:
        return "info"
    return "medium"


class DefectDojoAdapter:
    """HTTP v2 client for pushing SARIF reports to DefectDojo and pulling normalized findings."""

    def __init__(
        self,
        config: DefectDojoAdapterConfig,
        *,
        transport: httpx.BaseTransport | None = None,
        environ: Mapping[str, str] | None = None,
        timeout: float = 20.0,
    ) -> None:
        self._cfg = config
        self._transport = transport
        self._environ = environ
        self._timeout = timeout

    def _headers(self) -> dict[str, str]:
        token = read_env_secret(self._cfg.token_env, environ=self._environ)
        return {
            "Authorization": f"Token {token}",
            "Accept": "application/json",
        }

    def _client(self) -> httpx.Client:
        return httpx.Client(
            base_url=self._cfg.base_url,
            headers=self._headers(),
            transport=self._transport,
            timeout=self._timeout,
        )

    def push_threats(
        self,
        *,
        engagement_id: int | None = None,
        threats: Sequence[ThreatExportItem],
    ) -> DefectDojoPushResult:
        """Upload redacted threat register as a SARIF scan import into DefectDojo."""
        eng = engagement_id if engagement_id is not None else self._cfg.engagement_id
        sarif_bytes = threats_to_sarif_bytes(tool_name="threat-model-platform", threats=threats)
        with self._client() as client:
            resp = send_adapter_request(
                client=client,
                method="POST",
                path="/api/v2/import-scan/",
                adapter_name="DefectDojo",
                data={
                    "scan_type": "SARIF",
                    "engagement": str(eng),
                    "active": "true",
                    "verified": "false",
                },
                files={"file": ("threats.sarif.json", sarif_bytes, "application/json")},
            )
            payload = dict(resp.json())
        raw_tid = payload.get("test")
        return DefectDojoPushResult(
            engagement_id=eng,
            test_id=int(raw_tid) if isinstance(raw_tid, int) else None,
            pushed_count=len(threats),
        )

    def pull_findings(
        self,
        *,
        engagement_id: int | None = None,
        active_only: bool = True,
        limit: int = 100,
    ) -> list[NormalizedExternalFinding]:
        """Pull DefectDojo findings and normalize CWE/CVE/location/severity cleanly."""
        eng = engagement_id if engagement_id is not None else self._cfg.engagement_id
        results: list[NormalizedExternalFinding] = []
        next_path: str | None = "/api/v2/findings/"
        params: dict[str, Any] | None = {
            "test__engagement": eng,
            "active": "true" if active_only else "false",
            "limit": max(1, min(limit, 500)),
        }

        with self._client() as client:
            while next_path:
                resp = send_adapter_request(
                    client=client,
                    method="GET",
                    path=next_path,
                    adapter_name="DefectDojo",
                    params=params,
                )
                params = None
                body = dict(resp.json())
                for item in body.get("results") or ():
                    if not isinstance(item, dict):
                        continue
                    cwe_list: list[str] = []
                    raw_cwe = item.get("cwe")
                    if raw_cwe is not None and str(raw_cwe).strip():
                        cwe_s = str(raw_cwe).strip().upper()
                        cwe_list.append(cwe_s if cwe_s.startswith("CWE-") else f"CWE-{cwe_s}")

                    cves: list[str] = []
                    raw_cve = item.get("cve")
                    if raw_cve:
                        cves.extend(m.upper() for m in _CVE_RE.findall(str(raw_cve)))
                    for extra in item.get("vulnerability_ids") or ():
                        if isinstance(extra, dict) and extra.get("vulnerability_id"):
                            val = str(extra["vulnerability_id"]).upper()
                            if val.startswith("CVE-") and val not in cves:
                                cves.append(val)

                    results.append(
                        NormalizedExternalFinding(
                            tool="defectdojo",
                            rule_id=str(
                                item.get("rule_id")
                                or (cves[0] if cves else None)
                                or (cwe_list[0] if cwe_list else None)
                                or f"DD-{item.get('id', 'unknown')}"
                            ),
                            cwe=cwe_list,
                            cve_ids=cves,
                            title=redact_text(str(item.get("title") or "DefectDojo finding")),
                            description=redact_text(str(item.get("description") or "")),
                            severity=_dd_severity(item.get("severity")),
                            file=str(item.get("file_path")) if item.get("file_path") else None,
                            line=int(item["line"]) if isinstance(item.get("line"), int) else None,
                            url=str(item.get("url")) if item.get("url") else None,
                            external_id=str(item.get("id")) if item.get("id") is not None else None,
                        )
                    )
                raw_next = body.get("next")
                next_path = (
                    str(raw_next) if isinstance(raw_next, str) and raw_next.strip() else None
                )

        return results
