"""Optional SonarQube adapter pulling live issues into normalized findings (FR-X-15)."""

from __future__ import annotations

import base64
import re
from collections.abc import Mapping
from typing import Any

import httpx
from pydantic import BaseModel, Field, field_validator

from tmp.adapters.http_base import (
    NormalizedExternalFinding,
    read_env_secret,
    redact_text,
    send_adapter_request,
    validate_env_ref,
    validate_http_url,
)

_CWE_TOKEN_RE = re.compile(r"\bCWE-(\d+)\b", re.IGNORECASE)
_SONAR_SEVERITY_MAP: dict[str, str] = {
    "blocker": "critical",
    "critical": "high",
    "major": "medium",
    "minor": "low",
    "info": "info",
}


class SonarQubeAdapterConfig(BaseModel):
    """Typed SonarQube settings storing env-var token references only."""

    enabled: bool = True
    base_url: str
    project_key: str = Field(min_length=1, max_length=128)
    token_env: str = Field(min_length=2, max_length=128)
    organization: str | None = None

    @field_validator("base_url")
    @classmethod
    def _check_url(cls, value: str) -> str:
        return str(validate_http_url(value, "sonarqube.base_url", required=True))

    @field_validator("token_env")
    @classmethod
    def _check_env(cls, value: str) -> str:
        return str(validate_env_ref(value, "sonarqube.token_env", required=True))


def _extract_sonar_cwes(issue: dict[str, Any]) -> list[str]:
    cwes: list[str] = []
    for raw in issue.get("cwe") or ():
        s = str(raw).strip().upper()
        if not s:
            continue
        code = s if s.startswith("CWE-") else f"CWE-{s}"
        if code not in cwes:
            cwes.append(code)
    for txt in [*(issue.get("tags") or ()), issue.get("message") or ""]:
        for m in _CWE_TOKEN_RE.findall(str(txt)):
            code = f"CWE-{m}"
            if code not in cwes:
                cwes.append(code)
    return cwes


def _strip_project_prefix(component: str | None, project_key: str) -> str | None:
    if not component:
        return None
    prefix = f"{project_key}:"
    if component.startswith(prefix):
        return component[len(prefix) :]
    if ":" in component:
        return component.split(":", 1)[1]
    return component


class SonarQubeAdapter:
    """Stateless SonarQube REST client normalizing security issues for Vulnerability Context."""

    def __init__(
        self,
        config: SonarQubeAdapterConfig,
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
        basic = base64.b64encode(f"{token}:".encode()).decode("ascii")
        return {
            "Authorization": f"Basic {basic}",
            "Accept": "application/json",
        }

    def _client(self) -> httpx.Client:
        return httpx.Client(
            base_url=self._cfg.base_url,
            headers=self._headers(),
            transport=self._transport,
            timeout=self._timeout,
        )

    def pull_issues(
        self,
        *,
        types: str = "VULNERABILITY,SECURITY_HOTSPOT",
        page_size: int = 100,
    ) -> list[NormalizedExternalFinding]:
        """Fetch paginated SonarQube issues and convert them to normalized findings."""
        out: list[NormalizedExternalFinding] = []
        page = 1
        ps = max(1, min(page_size, 500))

        with self._client() as client:
            while True:
                params: dict[str, Any] = {
                    "componentKeys": self._cfg.project_key,
                    "types": types,
                    "resolved": "false",
                    "p": page,
                    "ps": ps,
                }
                if self._cfg.organization:
                    params["organization"] = self._cfg.organization

                resp = send_adapter_request(
                    client=client,
                    method="GET",
                    path="/api/issues/search",
                    adapter_name="SonarQube",
                    params=params,
                )
                body = dict(resp.json())
                issues = list(body.get("issues") or ())
                for iss in issues:
                    if not isinstance(iss, dict):
                        continue
                    raw_sev = str(iss.get("severity") or "MAJOR").strip().lower()
                    sev = _SONAR_SEVERITY_MAP.get(raw_sev, "medium")
                    comp = str(iss.get("component") or "") or None
                    text_range = iss.get("textRange")
                    line_val = iss.get("line")
                    if line_val is None and isinstance(text_range, dict):
                        line_val = text_range.get("startLine")

                    out.append(
                        NormalizedExternalFinding(
                            tool="sonarqube",
                            rule_id=str(iss.get("rule") or "sonarqube-issue"),
                            cwe=_extract_sonar_cwes(iss),
                            title=redact_text(str(iss.get("message") or "SonarQube issue")),
                            description=redact_text(str(iss.get("message") or "")),
                            severity=sev,
                            file=_strip_project_prefix(comp, self._cfg.project_key),
                            line=int(line_val) if isinstance(line_val, int) else None,
                            external_id=str(iss.get("key")) if iss.get("key") is not None else None,
                        )
                    )

                paging = dict(body.get("paging") or {})
                total = int(paging.get("total") or len(out))
                if not issues or len(out) >= total:
                    break
                page += 1

        return out
