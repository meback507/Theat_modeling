"""Optional Jira adapter supporting threat push and two-way status sync (FR-O-7).

Uses Jira REST API v3 over httpx with env-var credentials and optional mock transport.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping, Sequence
from typing import Any

import httpx
from pydantic import BaseModel, Field, field_validator

from tmp.adapters.http_base import (
    ThreatExportItem,
    read_env_secret,
    redact_text,
    send_adapter_request,
    validate_env_ref,
    validate_http_url,
)

DEFAULT_THREAT_TO_JIRA_STATUS: dict[str, str] = {
    "proposed": "To Do",
    "needs_info": "To Do",
    "accepted": "In Progress",
    "verified": "In Progress",
    "mitigated": "Done",
    "risk_accepted": "Risk Accepted",
    "rejected": "Won't Do",
}

DEFAULT_JIRA_TO_THREAT_STATUS: dict[str, str] = {
    "to do": "proposed",
    "open": "proposed",
    "backlog": "proposed",
    "in progress": "accepted",
    "in review": "accepted",
    "accepted": "accepted",
    "verified": "verified",
    "done": "mitigated",
    "closed": "mitigated",
    "resolved": "mitigated",
    "mitigated": "mitigated",
    "risk accepted": "risk_accepted",
    "deferred": "risk_accepted",
    "won't do": "rejected",
    "wont do": "rejected",
    "rejected": "rejected",
    "false positive": "rejected",
}


class JiraAdapterConfig(BaseModel):
    """Typed Jira integration settings holding env-var credential references only."""

    enabled: bool = True
    base_url: str
    project_key: str = Field(min_length=1, max_length=64)
    email_env: str = Field(min_length=2, max_length=128)
    token_env: str = Field(min_length=2, max_length=128)
    issue_type: str = "Task"

    @field_validator("base_url")
    @classmethod
    def _check_url(cls, value: str) -> str:
        return str(validate_http_url(value, "jira.base_url", required=True))

    @field_validator("email_env", "token_env")
    @classmethod
    def _check_envs(cls, value: str) -> str:
        return str(validate_env_ref(value, "jira.credential_env", required=True))


class JiraCreatedIssue(BaseModel):
    threat_id: str
    threat_key: str
    issue_key: str
    issue_id: str | None = None


class JiraTransitionAction(BaseModel):
    threat_id: str
    issue_key: str
    target_jira_status: str


class JiraPullStateUpdate(BaseModel):
    threat_id: str
    threat_key: str
    issue_key: str
    from_state: str
    to_state: str
    jira_status: str


class JiraTwoWaySyncResult(BaseModel):
    created: list[JiraCreatedIssue] = Field(default_factory=list)
    pushed_transitions: list[JiraTransitionAction] = Field(default_factory=list)
    pull_updates: list[JiraPullStateUpdate] = Field(default_factory=list)
    unchanged_count: int = 0


class JiraAdapter:
    """Stateless HTTP client for Jira issue creation and two-way status reconciliation."""

    def __init__(
        self,
        config: JiraAdapterConfig,
        *,
        transport: httpx.BaseTransport | None = None,
        environ: Mapping[str, str] | None = None,
        timeout: float = 15.0,
    ) -> None:
        self._cfg = config
        self._transport = transport
        self._environ = environ
        self._timeout = timeout

    def _headers(self) -> dict[str, str]:
        email = read_env_secret(self._cfg.email_env, environ=self._environ)
        token = read_env_secret(self._cfg.token_env, environ=self._environ)
        basic = base64.b64encode(f"{email}:{token}".encode()).decode("ascii")
        return {
            "Authorization": f"Basic {basic}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    def _client(self) -> httpx.Client:
        return httpx.Client(
            base_url=self._cfg.base_url,
            headers=self._headers(),
            transport=self._transport,
            timeout=self._timeout,
        )

    def push_threat(self, threat: ThreatExportItem) -> JiraCreatedIssue:
        """Create a Jira issue from a redacted threat summary (never exports raw source code)."""
        ev_text = ", ".join(threat.evidence_refs[:5]) or "none"
        summary = f"[{(threat.risk_level or 'medium').upper()}] {redact_text(threat.title)}"[:250]
        body_text = (
            f"Threat Key: {threat.threat_key}\n"
            f"Weakness: {threat.weakness_class or 'unclassified'}\n"
            f"State: {threat.state}\n"
            f"Evidence Refs: {ev_text}\n\n"
            f"Scenario:\n{redact_text(threat.scenario)[:1500]}"
        )
        payload: dict[str, Any] = {
            "fields": {
                "project": {"key": self._cfg.project_key},
                "summary": summary,
                "issuetype": {"name": self._cfg.issue_type},
                "labels": ["threat-model-platform", threat.threat_key],
                "description": {
                    "type": "doc",
                    "version": 1,
                    "content": [
                        {
                            "type": "paragraph",
                            "content": [{"type": "text", "text": body_text}],
                        }
                    ],
                },
            }
        }
        with self._client() as client:
            resp = send_adapter_request(
                client=client,
                method="POST",
                path="/rest/api/3/issue",
                adapter_name="Jira",
                json=payload,
            )
            data = dict(resp.json())
        return JiraCreatedIssue(
            threat_id=threat.id,
            threat_key=threat.threat_key,
            issue_key=str(data["key"]),
            issue_id=str(data.get("id")) if data.get("id") is not None else None,
        )

    def _transition_issue(
        self, client: httpx.Client, *, issue_key: str, target_jira_status: str
    ) -> bool:
        resp = send_adapter_request(
            client=client,
            method="GET",
            path=f"/rest/api/3/issue/{issue_key}/transitions",
            adapter_name="Jira",
        )
        transitions = list(resp.json().get("transitions") or [])
        match = next(
            (
                tr
                for tr in transitions
                if str(tr.get("name", "")).strip().lower() == target_jira_status.strip().lower()
            ),
            None,
        )
        if match is None:
            return False
        send_adapter_request(
            client=client,
            method="POST",
            path=f"/rest/api/3/issue/{issue_key}/transitions",
            adapter_name="Jira",
            json={"transition": {"id": str(match["id"])}},
        )
        return True

    def reconcile_two_way(
        self,
        threats: Sequence[ThreatExportItem],
        *,
        linked_keys: Mapping[str, str],
        local_updated_ids: set[str] | None = None,
        push_missing: bool = True,
    ) -> JiraTwoWaySyncResult:
        """Synchronize linked threats two-way with Jira and optionally push unlinked ones."""
        updated_set = local_updated_ids or set()
        created: list[JiraCreatedIssue] = []
        pushed: list[JiraTransitionAction] = []
        pulls: list[JiraPullStateUpdate] = []
        unchanged = 0

        with self._client() as client:
            for threat in threats:
                issue_key = linked_keys.get(threat.id)
                if not issue_key:
                    if push_missing:
                        created.append(self.push_threat(threat))
                    continue

                if threat.id in updated_set:
                    target_status = DEFAULT_THREAT_TO_JIRA_STATUS.get(threat.state.lower(), "To Do")
                    if self._transition_issue(
                        client, issue_key=issue_key, target_jira_status=target_status
                    ):
                        pushed.append(
                            JiraTransitionAction(
                                threat_id=threat.id,
                                issue_key=issue_key,
                                target_jira_status=target_status,
                            )
                        )
                    else:
                        unchanged += 1
                    continue

                resp = send_adapter_request(
                    client=client,
                    method="GET",
                    path=f"/rest/api/3/issue/{issue_key}",
                    adapter_name="Jira",
                )
                fields = dict(resp.json().get("fields") or {})
                status_obj = dict(fields.get("status") or {})
                jira_status = str(status_obj.get("name") or "").strip()
                mapped_state = DEFAULT_JIRA_TO_THREAT_STATUS.get(jira_status.lower())
                if mapped_state and mapped_state != threat.state.lower():
                    pulls.append(
                        JiraPullStateUpdate(
                            threat_id=threat.id,
                            threat_key=threat.threat_key,
                            issue_key=issue_key,
                            from_state=threat.state,
                            to_state=mapped_state,
                            jira_status=jira_status,
                        )
                    )
                else:
                    unchanged += 1

        return JiraTwoWaySyncResult(
            created=created,
            pushed_transitions=pushed,
            pull_updates=pulls,
            unchanged_count=unchanged,
        )
