"""HTTP-only API client and credential store for the `tmp` CLI (FR-I-1).

Strictly uses HTTP/JSON (`httpx`, `PyYAML`, stdlib) with zero imports from server internals.
Requirements: FR-I-1, NFR-12.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

_TERMINAL_RUN_STATES = {"completed", "failed", "cancelled", "budget_exceeded"}
_STOP_WAIT_RUN_STATES = _TERMINAL_RUN_STATES | {"awaiting_gate"}


class CliError(RuntimeError):
    """Structured error raised by CLI API operations without dumping stack traces or tokens."""


@dataclass(frozen=True)
class CliCredentials:
    """Persisted server URL and Bearer API token for CLI automation."""

    server_url: str
    token: str


def default_config_path() -> Path:
    """Resolve CLI credentials file path from env or user config directory."""
    env_path = os.environ.get("TMP_CLI_CONFIG", "").strip()
    if env_path:
        return Path(env_path)
    return Path.home() / ".config" / "tmp-cli" / "credentials.json"


def save_credentials(creds: CliCredentials, config_path: Path | None = None) -> Path:
    """Persist server URL and token safely to disk (owner read/write permissions)."""
    target = config_path or default_config_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {"server_url": creds.server_url.rstrip("/"), "token": creds.token}
    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass
    return target


def load_credentials(
    *,
    server: str | None = None,
    token: str | None = None,
    config_path: Path | None = None,
) -> CliCredentials:
    """Load credentials from explicit flags/env first, falling back to credentials JSON."""
    srv = (server or os.environ.get("TMP_SERVER", "")).strip()
    tok = (token or os.environ.get("TMP_TOKEN", "")).strip()
    target = config_path or default_config_path()
    if (not srv or not tok) and target.is_file():
        raw = json.loads(target.read_text(encoding="utf-8"))
        srv = srv or str(raw.get("server_url", "")).strip()
        tok = tok or str(raw.get("token", "")).strip()

    if not srv or not tok:
        raise CliError("Not logged in. Run `tmp login --server URL --token TOKEN` first.")
    return CliCredentials(server_url=srv.rstrip("/"), token=tok)


def _raise_for_http_error(resp: httpx.Response) -> None:
    if resp.status_code < 400:
        return
    try:
        err_body = resp.json()
        detail = err_body.get("error", err_body)
    except Exception:
        detail = resp.text[:300]
    raise CliError(f"HTTP {resp.status_code}: {detail}")


class CliApiClient:
    """Pure HTTP client speaking exclusively to `/api/v1/*` server endpoints."""

    def __init__(
        self,
        creds: CliCredentials,
        *,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 30.0,
    ) -> None:
        self._creds = creds
        self._client = httpx.Client(
            base_url=creds.server_url,
            headers={"Authorization": f"Bearer {creds.token}"},
            transport=transport,
            timeout=timeout,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> CliApiClient:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()

    def verify_login(self) -> dict[str, Any]:
        resp = self._client.get("/api/v1/me")
        _raise_for_http_error(resp)
        return dict(resp.json())

    def create_project(self, manifest: dict[str, Any]) -> dict[str, Any]:
        resp = self._client.post("/api/v1/projects", json=manifest)
        _raise_for_http_error(resp)
        return dict(resp.json())

    def add_repo_input(
        self,
        *,
        project_id: str,
        url: str,
        ref: str | None = None,
        approach: str = "code",
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"url": url, "approach": approach}
        if ref:
            body["ref"] = ref
        resp = self._client.post(f"/api/v1/projects/{project_id}/inputs", json=body)
        _raise_for_http_error(resp)
        return dict(resp.json())

    def add_file_input(
        self,
        *,
        project_id: str,
        kind: str,
        file_path: Path,
        approach: str | None = None,
    ) -> dict[str, Any]:
        if not file_path.is_file():
            raise CliError(f"Input file not found: {file_path}")
        form_data: dict[str, str] = {"kind": kind}
        if approach:
            form_data["approach"] = approach
        with file_path.open("rb") as fh:
            resp = self._client.post(
                f"/api/v1/projects/{project_id}/inputs",
                data=form_data,
                files={"file": (file_path.name, fh, "application/octet-stream")},
            )
        _raise_for_http_error(resp)
        return dict(resp.json())

    def start_run(
        self,
        *,
        project_id: str,
        approach: str | None = None,
        baseline_version_id: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {}
        if approach:
            body["approach"] = approach
        if baseline_version_id:
            body["baseline_version_id"] = baseline_version_id
        resp = self._client.post(f"/api/v1/projects/{project_id}/runs", json=body)
        _raise_for_http_error(resp)
        return dict(resp.json())

    def get_diff(
        self,
        *,
        base_version_id: str,
        head_version_id: str,
    ) -> dict[str, Any]:
        resp = self._client.get(f"/api/v1/versions/{base_version_id}/diff/{head_version_id}")
        _raise_for_http_error(resp)
        return dict(resp.json())

    def get_run(self, *, run_id: str) -> dict[str, Any]:
        resp = self._client.get(f"/api/v1/runs/{run_id}")
        _raise_for_http_error(resp)
        return dict(resp.json())

    def wait_for_run(
        self,
        *,
        run_id: str,
        poll_interval: float = 0.5,
        timeout: float = 120.0,
    ) -> dict[str, Any]:
        deadline = time.monotonic() + max(0.1, timeout)
        while True:
            run = self.get_run(run_id=run_id)
            if str(run.get("status", "")).lower() in _STOP_WAIT_RUN_STATES:
                return run
            if time.monotonic() >= deadline:
                raise CliError(f"Timed out waiting for run {run_id}")
            time.sleep(max(0.01, poll_interval))

    def create_export(self, *, version_id: str, fmt: str) -> dict[str, Any]:
        resp = self._client.post(
            f"/api/v1/versions/{version_id}/exports",
            json={"format": fmt},
        )
        _raise_for_http_error(resp)
        return dict(resp.json())

    def wait_and_download_export(
        self,
        *,
        export_id: str,
        out_path: Path,
        poll_interval: float = 0.2,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        deadline = time.monotonic() + max(0.1, timeout)
        while True:
            st_resp = self._client.get(f"/api/v1/exports/{export_id}")
            _raise_for_http_error(st_resp)
            status_doc = dict(st_resp.json())
            st_val = str(status_doc.get("status", "")).lower()
            if st_val == "completed":
                break
            if st_val == "failed":
                raise CliError(f"Export job {export_id} failed")
            if time.monotonic() >= deadline:
                raise CliError(f"Timed out waiting for export {export_id}")
            time.sleep(max(0.01, poll_interval))

        dl_resp = self._client.get(f"/api/v1/exports/{export_id}/download")
        _raise_for_http_error(dl_resp)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(dl_resp.content)
        status_doc["saved_to"] = str(out_path)
        return status_doc

    def import_vuln_findings(
        self,
        *,
        file_paths: list[Path],
        snapshot_id: str | None = None,
        tool: str | None = None,
        fmt: str | None = None,
    ) -> dict[str, Any]:
        """Upload one or more scanner/SBOM finding files to `/api/v1/vuln/imports` (`FR-I-4`)."""
        if not file_paths:
            raise CliError("Provide at least one finding file to import")
        files_payload: list[tuple[str, tuple[str, bytes, str]]] = []
        for path in file_paths:
            if not path.is_file():
                raise CliError(f"Finding file not found: {path}")
            files_payload.append(
                ("files", (path.name, path.read_bytes(), "application/octet-stream"))
            )
        form_data: dict[str, str] = {}
        if snapshot_id:
            form_data["snapshot_id"] = snapshot_id
        if tool:
            form_data["tool"] = tool
        if fmt:
            form_data["format"] = fmt
        resp = self._client.post("/api/v1/vuln/imports", data=form_data, files=files_payload)
        _raise_for_http_error(resp)
        return dict(resp.json())
