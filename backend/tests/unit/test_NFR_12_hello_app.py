"""Step 0 acceptance tests for hello-world FastAPI app, config, logging, CLI, and worker.

Requirements: NFR-12.
"""

from __future__ import annotations

import logging
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tmp.api.app import create_app
from tmp.cli.main import main as cli_main
from tmp.core.common.config import load_settings
from tmp.core.common.logging import JsonFormatter, configure_logging
from tmp.workers.celery_app import ping


def test_NFR_12_defaults_config_loads() -> None:
    """NFR-12: Default configuration loads from config/defaults.yaml without hardcoded secrets."""
    load_settings.cache_clear()
    settings = load_settings()
    assert settings.app_name
    assert settings.environment in {"development", "test", "production"}


def test_NFR_12_config_env_overrides_and_validation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """NFR-12: Environment variables override defaults and invalid YAML is rejected."""
    monkeypatch.setenv("TMP_ENV", "test")
    monkeypatch.setenv("TMP_RETENTION_DAYS", "30")
    load_settings.cache_clear()
    settings = load_settings()
    assert settings.environment == "test"
    assert settings.retention_days == 30

    bad_cfg = tmp_path / "bad.yaml"
    bad_cfg.write_text("- not-a-mapping\n", encoding="utf-8")
    load_settings.cache_clear()
    with pytest.raises(ValueError, match="mapping"):
        load_settings(bad_cfg)
    load_settings.cache_clear()


def test_NFR_12_json_logging_formatter() -> None:
    """NFR-12: Structured JSON formatter includes correlation fields."""
    configure_logging()
    formatter = JsonFormatter()
    record = logging.LogRecord(
        name="tmp.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="hello",
        args=(),
        exc_info=None,
    )
    record.run_id = "run-1"
    record.project_id = "proj-1"
    record.tenant_id = "tenant-1"
    output = formatter.format(record)
    assert '"run_id": "run-1"' in output
    assert '"tenant_id": "tenant-1"' in output


def test_NFR_12_hello_app_health_endpoint() -> None:
    """NFR-12: Minimal FastAPI app responds 200 OK on /api/v1/health."""
    app = create_app()
    client = TestClient(app)
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_NFR_12_cli_and_worker_skeleton() -> None:
    """NFR-12: Minimal CLI and Celery worker task execute cleanly."""
    assert cli_main([]) == 0
    assert ping() == "pong"
