"""Celery worker configuration with reliable ack, timeouts, and retry defaults.

Requirements: NFR-6, NFR-12.
"""

from __future__ import annotations

from celery import Celery

from tmp.core.common.config import load_settings


def create_celery_app() -> Celery:
    """Create the Celery application configured from defaults/env (NFR-6)."""
    settings = load_settings()
    broker = settings.redis_url or "memory://"
    backend = settings.redis_url or "cache+memory://"
    app = Celery("tmp_workers", broker=broker, backend=backend)
    app.conf.task_default_queue = "default"
    app.conf.task_acks_late = True
    app.conf.task_reject_on_worker_lost = True
    app.conf.worker_prefetch_multiplier = 1
    app.conf.task_soft_time_limit = settings.workers.stage_soft_time_limit_seconds
    app.conf.task_time_limit = settings.workers.stage_time_limit_seconds
    app.conf.task_serializer = "json"
    app.conf.result_serializer = "json"
    app.conf.accept_content = ["json"]
    app.conf.imports = ("tmp.workers.tasks",)
    return app


celery_app = create_celery_app()


@celery_app.task(name="tmp.workers.ping")
def ping() -> str:
    """Hello-world worker task."""
    return "pong"
