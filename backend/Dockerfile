FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp

WORKDIR /app

RUN apt-get update && \
    apt-get install -y --no-install-recommends git openssh-client && \
    rm -rf /var/lib/apt/lists/*

COPY pyproject.toml alembic.ini alembic_vuln.ini ./
COPY alembic ./alembic
COPY config ./config
COPY kb ./kb
COPY prompts ./prompts
COPY rules ./rules
COPY src ./src

RUN pip install --no-cache-dir --upgrade pip setuptools && \
    pip install --no-cache-dir --no-build-isolation -e . && \
    mkdir -p /data/artifacts && \
    useradd --create-home --uid 10001 appuser && \
    chown -R 10001:10001 /app /data/artifacts

USER appuser

EXPOSE 8000
CMD ["uvicorn", "tmp.api.app:app", "--host", "0.0.0.0", "--port", "8000"]

