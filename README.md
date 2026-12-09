# Threat Modeling Platform (`tmp`)

A standalone, evidence-backed threat modeling platform covering application threat models (from source repositories, ZIP uploads, IaC, or architecture diagrams), IT estate attack paths (Phase 4), and contextual vulnerability prioritization (Phase 2b). Every stored fact and threat tracks its source, evidence references, confidence score, and confirmation status, with deterministic parsing first and schema-validated LLM reasoning second.

---

## Quick Start (Docker Compose)

### Prerequisites
- Docker Desktop / Docker Engine with Compose v2 (`docker compose`)
- *(Optional for local dev/CI only)* Python 3.12+ and Node.js 22+

### 1. Create and configure `.env`

Copy `.env.example` to `.env` in the repository root and fill in your local values (`.env` is gitignored — never commit real secrets).

**PowerShell (Windows):**
```powershell
Copy-Item .env.example .env
```

**Bash (Linux / macOS / Git Bash):**
```bash
cp .env.example .env
```

Edit `.env` with the required settings and any optional integrations you use:

```dotenv
# Core database & security (required)
TMP_ENV=development
TMP_DB_USER=tmp_app
TMP_DB_PASSWORD=replace_with_strong_local_password
TMP_DB_NAME=threat_model_platform
TMP_SECRET_KEY=replace_with_64char_hex_secret   # e.g. python -c "import secrets; print(secrets.token_hex(32))"
TMP_COOKIE_SECURE=false                        # Keep false for local http://localhost:8080; set true behind HTTPS
TMP_FEATURE_VULN_CONTEXT=false

# Git repository ingestion (required if cloning remote Git repositories)
TMP_GIT_ALLOWLIST=github.com                   # Comma-separated allowlisted hosts (e.g. github.com,gitlab.com)
GIT_TOKEN=replace_with_read_only_pat           # Optional HTTPS PAT for private repos (referenced as GIT_TOKEN / env:GIT_TOKEN in UI)

# Optional LLM provider API keys (forwarded to api and worker-engine only; worker-ingest stays key-isolated)
GEMINI_API_KEY=replace_with_google_ai_studio_key
# OPENAI_API_KEY=replace_with_openai_key
# ANTHROPIC_API_KEY=replace_with_anthropic_key
# LLM_API_KEY=replace_with_custom_provider_key
```

> [!NOTE]
> Generate a strong 64-character hex `TMP_SECRET_KEY` on Windows or Linux with:
> `python -c "import secrets; print(secrets.token_hex(32))"`

### 2. Start the platform

From the repository root (the root [compose.yaml](compose.yaml) delegates to [deploy/docker-compose.yml](deploy/docker-compose.yml) under the `deploy` project name):

```bash
docker compose up --build -d --wait
```

*(Equivalently: `docker compose --env-file .env -f deploy/docker-compose.yml up --build -d --wait`.)*

Verify the stack is healthy:
- **Web UI:** [http://localhost:8080](http://localhost:8080) (`web` Caddy reverse proxy serving the frontend and forwarding `/api/*` to `api:8000`)
- **API Readiness:** [http://localhost:8080/api/v1/ready](http://localhost:8080/api/v1/ready) should return `{"status":"ready","checks":{"database":"ok"}}`

To pick up changes to `.env` later:
```bash
docker compose up -d --wait
```

> [!WARNING]
> Use `docker compose down` to stop containers while preserving PostgreSQL data and artifact volumes. Only run `docker compose down -v` when you want to wipe the database completely.

---

## Initial UI Configuration

### 3. Create the First Administrator Account

On a fresh database with zero user accounts:
1. Open [http://localhost:8080](http://localhost:8080).
2. The UI detects zero users and automatically displays **Create Administrator Account**.
3. Enter your display name, workspace name, email, and password to create the initial Admin user and sign in (`POST /api/v1/auth/bootstrap`, which locks permanently with `409 Conflict` once an account exists).

### 4. Configure an LLM Provider (Settings -> LLM)

By default, no LLM provider is enabled and runs execute in deterministic **rules-only mode** (`no_llm_provider_configured`). To enable LLM-assisted extraction, threat reasoning, verification, and executive summaries:

1. Navigate to **Settings -> LLM** in the web UI.
2. Add a provider using **only the environment variable name** of the key stored in `.env` (never paste a raw API key into UI fields; names must match `^[A-Z][A-Z0-9_]{1,127}$`):
   - **Example (Google Gemini / AI Studio):**
     - **Provider name:** `primary`
     - **Provider kind:** `Gemini`
     - **API base URL:** leave blank (or cloud default)
     - **API key env var name:** `GEMINI_API_KEY` (matching `.env`)
   - Click **Add provider** to stage it.
3. Under **Models per job class**, replace the `configured-in-settings` placeholders for `extraction`, `reasoning`, `vision`, and `reporting` with a valid model ID (for example `gemini-2.5-flash`).
4. Click **Save LLM settings**, then click **Test connection** to confirm live schema-validated responses before starting a run.

> [!TIP]
> You can check **Force rules-only mode** in **Settings -> LLM** at any time to disable external model calls while preserving your saved provider configuration.

### 5. Connect Repositories & Run Analysis

1. Go to **Projects -> New Project** (or **Project -> Inputs**).
2. Ensure the repository host (e.g. `github.com`) is listed in `TMP_GIT_ALLOWLIST` inside `.env`.
3. Under **Connect Git repository**:
   - **Repository URL:** `https://github.com/<owner>/<repo>`
   - **Branch or tag ref:** leave blank to clone the repository's default branch (`HEAD`, works for `main`, `dev`, `master`, etc.) or enter a specific branch/tag name.
   - **Token reference (optional):** for private repositories, enter the env var name configured in `.env` (`GIT_TOKEN` or `env:GIT_TOKEN`).
4. Attach any supplementary inputs (ZIP archive, OpenAPI/GraphQL specs, IaC manifests, architecture diagrams), then click **Start Analysis**.
5. Review extracted system facts at the **Confirmation Gate** before threat generation and export.

---

## Configuration Reference

Runtime settings load defaults from [backend/config/defaults.yaml](backend/config/defaults.yaml), apply environment variable overrides in [backend/src/tmp/core/common/config.py](backend/src/tmp/core/common/config.py), and merge per-tenant UI settings saved in PostgreSQL (`Settings -> LLM / Frameworks / Risk / Retention`).

| Environment Variable | Default / Template | Purpose |
| --- | --- | --- |
| `TMP_ENV` | `development` | Environment mode (`development` or `production`) |
| `TMP_DB_USER` | `tmp_app` | PostgreSQL application role (used in Compose `TMP_DATABASE_URL`) |
| `TMP_DB_PASSWORD` | *(required in `.env`)* | PostgreSQL password |
| `TMP_DB_NAME` | `threat_model_platform` | PostgreSQL database name |
| `TMP_DATABASE_URL` | *(set in Compose)* | SQLAlchemy connection string (for non-Compose host runs) |
| `TMP_REDIS_URL` | `redis://redis:6379/0` | Celery broker/result backend URL |
| `TMP_ARTIFACT_URI` | `file:///data/artifacts` | Content-addressed blob & workspace store URI |
| `TMP_SECRET_KEY` | *(required in `.env`)* | Master secret for sessions & per-tenant DEK wrapping (supports `TMP_SECRET_KEY_FILE`) |
| `TMP_COOKIE_SECURE` | `false` in `.env.example` (`true` in YAML) | Secure cookie flag (`false` for `http://localhost:8080`, `true` for HTTPS) |
| `TMP_FEATURE_VULN_CONTEXT` | `false` | Enables Phase 2b Vulnerability Context module |
| `TMP_GIT_ALLOWLIST` | `[]` (fail-closed) | Comma-separated allowlisted Git hosts (`github.com,gitlab.com`) |
| `TMP_WORKSPACE_ROOT` | `/data/artifacts/workspaces` *(in Compose workers)* | Shared directory for acquired workspaces |
| `TMP_RETENTION_DAYS` | `90` | Default artifact/run retention days |
| `TMP_LOGIN_RATE_LIMIT` | *(from `defaults.yaml`)* | Max login attempts per rate-limit window |
| `GEMINI_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `LLM_API_KEY` | *(optional)* | API keys forwarded into `api` and `worker-engine` containers |
| `GIT_TOKEN`, `GITHUB_TOKEN` | *(optional)* | HTTPS clone PATs forwarded into `worker-engine` and `worker-ingest` |

---

## Local Development & Verification

### Host Setup (without running everything in Docker)
- **Backend:** create `backend/.venv`, install `backend` (`pip install -e ".[dev]"`), start Postgres & Redis.
- **Frontend:** `cd frontend && npm ci`.

### CI & Quality Checks
Run the cross-platform CI suite from the repository root:

```bash
python ci/run.py lint        # ruff check, ruff format --check, bandit, eslint
python ci/run.py typecheck   # mypy --strict on core + tsc -b --noEmit
python ci/run.py boundaries  # import-linter architecture contracts
python ci/run.py eval-smoke  # deterministic evaluation harness smoke check
python ci/run.py test        # pytest coverage (>=80%) + Vitest + Vite build + Playwright list
python ci/run.py all         # runs all of the above
```

---

## Troubleshooting

- **`validation_failed: git_allowlist must be configured before fetching repositories`**
  Set `TMP_GIT_ALLOWLIST=github.com` (or your Git host) in `.env` and run `docker compose up -d --wait`.
- **`Git repository clone failed: fatal: Remote branch main not found in upstream origin`**
  Your repository uses another default branch (such as `dev` or `master`). Remove the old repo input under **Inputs**, re-add it with **Branch or tag ref** set to the exact branch (or blank for `HEAD`), and start a **new** run.
- **`Request validation failed ... api_key_env must match ^[A-Z][A-Z0-9_]{1,127}$`**
  Enter only the environment variable **name** (e.g. `GEMINI_API_KEY`) in **Settings -> LLM**, not the secret key itself. Put the actual key in `.env`.
- **`Configure a model name under LLM Settings job classes before testing`**
  Replace `configured-in-settings` on all four job classes (`extraction`, `reasoning`, `vision`, `reporting`) with a real model ID and click **Save LLM settings** before clicking **Test connection**.
- **Low-memory Docker rebuilds on Windows:** Build backend images one at a time cleanly:
  ```powershell
  foreach ($svc in @("api", "worker-engine", "migrate", "worker-ingest", "web")) {
    docker compose build $svc
  }
  docker compose up -d --wait
  ```

---

## Governance & Specifications

- Build specification package: [docs/spec/README.md](docs/spec/README.md)
- Non-negotiable engineering rules: [AGENTS.md](AGENTS.md)
- Architectural decisions log: [DECISIONS.md](DECISIONS.md)
- Changelog: [CHANGELOG.md](CHANGELOG.md)
- Build progress tracker: [PROGRESS.md](PROGRESS.md)
- CI pipeline templates: [docs/ci/README.md](docs/ci/README.md)
- Security & self-threat models: [docs/security/self-threat-model-phase5.md](docs/security/self-threat-model-phase5.md)
- Third-party dependencies & licenses: [THIRD_PARTY.md](THIRD_PARTY.md)
