# Threat Modeling Platform (`tmp`)

A standalone, evidence-backed threat modeling platform covering application threat models (from codebases or architecture artifacts), IT estate attack paths (Phase 4), and contextual vulnerability prioritization (Phase 2b).

## Specifications & Governance

- Build specification package: [docs/spec/README.md](docs/spec/README.md)
- Non-negotiable engineering rules: [AGENTS.md](AGENTS.md)
- Architectural decisions log: [DECISIONS.md](DECISIONS.md)
- Build progress tracker: [PROGRESS.md](PROGRESS.md)
- Third-party dependencies & licenses: [THIRD_PARTY.md](THIRD_PARTY.md)

## Quick Start (Step 0 Scaffold)

### Run all CI checks
- POSIX / Git Bash: `bash ci/all`
- Cross-platform Python runner: `python ci/run.py all`

### Local containers
```bash
docker compose -f deploy/docker-compose.yml up --build
```

