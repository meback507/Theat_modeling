# CI Integration Snippets (`FR-I-2`, `FR-I-3`, `FR-I-5`)

The `tmp` CLI talks solely over HTTPS/JSON (`TMP_SERVER` + `TMP_TOKEN`) using an API token issued for a `ci_client` service account (`FR-A-4`, `FR-I-3`, `FR-I-5`).

## Exit codes
- `0` — Command succeeded and diff gate found zero new/reopened unmitigated threats at or above `--fail-on`.
- `1` — Configuration, authentication, network, or HTTP API error.
- `2` — CI diff gate blocked by one or more new or reopened unmitigated threats at or above `--fail-on`.

## Required CI Secrets / Variables
- `TMP_SERVER`: Base URL of your Threat Modeling Platform instance (e.g. `https://threatmodel.internal`).
- `TMP_TOKEN`: Scoped Bearer API token belonging to a `ci_client` user.
- `TMP_PROJECT_ID`: Target project UUID.
- `TMP_BASELINE_VERSION_ID`: Confirmed baseline model version UUID (for PR gating).
- `TMP_HEAD_VERSION_ID`: Newly analyzed model version UUID.

## Included Templates
- [github-actions.yml](github-actions.yml)
- [gitlab-ci.yml](gitlab-ci.yml)
- [Jenkinsfile](Jenkinsfile)
