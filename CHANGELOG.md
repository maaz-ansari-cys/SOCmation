# Changelog

All notable changes are recorded here. The project has not been released yet.

## [Unreleased]

Development milestones:

- **M0** Environment, configuration, secret redaction, model registry with SHA-256 and scikit-learn version
  checks, feature adapter.
- **M1** CSV ingestion, Wazuh alert normalization with unchanged raw records, SQLite schema and migrations.
- **M2** Inference with three models, vocabulary coverage and out-of-distribution handling, explainable
  prioritization.
- **M3** Duplicate suppression, correlation groups, asset enrichment.
- **M4** Users and roles, automatic case creation, case lifecycle, hash-chained audit trail.
- **M5** Evidence, tasks, approval-gated playbooks, notifications.
- **M6** Read-only Wazuh Indexer connector, optional Server API inventory, offline JSON/JSONL import, worker,
  Docker deployment.
- **M7** Analyst Workbench (Streamlit).

### Release preparation

- MIT licence (copyright Maaz Ansari); attribution footer and Platform > About entry in the web UI.
- The trained models ship with the release; the dataset, notebook, results and development records do not.
- Sign-in is held on the server only (the JavaScript session cookie was removed); "Log in" is a native button.
- Secrets are redacted in web-process logs, including Streamlit's own.
- Compose: `SOCMATION_IMAGE` (default `socmation:local`) for source builds or GHCR images; the default
  configuration is the shipped `config/socmation.yaml`; `migrate` no longer receives secrets.
- `config/socmation.example.yaml` with a placeholder Wazuh profile; README installation for Windows, Linux, macOS.
- GitHub Actions: `ci.yml` (tests, image build and content checks) and `release.yml` (versioned GHCR image on
  `v*.*.*` tags).

### Repository hygiene (release preparation)

- Lab-only documentation moved to `docs/lab/` and the Windows SSH tunnel helper to `scripts/lab/`; personal
  addresses, paths and fingerprints replaced with placeholders.
- Ignore rules extended for secrets, certificates, SQLite journals, backups, runtime data, logs and datasets.
- Draft `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, this changelog and `docs/provenance-review.md` added.
