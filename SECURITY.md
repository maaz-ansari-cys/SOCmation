# Security policy

> **Draft.** The reporting contact and supported-version policy will be set before the first public release.

## Reporting a vulnerability

Please do **not** open a public issue for a security problem.

Reporting channel: **to be decided before publication** (for example a private security advisory on the
repository or a dedicated e-mail address).

Include the affected version or commit, the steps to reproduce, the impact you observed, and whether real Wazuh
data or credentials could be exposed. Never include real passwords, private keys or alert data in a report.

## Supported versions

No version has been released yet.

## Security model (as implemented)

- **Read-only Wazuh access.** The connector's HTTP client allows only a fixed list of read requests
  (`app/socmation/connectors/indexer.py`, `manager_api.py`); any other request is refused before it is sent.
- **TLS verification on by default.** `tls.verify: false` must be written explicitly, is logged as a warning and
  is refused by the in-app health check and the on-demand synchronization.
- **No passwords in configuration.** Profiles reference secrets by name; values come from `SOCMATION_<NAME>`
  environment variables and are redacted from logs.
- **Local accounts** with argon2 password hashes and three roles (L1 analyst, Lead, Admin); restricted actions
  require a Lead's approval and are never executed by SOCmation.
- **Hash-chained audit trail** for analyst and automated actions.
- **Model integrity.** Model files are checked against pinned SHA-256 values before they are loaded.
- **Loopback by default.** The web port is published on `127.0.0.1` only.

## Known limitations

- Environment-variable secrets are visible to anyone who can inspect the containers (`docker inspect`). File-based
  secrets are not supported yet.
- Sign-in lasts for the browser's Streamlit session and is held only on the server; nothing is stored in the
  browser, so a reload asks for the password again. There is no idle time-out yet. The web port has no TLS of its
  own: keep it on loopback, or put a TLS reverse proxy in front if remote access is needed.
- The database volume holds raw Wazuh alerts, uploads and the audit trail. Treat backups as sensitive data.
- Model files are Python pickles. Only load artifacts whose SHA-256 you trust.
