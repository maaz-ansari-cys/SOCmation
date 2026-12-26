# Connecting SOCmation to Wazuh (M6)

SOCmation reads alerts from the Wazuh Indexer (OpenSearch API) with a read-only account. The Wazuh Server
(Manager) API is optional and only supplies the agent inventory. Nothing in SOCmation depends on a particular
IP address, hostname, VMware network mode, host OS or Wazuh installation method: an endpoint is just a
profile in `config/socmation.yaml`.

## 1. Profile

```yaml
connectors:
  - id: lab                          # stable id: the checkpoint belongs to it
    name: Lab Wazuh
    enabled: true
    poll_interval_seconds: 60
    backoff_initial_seconds: 10      # doubles per consecutive failure ...
    backoff_max_seconds: 900         # ... up to this
    indexer:
      url: https://<address>:<port>  # https only; no path, no credentials in the URL
      username: socmation_reader
      password_secret: WAZUH_INDEXER_PASSWORD   # read from env SOCMATION_WAZUH_INDEXER_PASSWORD
      index_pattern: wazuh-alerts-*  # must start with wazuh-alerts
      time_field: timestamp          # Wazuh alert time (also present as @timestamp)
      tiebreaker_field: _id
      page_size: 500
      max_pages_per_cycle: 20        # new pages per run; overlap re-reads do not count
      overlap_seconds: 300           # re-read window for late-indexed alerts
      initial_lookback_hours: 24     # first run only
      freshness_seconds: 900         # newest alert older than this: "delayed", not live
      connect_timeout_seconds: 5
      read_timeout_seconds: 30
      tls:
        ca_file: certs/wazuh-root-ca.pem
        server_name: 127.0.0.1       # only when the URL host is not a name in the certificate
    manager_api:                     # optional
      url: https://<address>:55000
      username: socmation_api
      password_secret: WAZUH_API_PASSWORD
      refresh_interval_seconds: 3600
      tls:
        ca_file: certs/wazuh-api.pem
        server_name: localhost
```

Validation rejects plain `http`, credentials inside URLs, a `password_secret` that looks like a password,
index patterns outside `wazuh-alerts*`, and `ca_file`/`server_name` together with `verify: false`.

Changing `url` for the same deployment keeps the checkpoint (the worker logs `endpoint changed`). Pointing a
profile at a different Wazuh deployment needs a new `id`. The worker re-reads the configuration file when it
changes; an invalid edit is logged and the previous configuration stays in force.

## 2. Secrets

Secrets come only from environment variables `SOCMATION_<NAME>` (Requirement 22.2): the shell, or for Docker
`deploy/.env` (ignored by Git and by the Docker build). They are registered for redaction: logs, stored errors,
CLI output and the status page never contain them. Limitation: anyone allowed to run `docker inspect` on the
host can read container environment variables; restrict Docker access accordingly.

## 3. TLS

Verification is always on unless `tls.verify: false` is written explicitly (then every run logs a warning, the
status shows it, and `ca_file`/`server_name` are not allowed). For Wazuh:

| Endpoint | Trust anchor (copy from the Wazuh host) | Name in the certificate (all-in-one default) |
|---|---|---|
| Indexer :9200 | `/etc/wazuh-indexer/certs/root-ca.pem` | IP `127.0.0.1` |
| Server API :55000 | `/var/ossec/api/configuration/ssl/server.crt` (self-signed) | DNS `localhost` |

Observed on the lab VM without credentials: the API certificate is self-signed for `localhost`; the Dashboard
certificate, issued by the same root CA as the Indexer, names only `127.0.0.1`. When you connect by another
address (VM IP, tunnel, `host.docker.internal`), set `server_name` to the certificate's name; verification
then still checks the CA chain and that name. Check the Indexer certificate with
`sudo openssl x509 -in /etc/wazuh-indexer/certs/indexer.pem -noout -ext subjectAltName`
(the file may be named `wazuh-indexer.pem`; see `ls /etc/wazuh-indexer/certs`).

## 4. Test, sync, status

```text
python -m socmation.connectors.connector_cli test   [--profile lab]
python -m socmation.connectors.connector_cli sync   [--profile lab]
python -m socmation.connectors.connector_cli status
python -m socmation.connectors.connector_cli agents [--profile lab]
python -m socmation.worker [--once]
```

`test` reports each step separately: DNS, TCP, TLS + authentication (user and roles), least-privilege warning,
cluster version (optional), alert indices, field mappings, alert count, sorted query, normalization of a real
alert, freshness, and the Server API. Its verdict is `telemetry verified` only when a real alert was read and
normalized; a TCP connection alone is reported as reachability only.

## 5. Status values

| Status | Meaning |
|---|---|
| `current` (LIVE) | last run succeeded recently and the newest alert is within `freshness_seconds` |
| `delayed` | connected, but the newest alert is older than `freshness_seconds` |
| `no_data` | connected and authorized, no alert retrieved yet |
| `connecting` | a run is in progress |
| `pending_first_sync` | configured, never run |
| `disconnected` | unreachable, timeout, refused, 5xx, failed shards; or no successful run for 3 poll intervals; or a run died holding the lease |
| `auth_failed` | HTTP 401 (credentials) or 403 (missing permission, named) |
| `tls_error` | certificate verification or handshake failure, with a hint (`ca_file` or `server_name`) |
| `config_error` | missing secret, bad CA file, wrong service (HTML/redirect: e.g. the Dashboard port), rejected query |
| `error` | internal error; see the worker log |
| `disabled`, `not_configured` | from the configuration |

File imports are always shown as historical. Only `current` is presented as live.
