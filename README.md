# SOCmation

> **Pre-release.** Developed by [Maaz Ansari](https://maazansari.vercel.app). Released under the [MIT License](LICENSE).

SOCmation is a security alert analysis and case-management application for teams that run
[Wazuh](https://wazuh.com/). It reads alerts from **your own** Wazuh Indexer with a read-only account, or from
offline CSV/JSON exports, and helps analysts triage them:

- normalizes Wazuh alerts while keeping every raw record unchanged;
- links repeated alerts as duplicates and correlates related alerts into groups;
- scores alerts with three pre-trained scikit-learn models and shows when an alert is outside the models'
  training vocabulary (out of distribution);
- assigns an explainable priority (P1–P4) from Wazuh severity, the primary model's score and MITRE data;
- opens and maintains investigation cases with tasks, evidence and a hash-chained audit trail;
- runs approval-gated playbooks.

SOCmation **assists** analysts. It does not replace Wazuh, it does not perform autonomous containment, and
model scores are dataset-informed classifications, not verdicts. Restricted actions (block an IP, isolate a
host, disable an account, change a firewall, run a command) are never executed by SOCmation: an approved request
produces a manual task for a person.

## How it fits together

```
Wazuh Indexer (yours) --HTTPS, read-only--> worker --> SQLite (Docker volume) <-- web (Analyst Workbench)
offline CSV / JSON  --------------------------^
```

| Service | Purpose |
|---|---|
| `migrate` | Creates or upgrades the database schema, then exits |
| `worker` | Synchronizes enabled Wazuh connector profiles, then runs correlation, assessment, case automation and workflow |
| `web` | Streamlit Analyst Workbench with sign-in and roles (L1 analyst, Lead, Admin), published on `127.0.0.1` only |

## Requirements

- Docker Desktop (Windows, macOS) or Docker Engine with the Compose plugin v2.24+ (Linux). Nothing else: no
  Python installation is needed.
- For live alerts: a Wazuh 4.x deployment whose **Indexer** (port 9200) is reachable over HTTPS from the Docker
  host, its **root CA certificate** (public part only), and a **read-only Indexer account**. Offline imports need
  no Wazuh connection.

## Installation

> The steps below follow the repository as it is. They have been exercised on Windows with Docker Desktop;
> Linux and macOS use the same Docker commands but have not yet been verified on a clean machine.

### 1. Get SOCmation

**From source** (builds the image locally):

```bash
git clone <repository-url> socmation
cd socmation
```

**Prebuilt image** (after the first release is published): download `docker-compose.yml`,
`config/socmation.example.yaml` and `deploy/socmation.env.example` from the release, keep the same folder layout
(`config/`, `certs/`, `deploy/`), and set the image in a `.env` file next to `docker-compose.yml`:

```dotenv
SOCMATION_IMAGE=ghcr.io/<owner>/socmation:<version>
```

### 2. Configure your Wazuh connection

Copy the templates. The copies are ignored by Git and never enter the Docker image.

Linux / macOS:

```bash
cp config/socmation.example.yaml config/socmation.local.yaml
cp deploy/socmation.env.example deploy/.env
chmod 600 deploy/.env
echo "SOCMATION_CONFIG_FILE=socmation.local.yaml" >> .env
```

Windows (PowerShell):

```powershell
Copy-Item config\socmation.example.yaml config\socmation.local.yaml
Copy-Item deploy\socmation.env.example deploy\.env
Add-Content .env "SOCMATION_CONFIG_FILE=socmation.local.yaml"
```

Then:

1. **Endpoint.** In `config/socmation.local.yaml`, set `indexer.url` to your Indexer, for example
   `https://wazuh-indexer.example.com:9200` or `https://10.0.0.5:9200`. Inside a container, `localhost` is the
   container itself: use the host's routable name or address, or `https://host.docker.internal:<port>` for a port
   forward or SSH tunnel running on the Docker host.
2. **CA certificate.** Copy your Wazuh root CA (on an all-in-one server:
   `/etc/wazuh-indexer/certs/root-ca.pem`) to `certs/wazuh-root-ca.pem`. Copy only the public certificate,
   never a `*-key.pem` file. If the certificate does not name the host in your URL, set `tls.server_name` to a
   name it does contain (for a Wazuh all-in-one reached through a tunnel, usually `127.0.0.1`).
3. **Credentials.** Create the read-only account ([docs/wazuh-least-privilege.md](docs/wazuh-least-privilege.md)),
   put its name in `indexer.username`, and its password in `deploy/.env`:
   `SOCMATION_WAZUH_INDEXER_PASSWORD=...`. The configuration file only names the secret.

No application source file needs to change. Without a connector profile SOCmation still runs and accepts
offline imports.

### 3. Start

```bash
docker compose up -d --build        # from source
docker compose pull && docker compose up -d --no-build   # prebuilt image
docker compose ps                   # migrate exited 0, worker running, web healthy
```

### 4. Create the first administrator

```bash
docker compose run --rm worker python -m socmation.auth.users_cli bootstrap-admin admin
```

The password is asked for without echo (at least 12 characters). Open <http://127.0.0.1:8501> and sign in.
Further users are created by the administrator in the web UI.

### 5. Test the Wazuh connection

```bash
docker compose exec worker sh -c 'python -m socmation.connectors.connector_cli test --config "$SOCMATION_CONFIG"'
```

The test reports DNS, TCP, TLS, authentication, index and field checks and a verdict. `telemetry verified`
means alerts were read and normalized. Common causes of failure: [docs/lab/vmware-network-troubleshooting.md](docs/lab/vmware-network-troubleshooting.md)
(symptom table) and [docs/m6-connection-guide.md](docs/m6-connection-guide.md). In the web UI, **Command Center >
Check for new logs** runs one synchronization on demand.

### Network options

| Where Wazuh runs | `indexer.url` |
|---|---|
| Same network as the Docker host | `https://<indexer-host>:9200` |
| Another network over VPN | the routable name or address; the VPN runs on the Docker host |
| Only reachable over SSH | an SSH local forward on the Docker host, then `https://host.docker.internal:<port>` with `tls.server_name` set. Example: `ssh -N -L 127.0.0.1:19200:127.0.0.1:9200 <user>@<wazuh-host>`. A Windows helper is in [scripts/lab/](scripts/lab/) ([guide](docs/lab/wazuh-tunnel-windows.md)). The tunnel is optional |
| No connection (air-gapped) | no profile; use offline import |

HTTP proxies are not used for the Wazuh connection.

## Offline import

```bash
docker compose run --rm -v "$PWD/exports:/exports:ro" worker \
  python -m socmation.ingestion.json_cli /exports/alerts.json --format jsonl
```

PowerShell: replace `"$PWD/exports"` with `"${PWD}\exports"`. CSV: `socmation.ingestion.csv_cli`. Admins can
also upload files in **Integrations & Health**. Details: [docs/offline-import.md](docs/offline-import.md).

## Operations

- **Stop / start:** `docker compose down` / `docker compose up -d`. The database lives in the Docker volume
  `socmation-data` and survives; `docker compose down -v` **deletes it**.
- **Update:** `git pull && docker compose up -d --build`, or change `SOCMATION_IMAGE` and run
  `docker compose pull && docker compose up -d --no-build`. Schema upgrades run automatically (`migrate`).
- **Backup:** `docker compose run --rm --no-deps worker python -c "import sqlite3; s=sqlite3.connect('data/socmation.db'); s.backup(sqlite3.connect('data/backup.db'))"`,
  then copy it out with `docker compose cp worker:/app/data/backup.db ./socmation-backup.db` while the worker runs.
  Backups contain alert data: store them securely.
- **Logs:** `docker compose logs worker web`. Configured secrets are redacted.
- **Rotate the Wazuh password:** change it in Wazuh, update `deploy/.env`, then `docker compose up -d`.

## Secrets and data

- Passwords never go into configuration files or the image; they come from `deploy/.env`, which only the
  `worker` and `web` containers receive. Anyone who can run `docker inspect` on the host can read them.
- Git ignores `.env` files, `secrets/`, `certs/` (except `.gitkeep`), databases and their journals, backups,
  exports, logs and `config/socmation.*.yaml` copies; the Docker build excludes the same files.
- Sign-in is held on the server only; a browser reload asks for the password again.

## Machine-learning models

`models/` holds three pre-trained pipelines (Logistic Regression as the primary model, Decision Tree and Random
Forest for agreement). SOCmation verifies each file's SHA-256 against `config/socmation.yaml` before loading it
and never retrains or modifies it. The models were trained on the AIT Alert Data Set (AIT-ADS). The trained
models are distributed with SOCmation; the dataset itself, the training notebook and the evaluation results are
not part of this repository ([docs/provenance-review.md](docs/provenance-review.md)).

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md): Python 3.12, `pip install -r requirements-lock.txt`,
`pip install --no-deps -e .`, `python -m pytest`. CI runs the non-live test suite and an image build on every
push; pushing a `v*.*.*` tag publishes `ghcr.io/<owner>/socmation:<version>`.

## Documentation

| Topic | Document |
|---|---|
| Docker services, volumes and networking | [docs/docker-deployment.md](docs/docker-deployment.md) |
| Connecting a Wazuh deployment | [docs/m6-connection-guide.md](docs/m6-connection-guide.md) |
| Read-only Wazuh accounts | [docs/wazuh-least-privilege.md](docs/wazuh-least-privilege.md) |
| Offline JSON/JSONL import | [docs/offline-import.md](docs/offline-import.md) |
| Optional lab material (VMware, Windows SSH tunnel) | [docs/lab/](docs/lab/) |

## Status

- Version: unreleased.
- Licence: [MIT](LICENSE), copyright Maaz Ansari.
- Author and contact: [Maaz Ansari](https://maazansari.vercel.app) (also under **Platform > About** in the app).
- Models: distributed with the owner's confirmation; see [docs/provenance-review.md](docs/provenance-review.md).

See [CHANGELOG.md](CHANGELOG.md), [SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md).
