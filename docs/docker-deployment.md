# Docker deployment and networking

One image (`Dockerfile`), three compose services (`docker-compose.yml`):

| Service | Runs | Notes |
|---|---|---|
| `migrate` | `python -m socmation.persistence.migrate upgrade` | one-shot; the others start after it succeeds |
| `worker` | `python -m socmation.worker` | connector syncs, then correlation, assessment, cases, workflow |
| `web` | Streamlit Analyst Workbench (`app/socmation/web/app.py`) | sign-in required; role-based screens. It writes to the database through the application services (case and workflow actions, Admin file uploads, user management, and **Check for new logs**, which runs one connector synchronization). The connection health check is read-only |

Everything environment-specific is outside the image:

| What | Where | How |
|---|---|---|
| Configuration (endpoints) | `./config/` mounted read-only; the file is `SOCMATION_CONFIG`, default `/app/config/socmation.yaml` (choose your copy with `SOCMATION_CONFIG_FILE=<name>` in the shell or a project `.env`) | the same path for migrate, worker and web; worker and web re-read it on change |
| Trusted CA files | `./certs/` | read-only bind mount (public certificates only) |
| Secrets | `deploy/.env` (copy `deploy/socmation.env.example`) | `env_file`; ignored by Git and the build |
| Database | Docker volume `socmation-data` | not a Windows bind mount: SQLite WAL needs a local Linux filesystem |
| Web port | `SOCMATION_WEB_PORT` (default 8501) | published on `127.0.0.1` only |

## Build and startup verification

The build needs internet access (base image and PyPI) unless a local mirror is configured. The image runs the
source tree from `PYTHONPATH=/app/app` (not `pip install .`), so the configuration and Alembic scripts are
found exactly as in development. It runs as uid 10001.

| # | Command (PowerShell, project root) | Pass when |
|---|---|---|
| 1 | `docker version` | a `Server:` section is shown (Docker Desktop running) |
| 2 | `New-Item -ItemType Directory -Force certs; Copy-Item deploy\socmation.env.example deploy\.env` | files exist; `deploy\.env` is ignored (`git check-ignore deploy/.env`) |
| 3 | `docker compose build` | finishes without errors |
| 4 | `docker compose run --rm --no-deps worker python -m socmation.ml.verify` | exit 0; three models load with scikit-learn 1.6.1 and the configured SHA-256 |
| 5 | `docker compose run --rm migrate` | exit 0 |
| 6 | `docker compose run --rm --no-deps worker python -m socmation.persistence.migrate current` | `current   0007_m6_connectors` |
| 7 | `docker compose run --rm worker python -m socmation.auth.users_cli bootstrap-admin admin` | admin created (hidden prompt) |
| 8 | `docker compose up -d`; `docker compose ps` | `worker` running, `web` healthy, `migrate` exited 0 |
| 9 | `docker compose logs worker` | `Worker ... started; 0 connector profile(s)` while `connectors: []` |
| 10 | browser `http://127.0.0.1:8501` | login page; after sign-in, "No connector profile is configured" |
| 11 | `docker compose down; docker compose up -d`, sign in again | the admin still exists (data in the volume) |
| 12 | `Get-NetTCPConnection -LocalPort 8501 -State Listen` | listening on `127.0.0.1` only |

Stop with `docker compose down` (the volume, the database and the checkpoints survive; `docker compose down -v`
deletes them). Back up with
`docker compose run --rm --no-deps worker python -c "import sqlite3; s=sqlite3.connect('data/socmation.db'); s.backup(sqlite3.connect('data/backup.db'))"`.

## Image selection

* `SOCMATION_IMAGE` picks the image (default `socmation:local`, built from this repository by
  `docker compose up -d --build`). For a published image set it to `ghcr.io/<owner>/socmation:<version>` and run
  `docker compose pull` then `docker compose up -d --no-build`.
* `migrate` receives no secrets; only `worker` and `web` read `deploy/.env`.

## Configuration selection

* `config/socmation.yaml` is the shipped default: no connector profile, tracked in Git.
* `config/socmation.example.yaml` is a tracked template with a placeholder connector profile.
* `config/socmation.<deployment>.yaml` (for example `socmation.local.yaml`, copied from the example) is a full copy with the deployment's
  `connectors:` section. It is ignored by Git and by the Docker build (`config/socmation.*.yaml`) and is never
  baked into the image; it reaches the containers through the `./config` bind mount.
* Secrets stay in `deploy/.env` (`SOCMATION_WAZUH_INDEXER_PASSWORD`); the YAML holds only the secret's name.
* `migrate` and `worker` receive the path as `--config "$SOCMATION_CONFIG"`; the web UI reads `SOCMATION_CONFIG`.
  For one-off commands pass it the same way:
  `docker compose exec worker sh -c 'python -m socmation.connectors.connector_cli status --config "$SOCMATION_CONFIG"'`.

## Networking from a container

* `localhost` / `127.0.0.1` inside a container is the container itself, never the Windows host or a VM.
  `connector_cli test` warns when a profile uses it inside a container.
* `host.docker.internal` is the Docker host. Docker Desktop provides it; the compose file also maps it to
  `host-gateway` for Linux engines. Use it to reach a port forward or SSH tunnel on the host.
* Docker Desktop containers usually reach networks the Windows host can route to (including VMware NAT
  `VMnet8`), because their traffic leaves through the host. This is not guaranteed in every setup (VPN
  clients, firewall products, WSL network modes). `connector_cli test` shows DNS and TCP results so the cause
  is visible; it never treats TCP success as working ingestion.
* Wazuh in Docker on the same engine: put it on a shared user-defined network and use its service name.
* Separate machine, enterprise network, VPN, air-gapped LAN: use the routable name or address; no internet
  access is needed (no external service is contacted).

## Verification status

`docker compose config` validates the compose file. The image has been built and run in the development lab
(local tag `socmation:m7`), with the worker synchronizing from a lab Wazuh Indexer. A clean installation on
another machine has not been verified yet. Container reachability of a listener on the Windows host's loopback
interface depends on the Docker Desktop version and network mode; test it rather than assume it.
