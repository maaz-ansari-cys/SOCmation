# Contributing to SOCmation

> Contributions are accepted under the project's [MIT License](LICENSE).

## Development setup (Windows, Linux, macOS)

Python 3.12 (3.13 is also accepted by `pyproject.toml`). The models require `scikit-learn==1.6.1`, pinned in
`requirements.txt`.

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt     # Windows: .venv\Scripts\python.exe
.venv/bin/python -m pip install --no-deps -e .
.venv/bin/python -m socmation.ml.verify                     # the three models load and match their SHA-256
.venv/bin/python -m pytest
```

The full suite takes several minutes (property tests run 200 examples each). Tests under `tests/live` are
skipped unless `SOCMATION_LIVE=1` is set; they need a real Wazuh Indexer. Tests that load `models/` are marked
`real_models`.

## Rules

- **Never commit secrets, private keys, certificates, databases, alert exports or lab configuration.** Check
  `git status` before committing; `.gitignore` covers `deploy/.env`, `secrets/`, `certs/`, `*.db` and
  `config/socmation.*.yaml`, but files already staged stay staged.
- Do not stage everything at once (`git add -A`); add the files you changed.
- Model artifacts are used as-is: never retrain, refit or overwrite them. Their hashes are pinned in
  `config/socmation.yaml` and in tests.
- Database changes need a new Alembic migration; never edit an existing one.
- The Wazuh connector stays read-only. New requests must be added to the client's allow-list with a reason.
- SOCmation never executes containment actions; keep restricted actions approval-gated and manual.
- Dataset label columns (`scenario`, `duplicate_group_id`, `original_label`, `target`) are evaluation data only
  and must not influence triage, priority, duplicates or cases.
- Add or update tests with every change and run the relevant ones before opening a pull request.

## Lab material

`docs/lab/` and `scripts/lab/` hold optional material from the development lab (VMware networking, a Windows SSH
tunnel helper). Keep personal addresses, host names and paths out of them; use placeholders such as
`<WAZUH_VM_IP>`.
