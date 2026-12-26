"""Release hygiene: portable defaults, the example configuration, and what Git and the Docker build may include."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from socmation.config.loader import load_settings
from tests.conftest import PROJECT_ROOT

COMPOSE = yaml.safe_load((PROJECT_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
NEVER_IN_GIT = [
    ".env", "deploy/.env", "deploy/.env.local", "secrets/wazuh_indexer_password.txt", "certs/wazuh-root-ca.pem",
    "certs/indexer-key.pem", "id_ed25519", "server.key", "data/socmation.db", "data/socmation.db-wal",
    "data/socmation.db-shm", "data/uploads/x/alerts.csv", "backups/socmation.db", "exports/alerts.jsonl",
    "logs/web.log", "config/socmation.lab.yaml", "config/socmation.local.yaml", "datasets/train.csv.gz",
]
ALWAYS_IN_GIT = [
    "config/socmation.yaml", "config/socmation.example.yaml", "deploy/socmation.env.example", "certs/.gitkeep",
    "secrets/.gitkeep", "requirements-lock.txt", "app/socmation/persistence/migrations/env.py", "docker-compose.yml",
    ".github/workflows/ci.yml", ".github/workflows/release.yml",
]


def _ignored(paths: list[str]) -> set[str]:
    git = shutil.which("git")
    if git is None:
        pytest.skip("git is not available")
    result = subprocess.run([git, "-C", str(PROJECT_ROOT), "check-ignore", "--no-index", "--stdin", "-z"],
                            input=("\0".join(paths) + "\0").encode("utf-8"), capture_output=True)
    return {p for p in result.stdout.decode("utf-8").split("\0") if p}


def test_sensitive_local_files_are_ignored_by_git_and_templates_are_not():
    ignored = _ignored(NEVER_IN_GIT + ALWAYS_IN_GIT)
    assert set(NEVER_IN_GIT) <= ignored, sorted(set(NEVER_IN_GIT) - ignored)
    assert not ignored & set(ALWAYS_IN_GIT), sorted(ignored & set(ALWAYS_IN_GIT))


def test_docker_build_context_excludes_local_secrets_and_data():
    rules = {line.strip() for line in (PROJECT_ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()}
    for rule in (".env", ".env.*", "deploy", "secrets", "certs", "data", "config/socmation.*.yaml", "**/*.db",
                 "**/*.key", "**/*-key.pem", "notebooks", "results", "tests", "scripts"):
        assert rule in rules, rule
    copied = re.findall(r"^COPY (\S+)", (PROJECT_ROOT / "Dockerfile").read_text(encoding="utf-8"), re.MULTILINE)
    assert copied == ["requirements-lock.txt", "app", "models", "config", ".streamlit"]


def test_compose_defaults_are_portable():
    base = COMPOSE["x-socmation"]
    assert base["image"] == "${SOCMATION_IMAGE:-socmation:local}" and base["build"] == "."
    assert base["environment"]["SOCMATION_CONFIG"] == "/app/config/${SOCMATION_CONFIG_FILE:-socmation.yaml}"
    assert set(base["volumes"]) == {"socmation-data:/app/data", "./config:/app/config:ro", "./certs:/app/certs:ro"}
    assert COMPOSE["services"]["migrate"]["env_file"] == []  # no secrets for the schema upgrade
    assert COMPOSE["services"]["web"]["ports"] == ["127.0.0.1:${SOCMATION_WEB_PORT:-8501}:8501"]
    text = (PROJECT_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "socmation.lab.yaml" not in text and "192.168." not in text


def test_example_configuration_is_valid_and_holds_no_secret():
    path = PROJECT_ROOT / "config" / "socmation.example.yaml"
    settings = load_settings(path)
    shipped = load_settings(PROJECT_ROOT / "config" / "socmation.yaml")
    assert settings.models == shipped.models  # same pinned artifacts and hashes as the shipped default
    (profile,) = settings.connectors
    indexer = profile.indexer
    assert indexer.url.startswith("https://<") and indexer.tls.verify is True
    assert indexer.tls.ca_file == PROJECT_ROOT / "certs" / "wazuh-root-ca.pem"
    assert indexer.password_secret == "WAZUH_INDEXER_PASSWORD"
    text = path.read_text(encoding="utf-8")
    assert not re.search(r"(?im)^\s*password\s*:", text) and "192.168." not in text
    assert settings.model_dump(exclude={"connectors"}) == shipped.model_dump(exclude={"connectors"})


def _tracked() -> list[str]:
    git = shutil.which("git")
    if git is None:
        pytest.skip("git is not available")
    out = subprocess.run([git, "-C", str(PROJECT_ROOT), "ls-files", "-z"], capture_output=True).stdout.decode("utf-8")
    return [p for p in out.split("\0") if p]


def _publishable_text() -> list[str]:
    skip_dirs = {".git", ".venv", ".hypothesis", "build", "__pycache__", ".pytest_cache"}
    candidates = [p.relative_to(PROJECT_ROOT).as_posix() for p in PROJECT_ROOT.rglob("*")
                  if p.is_file() and not skip_dirs & set(p.relative_to(PROJECT_ROOT).parts)
                  and (p.suffix in (".md", ".py", ".yaml", ".yml", ".toml", ".txt", ".ps1", ".ini", ".cfg", ".json")
                       or p.name in ("Dockerfile", ".gitignore", ".dockerignore", "LICENSE"))]
    ignored = _ignored(candidates)
    return [p for p in candidates if p not in ignored]


def test_release_contains_the_models_and_no_dataset_derived_development_material():
    tracked = _tracked()
    for model in ("logistic_regression", "decision_tree", "random_forest"):
        assert f"models/{model}_final.joblib" in tracked
    excluded = re.compile(r"^(notebooks/|results/|\." + "k" + r"iro/|datasets/|docs/m\d-verification\.md$|"
                          r"docs/lab/m6-live-validation\.md$)")
    assert [p for p in tracked if excluded.match(p)] == []
    assert not _ignored(["models/random_forest_final.joblib", "docs/provenance-review.md", "LICENSE"])


def test_public_files_do_not_name_the_development_environment():
    word = re.compile("k" + "iro", re.IGNORECASE)  # split so this file does not match itself
    offenders = [p for p in _publishable_text()
                 if word.search(p) or word.search((PROJECT_ROOT / p).read_text(encoding="utf-8", errors="replace"))]
    assert offenders == []


def test_public_text_files_carry_no_personal_paths():
    # Literals are split so that this file does not match itself.
    patterns = re.compile("|".join(re.escape(s) for s in ("C:\\" + "Users\\", "G:\\" + "CTFs", "Elite" + "Book",
                                                          "ELITE" + "B~1")))
    skip_dirs = {".git", ".venv", ".hypothesis", "build", "__pycache__", ".pytest_cache", "notebooks"}
    lab = (Path("docs/lab"), Path("scripts/lab"))  # optional lab material, documented separately
    candidates = []
    for path in PROJECT_ROOT.rglob("*"):
        rel = path.relative_to(PROJECT_ROOT)
        if not path.is_file() or skip_dirs & set(rel.parts) or any(rel.is_relative_to(d) for d in lab):
            continue
        if path.suffix in (".md", ".py", ".yaml", ".yml", ".toml", ".txt", ".ps1", ".ini", ".cfg"):
            candidates.append(rel.as_posix())
    ignored = _ignored(candidates)
    published = [p for p in candidates if p not in ignored]
    offenders = [p for p in published
                 if patterns.search((PROJECT_ROOT / p).read_text(encoding="utf-8", errors="replace"))]
    assert published and offenders == []
