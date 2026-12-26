"""Command-line verification of the environment and the three model artifacts.

Usage::

    python -m socmation.ml.verify [--config config/socmation.yaml]

Exits 0 only when every configured artifact loaded and passed all checks.
"""

from __future__ import annotations

import argparse
import platform
import sys
from importlib import metadata
from pathlib import Path

from socmation.config.loader import ConfigError, load_settings
from socmation.config.logging_setup import configure_logging
from socmation.config.secrets import RedactionRegistry
from socmation.ml.registry import ModelLoadError, ModelRegistry

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CONFIG = PROJECT_ROOT / "config" / "socmation.yaml"
REPORTED_PACKAGES = ("scikit-learn", "pandas", "numpy", "scipy", "joblib")


def _package_version(name: str) -> str:
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return "not installed"


def run(config_path: Path, out=sys.stdout) -> int:
    print("SOCmation model verification", file=out)
    print(f"{'Python':<14}{platform.python_version()} ({sys.executable})", file=out)
    for name in REPORTED_PACKAGES:
        print(f"{name:<14}{_package_version(name)}", file=out)
    print(f"{'Config':<14}{config_path}", file=out)

    try:
        settings = load_settings(config_path)
    except ConfigError as exc:
        print(f"FAIL configuration: {exc}", file=out)
        return 2
    configure_logging(settings, RedactionRegistry())

    try:
        registry = ModelRegistry.load(settings.models)
    except ModelLoadError as exc:
        print(f"FAIL {type(exc).__name__}: {exc}", file=out)
        return 1

    print(f"Models dir  {settings.models.directory}", file=out)
    print(f"Expected scikit-learn {settings.models.expected_sklearn_version}", file=out)
    for name in registry.names():
        status = registry.statuses[name]
        print("-" * 72, file=out)
        print(f"{name}{'  [primary]' if status.is_primary else ''}", file=out)
        print(f"  file      {status.path.name}", file=out)
        print(f"  expected  {status.expected_sha256}", file=out)
        print(f"  actual    {status.actual_sha256}", file=out)
        print(f"  hash      {'MATCH' if status.hash_matches else 'MISMATCH'}", file=out)
        if status.loaded:
            model = registry._models[name]
            print("  load      OK", file=out)
            print(f"  features  {model.feature_names}", file=out)
            print(f"  classes   {model.classes}", file=out)
            print(f"  classifier {type(model.pipeline.named_steps['classifier']).__name__}", file=out)
            if status.load_warnings:
                print(f"  warnings  {list(status.load_warnings)}", file=out)
        else:
            print(f"  load      FAILED ({status.error_type}): {status.error}", file=out)
    print("-" * 72, file=out)
    if registry.is_ready:
        print("RESULT: PASS - all models verified and loaded", file=out)
        return 0
    print("RESULT: FAIL - model inference is disabled", file=out)
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify SOCmation model artifacts and runtime.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG, help="path to socmation.yaml")
    args = parser.parse_args(argv)
    return run(args.config)


if __name__ == "__main__":
    sys.exit(main())
