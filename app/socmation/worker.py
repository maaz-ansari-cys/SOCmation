"""SOCmation worker (task 29; Requirement 5.4): scheduled ingestion, then the existing processing steps.

Usage::

    python -m socmation.worker [--config config/socmation.yaml] [--database PATH] [--once] [--no-pipeline]

Each tick, in order:

1. **Connectors.** For every enabled profile whose next attempt is due: one
   Indexer synchronization run (repeated while a backlog remains, bounded), and
   the optional Server API inventory refresh when due. Failures back off per
   profile; one profile's failure never stops another.
2. **Pipeline** (the existing M2-M5 services, unchanged, in their order):
   duplicate suppression and correlation, assessment (when the models load),
   case engine, then approvals expiry, workflow events and notification retries.

Restart safety: all progress lives in the database (connector cursors and
leases, per-alert processing records, domain-event ``processed_at``), so a
restarted worker continues where the last committed transaction ended. The
configuration file is re-read when it changes, so an endpoint can change
without rebuilding or restarting. SIGINT/SIGTERM finish the current step and exit.
"""

from __future__ import annotations

import argparse
import logging
import signal
import sys
import threading
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path

from socmation.config.loader import ConfigError, load_settings
from socmation.config.logging_setup import configure_logging
from socmation.config.secrets import RedactionRegistry, default_resolver
from socmation.config.settings import Settings
from socmation.connectors.manager_api import AgentInventorySync
from socmation.connectors.sync import IndexerSync, default_owner
from socmation.persistence.database import Database, SchemaNotCurrentError
from socmation.persistence.migrate import DEFAULT_CONFIG
from socmation.persistence.types import utc_now

logger = logging.getLogger("socmation.worker")

MAX_BACKLOG_RUNS_PER_TICK = 10
MODEL_RETRY = timedelta(minutes=5)


class Pipeline:
    """Runs the existing processing services once each. Every service processes each item once."""

    def __init__(self, database: Database, settings: Settings, *, clock: Callable[[], datetime] = utc_now) -> None:
        self.database = database
        self.settings = settings
        self.clock = clock
        self._registry = None
        self._registry_failed_at: datetime | None = None

    def _models(self):
        if self._registry is not None:
            return self._registry
        if self._registry_failed_at is not None and self.clock() - self._registry_failed_at < MODEL_RETRY:
            return None
        from socmation.ml.registry import ModelLoadError, ModelRegistry

        try:
            registry = ModelRegistry.load(self.settings.models)
            registry.require_ready()
        except ModelLoadError as exc:
            self._registry_failed_at = self.clock()
            logger.error("Models not ready; assessment skipped until they load: %s", exc)
            return None
        self._registry = registry
        return registry

    def run(self) -> dict[str, object]:
        from socmation.cases.engine import CaseEngine
        from socmation.processing.assessment import AlertAssessmentService
        from socmation.processing.correlation_service import AlertCorrelationService
        from socmation.processing.enrichment import AssetInventory
        from socmation.workflow.approvals import ApprovalService
        from socmation.workflow.engine import WorkflowEngine
        from socmation.workflow.notifications import NotificationService

        s = self.settings
        summary: dict[str, object] = {}

        def step(name, action):
            try:
                summary[name] = action()
            except Exception as exc:  # a failing step is logged; committed batches of earlier steps remain
                logger.exception("Pipeline step %s failed", name)
                summary[name] = f"failed: {type(exc).__name__}"

        def correlate():
            inventory = AssetInventory.load(s.enrichment.asset_inventory_path) if s.enrichment.asset_inventory_path else None
            return AlertCorrelationService(self.database, s.correlation, asset_inventory=inventory).process_pending().processed

        def assess():
            registry = self._models()
            if registry is None:
                return "skipped: models not ready"
            return AlertAssessmentService(self.database, registry, s.priority,
                                          batch_size=s.scoring.batch_size).assess_pending().assessed

        def cases():
            return CaseEngine(self.database, create_min_priority=s.cases.create_min_priority,
                              batch_size=s.cases.batch_size, checklists=s.checklists).evaluate_pending().cases_created

        def workflow():
            ApprovalService(self.database, expiry_hours=s.workflow.approval_expiry_hours).expire_pending()
            events = WorkflowEngine(self.database, workflow=s.workflow, notifications=s.notifications).process_pending().events
            NotificationService(self.database, config=s.notifications).retry_pending()
            return events

        step("correlated", correlate)
        step("assessed", assess)
        step("cases_created", cases)
        step("workflow_events", workflow)
        return summary


class Worker:
    def __init__(
        self, config_path: Path, *, database_path: Path | None = None, run_pipeline: bool | None = None,
        clock: Callable[[], datetime] = utc_now, transport=None,
    ) -> None:
        self.config_path = Path(config_path)
        self.database_path = database_path
        self.run_pipeline_override = run_pipeline
        self.clock = clock
        self.transport = transport
        self.registry = RedactionRegistry()
        self.secrets = default_resolver(self.registry)
        self.owner = default_owner()
        self.stop = threading.Event()
        self.settings = load_settings(self.config_path)
        self._mtime = self.config_path.stat().st_mtime
        configure_logging(self.settings, self.registry)
        path = self.database_path or self.settings.database.path
        if not path.exists():
            raise FileNotFoundError(f"database {path} does not exist; run: python -m socmation.persistence.migrate upgrade")
        self.database = Database(path, busy_timeout_ms=self.settings.database.busy_timeout_ms)
        self.database.require_current_schema()
        self.pipeline = Pipeline(self.database, self.settings, clock=clock)

    def reload_if_changed(self) -> None:
        try:
            mtime = self.config_path.stat().st_mtime
        except OSError:
            return
        if mtime == self._mtime:
            return
        self._mtime = mtime
        try:
            settings = load_settings(self.config_path)
        except ConfigError as exc:
            logger.error("Configuration changed but is invalid; keeping the previous configuration: %s", exc)
            return
        self.settings = settings
        self.pipeline = Pipeline(self.database, settings, clock=self.clock)
        logger.info("Configuration reloaded from %s", self.config_path)

    def tick(self, *, force: bool = False) -> dict[str, object]:
        summary: dict[str, object] = {"connectors": {}}
        for profile in self.settings.connectors:
            if self.stop.is_set():
                break
            if not profile.enabled:
                continue
            if profile.indexer is not None:
                sync = IndexerSync(self.database, profile, secrets=self.secrets, registry=self.registry, clock=self.clock,
                                   transport=self.transport, owner=self.owner, lease_seconds=self.settings.worker.lease_seconds,
                                   stale_run_after=timedelta(seconds=self.settings.ingestion.stale_run_after_seconds))
                if force or sync.is_due():
                    result = sync.run()
                    runs = 1
                    while result.backlog and result.outcome == "synced" and runs < MAX_BACKLOG_RUNS_PER_TICK \
                            and not self.stop.is_set():
                        result = sync.run()
                        runs += 1
                    summary["connectors"][profile.id] = result
            inventory = AgentInventorySync(self.database, profile, secrets=self.secrets, registry=self.registry,
                                           clock=self.clock, transport=self.transport)
            if inventory.is_due():
                inventory.run()
        run_pipeline = self.settings.worker.run_pipeline if self.run_pipeline_override is None else self.run_pipeline_override
        if run_pipeline and not self.stop.is_set():
            summary["pipeline"] = self.pipeline.run()
        return summary

    def run_forever(self) -> None:
        logger.info("Worker %s started; %d connector profile(s)", self.owner, len(self.settings.connectors))
        while not self.stop.is_set():
            self.reload_if_changed()
            try:
                self.tick()
            except SchemaNotCurrentError:
                raise
            except Exception:
                logger.exception("Worker tick failed; retrying after the tick interval")
            self.stop.wait(self.settings.worker.tick_seconds)
        logger.info("Worker %s stopped", self.owner)

    def close(self) -> None:
        self.database.dispose()


def main(argv: list[str] | None = None, out=sys.stdout) -> int:
    parser = argparse.ArgumentParser(description="Run connector synchronization and the processing pipeline.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--database", type=Path)
    parser.add_argument("--once", action="store_true", help="run one tick now (ignoring back-off schedules) and exit")
    parser.add_argument("--no-pipeline", action="store_true", help="synchronize connectors only")
    args = parser.parse_args(argv)
    try:
        worker = Worker(args.config, database_path=args.database, run_pipeline=False if args.no_pipeline else None)
    except ConfigError as exc:
        print(f"FAIL configuration: {exc}", file=out)
        return 2
    except (FileNotFoundError, SchemaNotCurrentError) as exc:
        print(f"FAIL {exc}", file=out)
        return 2
    try:
        if args.once:
            summary = worker.tick(force=True)
            for profile_id, result in summary["connectors"].items():
                print(f"{profile_id}: {result.outcome} {result.status}; {result.hits} hits, {result.accepted} new, "
                      f"{result.replayed} replayed, {result.rejected} rejected"
                      + (f"; {result.detail}" if result.detail else ""), file=out)
            if "pipeline" in summary:
                print("pipeline: " + ", ".join(f"{k} {v}" for k, v in summary["pipeline"].items()), file=out)
            failed = any(r.outcome == "failed" for r in summary["connectors"].values())
            return 1 if failed else 0
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, lambda *_: worker.stop.set())
        worker.run_forever()
        return 0
    finally:
        worker.close()


if __name__ == "__main__":
    sys.exit(main())
