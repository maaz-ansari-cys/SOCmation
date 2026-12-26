"""On-demand "Check for new logs" from the Command Center: one run of the existing M6 Indexer synchronization.

No second ingestion path: a check runs exactly one ``IndexerSync.run()``, the service the worker runs on its
schedule, so the lease, the cursor (only moved forward, in the transaction that commits its page), the overlap
re-read, replay detection by ``(_index, _id)``, the read-only request allow-list, TLS verification and the
back-off bookkeeping all stay as they are. What this module adds:

* **No duplicate runs.** At most one check per profile runs in this web process (a lock-protected registry).
  Across processes the profile lease decides: if the worker (or another web process) holds it, the run returns
  ``skipped_lease`` without contacting the Indexer, and the check reports "already running".
* **No blocking.** The run happens in a background thread; the page polls the registry (no database or network
  work while polling) and refreshes the dashboard once when the run has finished.
* **Honest results.** Reachability is reported only from the synchronization run itself, and a reachable
  Indexer with nothing new is reported as such, never as ingestion. Failures are reported by kind
  (unreachable or timed out, authentication or permission, TLS, configuration, internal).
* **Safety.** Profiles with ``tls.verify: false`` are refused. The password is resolved from the environment by
  the same resolver as the worker and is redacted from every message; nothing secret is stored here.

New alerts are only stored by the check. Correlation, assessment and the case engine run in the worker's
pipeline on its next tick, exactly as for scheduled synchronization. A failed check is a failed synchronization
attempt like any other (failure count and back-off are recorded by ``IndexerSync``). Every check is audited
(``connector.sync_check``).
"""

from __future__ import annotations

import logging
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

from socmation.audit.writer import AuditWriter
from socmation.auth.principal import AuthorizationError, Principal
from socmation.config.logging_setup import redact
from socmation.config.secrets import RedactionRegistry, SecretResolver, default_resolver
from socmation.config.settings import Settings, WazuhProfile
from socmation.connectors.sync import IndexerSync, SyncResult, default_owner
from socmation.persistence.database import Database
from socmation.persistence.types import utc_now

logger = logging.getLogger(__name__)

CHECK_ROLES = ("l1", "lead", "admin")
AUDIT_ACTION = "connector.sync_check"


class SyncCheckRefused(ValueError):
    """The check was not started (profile not usable for an on-demand check). The message is safe to show."""


@dataclass
class SyncCheck:
    id: str
    profile_id: str
    profile_name: str
    requested_by: str
    started_at: datetime
    finished_at: datetime | None = None
    result: SyncResult | None = None
    error: str | None = None  # the run itself could not complete (outside IndexerSync's own error handling)

    @property
    def running(self) -> bool:
        return self.finished_at is None


@dataclass(frozen=True)
class Outcome:
    tone: str  # info | ok | warn | bad
    headline: str
    detail: str | None = None


def check_profiles(settings: Settings) -> list[WazuhProfile]:
    """Profiles a check can run for: enabled, with an Indexer endpoint."""
    return [p for p in settings.connectors if p.enabled and p.indexer is not None]


def refuse_reason(profile: WazuhProfile) -> str | None:
    if not profile.enabled:
        return "the profile is disabled in the configuration"
    if profile.indexer is None:
        return "the profile has no Indexer endpoint"
    if not profile.indexer.tls.verify:
        return "on-demand checks refuse profiles with tls.verify: false; enable certificate verification"
    return None


class SyncChecks:
    """Process-wide registry of on-demand checks, one slot per profile. Thread-safe."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: dict[str, SyncCheck] = {}

    def get(self, profile_id: str) -> SyncCheck | None:
        with self._lock:
            return self._jobs.get(profile_id)

    def start(
        self, database: Database, settings: Settings, profile: WazuhProfile, principal: Principal, *,
        secrets: SecretResolver | None = None, registry: RedactionRegistry | None = None, transport=None,
        clock: Callable[[], datetime] = utc_now, background: bool = True,
    ) -> tuple[SyncCheck, bool]:
        """Start a check; returns (check, started). ``started`` is False when one is already running here."""
        if principal.role not in CHECK_ROLES:
            raise AuthorizationError(principal, AUDIT_ACTION)
        reason = refuse_reason(profile)
        if reason is not None:
            raise SyncCheckRefused(f"{profile.name}: {reason}")
        with self._lock:
            current = self._jobs.get(profile.id)
            if current is not None and current.running:
                return current, False
            job = SyncCheck(uuid.uuid4().hex, profile.id, profile.name, principal.audit_name, clock())
            self._jobs[profile.id] = job
        registry = registry or RedactionRegistry()
        secrets = secrets or default_resolver(registry)

        def work() -> None:
            self._run(job, database, settings, profile, principal, secrets=secrets, registry=registry,
                      transport=transport, clock=clock)

        if background:
            threading.Thread(target=work, name=f"socmation-sync-check-{profile.id}", daemon=True).start()
        else:
            work()
        return job, True

    @staticmethod
    def _run(job: SyncCheck, database: Database, settings: Settings, profile: WazuhProfile, principal: Principal, *,
             secrets: SecretResolver, registry: RedactionRegistry, transport, clock) -> None:
        try:
            sync = IndexerSync(
                database, profile, secrets=secrets, registry=registry, clock=clock, transport=transport,
                owner=f"web-check:{default_owner()}", lease_seconds=settings.worker.lease_seconds,
                stale_run_after=timedelta(seconds=settings.ingestion.stale_run_after_seconds),
            )
            result = sync.run()
            if result.detail:
                result.detail = redact(result.detail, registry)
            job.result = result
        except Exception as exc:  # e.g. the database stayed locked while taking the lease; never a secret
            logger.exception("On-demand synchronization check for %s could not run", profile.id)
            job.error = redact(f"{type(exc).__name__}: {exc}", registry)[:400]
        finally:
            job.finished_at = clock()
        result = job.result
        try:
            with database.write() as session:
                AuditWriter(session).append(
                    actor=principal.audit_name, actor_role=principal.role, action=AUDIT_ACTION,
                    target_type="connector", target_id=profile.id,
                    outcome="success" if result is not None and result.outcome == "synced" else "rejected",
                    detail={"outcome": result.outcome if result else "error", "status": result.status if result else None,
                            "new": result.accepted if result else 0, "hits": result.hits if result else 0,
                            "replayed": result.replayed if result else 0, "rejected": result.rejected if result else 0},
                    at=job.finished_at,
                )
        except Exception:
            logger.exception("On-demand synchronization check for %s: audit event not written", profile.id)
        logger.info("On-demand synchronization check for %s by %s: %s", profile.id, principal.audit_name,
                    result.outcome if result else "error")


FAILURE_HEADLINES = {
    "disconnected": "Not reachable",
    "auth_failed": "Reached the Indexer, but authentication or read permission failed",
    "tls_error": "TLS certificate verification failed",
    "config_error": "Configuration or response problem",
    "error": "Synchronization failed (internal error)",
}
FAILURE_HINTS = {
    "disconnected": "Check that the SSH tunnel is running and the Wazuh VM is up.",
    "auth_failed": "Check the reader account and its role in Wazuh.",
    "tls_error": "Check tls.ca_file and tls.server_name for this profile.",
    "config_error": "See Integrations & Health for this profile.",
    "error": "See the web service log.",
}


def describe(job: SyncCheck, now: datetime) -> Outcome:
    """What the analyst sees for a check. Reachability comes only from the synchronization run itself."""
    name = job.profile_name
    if job.running:
        seconds = max(0, int((now - job.started_at).total_seconds()))
        return Outcome("info", f"{name}: checking for new logs ({seconds}s)...",
                       "Running one synchronization in the background; this page stays usable.")
    if job.error is not None:
        return Outcome("bad", f"{name}: the check could not run", job.error)
    result = job.result
    if result.outcome == "skipped_lease":
        return Outcome("warn", f"{name}: a synchronization is already running",
                       "The worker (or another check) holds this connector's lease, so no second run was started. "
                       "Its result appears here and in Telemetry sources when it finishes; refresh in a moment.")
    if result.outcome == "synced":
        more = " More alerts are pending; the worker continues on its next tick." if result.backlog else ""
        pipeline = " New alerts are correlated and assessed by the worker on its next tick."
        if result.accepted:
            return Outcome("ok", f"{name}: reachable; {result.accepted} new alert(s) received",
                           f"{result.hits} document(s) read, {result.replayed} already stored, "
                           f"{result.rejected} rejected.{more}{pipeline}")
        if result.hits:
            return Outcome("ok", f"{name}: reachable; no new alerts",
                           f"{result.hits} document(s) read in the overlap window, all already stored.{more}")
        return Outcome("ok", f"{name}: reachable; no new alerts", "The Indexer returned no documents after the cursor.")
    if result.outcome == "failed":
        headline = FAILURE_HEADLINES.get(result.status, "Synchronization failed")
        stored = (f"{result.accepted} new alert(s) from earlier pages were stored before the failure; the cursor "
                  "points after them." if result.accepted else "No new alerts were stored; the cursor is unchanged.")
        return Outcome("bad", f"{name}: {headline}", f"{result.detail or result.status}. {stored} "
                       f"{FAILURE_HINTS.get(result.status, '')}".strip())
    return Outcome("warn", f"{name}: not checked ({result.outcome.replace('_', ' ')})", result.detail)
