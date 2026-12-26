"""SQLAlchemy ORM models for the M1 schema.

Only the tables used in M1 are defined here (decision D1). Later milestones add
their tables through their own Alembic migrations.

Data-integrity rules reflected in the schema:

* ``alerts.raw_record`` holds the original source record exactly as received
  (``raw_format`` says whether it is a CSV row or a JSON document).
* ``(source_index, source_doc_id)`` is unique, so replaying a source never
  creates a second alert for the same record.
* Normalization problems are stored as structured rows in
  ``alert_normalization_issues``; an unconvertible value is never stored as an
  ordinary missing value without such a row.
* Dataset label columns live only in ``alert_dataset_labels``. The ``alerts``
  table has no label columns, and no relationship from ``Alert`` to labels is
  defined, so operational code cannot read labels by accident.
* ``ingestion_runs`` enforces ``rows_read = accepted + replayed + rejected``.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Float,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from socmation.persistence.types import UtcDateTime

NAMING_CONVENTION = {
    "ix": "ix_%(table_name)s_%(column_0_N_name)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}

RAW_FORMATS = ("csv_row", "json")
RUN_STATUSES = ("running", "completed", "failed", "abandoned")
SOURCE_FORMATS = ("csv", "csv+gzip")


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING_CONVENTION)


class IngestionRun(Base):
    """One attempt to ingest one source (in M1: one CSV file).

    ``status``: ``running`` while in progress; ``completed`` or ``failed`` when the
    run ended itself; ``abandoned`` when a later run of the same source found it
    still ``running`` with no activity for longer than the stale threshold (the
    process stopped without finishing). Counters are never changed by abandonment.
    ``last_activity_at`` is updated with every committed batch (heartbeat).
    """

    __tablename__ = "ingestion_runs"
    __table_args__ = (
        CheckConstraint("status IN ('running', 'completed', 'failed', 'abandoned')", name="status"),
        CheckConstraint(
            "rows_read = rows_accepted + rows_replayed + rows_rejected", name="row_accounting"
        ),
        CheckConstraint(
            "rows_read >= 0 AND rows_accepted >= 0 AND rows_replayed >= 0 AND rows_rejected >= 0",
            name="non_negative_counts",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_system: Mapped[str] = mapped_column(String(16), nullable=False)
    source_name: Mapped[str] = mapped_column(Text, nullable=False)
    source_path: Mapped[str] = mapped_column(Text, nullable=False)
    source_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    source_index: Mapped[str | None] = mapped_column(Text, nullable=True, index=True)
    header_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    header_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    mapping_version: Mapped[str] = mapped_column(String(64), nullable=False)
    batch_size: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    rows_read: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    rows_accepted: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    rows_replayed: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    rows_rejected: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    finished_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)
    # Added by migration 0002_m1_closeout.
    source_format: Mapped[str | None] = mapped_column(String(16), nullable=True)
    last_activity_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)


class Alert(Base):
    """Normalized alert with full provenance. Operational fields only; no dataset labels."""

    __tablename__ = "alerts"
    __table_args__ = (
        UniqueConstraint("source_index", "source_doc_id"),
        CheckConstraint("raw_format IN ('csv_row', 'json')", name="raw_format"),
        CheckConstraint("occurrence_count >= 1", name="occurrence_count_positive"),
    )

    alert_uid: Mapped[str] = mapped_column(String(32), primary_key=True)
    # Provenance
    source_system: Mapped[str] = mapped_column(String(16), nullable=False)
    source_index: Mapped[str] = mapped_column(Text, nullable=False)
    source_doc_id: Mapped[str] = mapped_column(Text, nullable=False)
    wazuh_alert_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    event_timestamp: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)
    ingested_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    ingestion_run_id: Mapped[int | None] = mapped_column(
        ForeignKey("ingestion_runs.id"), nullable=True, index=True
    )
    mapping_version: Mapped[str] = mapped_column(String(64), nullable=False)
    # Entities
    agent_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    agent_name: Mapped[str | None] = mapped_column(Text, nullable=True)
    agent_ip: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Rule and model-feature fields
    rule_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    rule_level: Mapped[int | None] = mapped_column(Integer, nullable=True)
    rule_description: Mapped[str | None] = mapped_column(Text, nullable=True)
    rule_groups_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    mitre_ids_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    decoder: Mapped[str | None] = mapped_column(Text, nullable=True)
    location: Mapped[str | None] = mapped_column(Text, nullable=True)
    src_ip: Mapped[str | None] = mapped_column(Text, nullable=True)
    dst_ip: Mapped[str | None] = mapped_column(Text, nullable=True)
    src_user: Mapped[str | None] = mapped_column(Text, nullable=True)
    dst_user: Mapped[str | None] = mapped_column(Text, nullable=True)
    protocol: Mapped[str | None] = mapped_column(Text, nullable=True)
    full_log: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Original record, unchanged
    raw_record: Mapped[str] = mapped_column(Text, nullable=False)
    raw_format: Mapped[str] = mapped_column(String(16), nullable=False)
    # Duplicate suppression and correlation (M3). These are the only alert columns
    # that may change after insertion; a database trigger (migration 0004) refuses
    # updates to every provenance, raw-record and normalized column, and deletes.
    fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    is_duplicate_of: Mapped[str | None] = mapped_column(ForeignKey("alerts.alert_uid"), nullable=True)
    occurrence_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("1"))
    group_id: Mapped[int | None] = mapped_column(ForeignKey("alert_groups.id"), nullable=True, index=True)


class AlertNormalizationIssue(Base):
    """A source value that could not be converted during normalization.

    ``affects_scoring`` is true when the field is a model feature; such an alert
    must not be scored (M2), and the value must not be treated as missing.
    """

    __tablename__ = "alert_normalization_issues"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_uid: Mapped[str] = mapped_column(ForeignKey("alerts.alert_uid"), nullable=False, index=True)
    field: Mapped[str] = mapped_column(String(64), nullable=False)
    source_field: Mapped[str] = mapped_column(Text, nullable=False)
    code: Mapped[str] = mapped_column(String(64), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    source_value: Mapped[str | None] = mapped_column(Text, nullable=True)
    affects_scoring: Mapped[bool] = mapped_column(Boolean, nullable=False)


class AlertDatasetLabels(Base):
    """Dataset labels copied verbatim from the source (evaluation only, never operational).

    ``target`` and ``original_label`` are the dataset's own labels. They are not
    verified maliciousness and must not influence prioritization or case decisions.
    """

    __tablename__ = "alert_dataset_labels"

    alert_uid: Mapped[str] = mapped_column(ForeignKey("alerts.alert_uid"), primary_key=True)
    scenario: Mapped[str | None] = mapped_column(Text, nullable=True)
    duplicate_group_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    original_label: Mapped[str | None] = mapped_column(Text, nullable=True)
    target: Mapped[str | None] = mapped_column(Text, nullable=True)


class IngestionRejection(Base):
    """A source row that could not become an alert, with the exact row text and reason."""

    __tablename__ = "ingestion_rejections"
    __table_args__ = (UniqueConstraint("source_index", "row_number"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ingestion_run_id: Mapped[int] = mapped_column(ForeignKey("ingestion_runs.id"), nullable=False, index=True)
    source_index: Mapped[str] = mapped_column(Text, nullable=False)
    row_number: Mapped[int] = mapped_column(Integer, nullable=False)
    raw_record: Mapped[str] = mapped_column(Text, nullable=False)
    field: Mapped[str | None] = mapped_column(Text, nullable=True)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)


class AlertAssessment(Base):
    """One assessment of one alert for one model set and one priority-config version (M2).

    Separate, never-merged fields: Wazuh severity (``wazuh_severity``), model output
    (``ml_predictions``), feature coverage and OOD status (``coverage``,
    ``in_distribution``), and the final ``priority``. Rows are never updated;
    a new model set or priority configuration adds a new row, so history is kept.
    """

    __tablename__ = "alert_assessments"
    __table_args__ = (
        UniqueConstraint("alert_uid", "model_set_id", "priority_config_version"),
        CheckConstraint("scoring_status IN ('scored', 'not_scoreable')", name="scoring_status"),
        CheckConstraint("priority IN ('P1', 'P2', 'P3', 'P4')", name="priority"),
        CheckConstraint("coverage IS NULL OR (coverage >= 0 AND coverage <= 5)", name="coverage_range"),
        CheckConstraint("score_spread IS NULL OR (score_spread >= 0 AND score_spread <= 1)", name="spread_range"),
        CheckConstraint(
            "(scoring_status = 'scored' AND coverage IS NOT NULL AND in_distribution IS NOT NULL "
            "AND models_agree IS NOT NULL AND score_spread IS NOT NULL AND not_scoreable_reasons_json IS NULL) "
            "OR (scoring_status = 'not_scoreable' AND coverage IS NULL AND in_distribution IS NULL "
            "AND models_agree IS NULL AND score_spread IS NULL AND not_scoreable_reasons_json IS NOT NULL)",
            name="status_fields",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_uid: Mapped[str] = mapped_column(ForeignKey("alerts.alert_uid"), nullable=False, index=True)
    model_set_id: Mapped[str] = mapped_column(String(64), nullable=False)
    priority_config_version: Mapped[str] = mapped_column(String(64), nullable=False)
    assessed_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    scoring_status: Mapped[str] = mapped_column(String(16), nullable=False)
    not_scoreable_reasons_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    primary_model: Mapped[str] = mapped_column(String(64), nullable=False)
    coverage: Mapped[int | None] = mapped_column(Integer, nullable=True)
    in_distribution: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    coverage_detail_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    models_agree: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    score_spread: Mapped[float | None] = mapped_column(Float, nullable=True)
    disagreeing_models_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    wazuh_severity: Mapped[int | None] = mapped_column(Integer, nullable=True)
    priority: Mapped[str] = mapped_column(String(2), nullable=False)
    priority_points: Mapped[float] = mapped_column(Float, nullable=False)
    priority_breakdown_json: Mapped[str] = mapped_column(Text, nullable=False)
    queue: Mapped[str] = mapped_column(String(64), nullable=False)


class MlPrediction(Base):
    """One model's output within one assessment. ``probability`` is P(class 1); ``decision`` is predict()."""

    __tablename__ = "ml_predictions"
    __table_args__ = (
        UniqueConstraint("assessment_id", "model_name"),
        CheckConstraint("probability >= 0 AND probability <= 1", name="probability_range"),
        CheckConstraint("decision IN (0, 1)", name="decision_values"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("alert_assessments.id"), nullable=False, index=True)
    alert_uid: Mapped[str] = mapped_column(ForeignKey("alerts.alert_uid"), nullable=False, index=True)
    model_name: Mapped[str] = mapped_column(String(64), nullable=False)
    artifact_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    probability: Mapped[float] = mapped_column(Float, nullable=False)
    decision: Mapped[int] = mapped_column(Integer, nullable=False)
    is_primary: Mapped[bool] = mapped_column(Boolean, nullable=False)


class AlertGroup(Base):
    """Correlated alerts sharing a correlation key within one fixed window (M3).

    A group with ``correlation_key`` NULL holds a single alert that had no
    complete key strategy; such alerts are never grouped with others.
    """

    __tablename__ = "alert_groups"
    __table_args__ = (
        UniqueConstraint("config_version", "correlation_key", "window_start"),
        CheckConstraint("alert_count >= 1", name="alert_count_positive"),
        CheckConstraint("first_seen <= last_activity", name="time_order"),
        CheckConstraint(
            "(correlation_key IS NULL AND key_strategy_json IS NULL AND alert_count = 1) "
            "OR (correlation_key IS NOT NULL AND key_strategy_json IS NOT NULL)",
            name="key_consistency",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    config_version: Mapped[str] = mapped_column(String(64), nullable=False)
    correlation_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    key_strategy_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    window_start: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    window_end: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    first_seen: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    last_activity: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    alert_count: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)


class AlertProcessing(Base):
    """One row per alert processed by M3: which time was used and why it was or was not a duplicate or grouped."""

    __tablename__ = "alert_processing"
    __table_args__ = (
        CheckConstraint("time_basis IN ('event_timestamp', 'ingested_at')", name="time_basis"),
        CheckConstraint("dedup_status IN ('original', 'duplicate', 'ineligible')", name="dedup_status"),
        CheckConstraint("group_status IN ('grouped', 'own_group', 'not_grouped_duplicate')", name="group_status"),
        CheckConstraint(
            "(dedup_status = 'ineligible' AND dedup_window_start IS NULL) "
            "OR (dedup_status != 'ineligible' AND dedup_window_start IS NOT NULL)",
            name="dedup_window",
        ),
        CheckConstraint(
            "(dedup_status = 'duplicate') = (group_status = 'not_grouped_duplicate')", name="duplicate_not_grouped"
        ),
    )

    alert_uid: Mapped[str] = mapped_column(ForeignKey("alerts.alert_uid"), primary_key=True)
    config_version: Mapped[str] = mapped_column(String(64), nullable=False)
    processed_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    time_basis: Mapped[str] = mapped_column(String(16), nullable=False)
    reference_time: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    dedup_status: Mapped[str] = mapped_column(String(16), nullable=False)
    dedup_reason: Mapped[str] = mapped_column(Text, nullable=False)
    dedup_window_start: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)
    group_status: Mapped[str] = mapped_column(String(32), nullable=False)
    correlation_reason: Mapped[str] = mapped_column(Text, nullable=False)


class AlertEnrichment(Base):
    """One enrichment value from an authorized local source. Absent data produces no row."""

    __tablename__ = "alert_enrichments"
    __table_args__ = (UniqueConstraint("alert_uid", "source", "attribute"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_uid: Mapped[str] = mapped_column(ForeignKey("alerts.alert_uid"), nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(32), nullable=False)
    attribute: Mapped[str] = mapped_column(String(64), nullable=False)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    source_ref: Mapped[str] = mapped_column(Text, nullable=False)
    recorded_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)


ROLES = ("l1", "lead", "admin")
CASE_STATUSES = ("new", "open", "investigating", "escalated", "resolved", "closed")
ACTIVE_CASE_STATUSES = ("new", "open", "investigating", "escalated")
DISPOSITIONS = ("true_positive", "benign_true_positive", "false_positive", "duplicate", "insufficient_information")
_ACTIVE_SQL = "status IN ('new', 'open', 'investigating', 'escalated')"


class User(Base):
    """Application user (M4). Only an argon2 hash of the password is stored."""

    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("role IN ('l1', 'lead', 'admin')", name="role"),
        CheckConstraint("username = lower(username) AND length(username) >= 3", name="username_canonical"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    display_name: Mapped[str] = mapped_column(Text, nullable=False)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    role: Mapped[str] = mapped_column(String(16), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    last_login_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)


class Case(Base):
    """An investigation (M4). Distinct from alerts, duplicates and correlation groups.

    A correlation group is never a case by itself; a case exists only when a
    configured criterion is met or an analyst creates one. At most one active
    case exists per correlation key (partial unique index). ``disposition`` is
    an analyst decision; automation never sets it.
    """

    __tablename__ = "cases"
    __table_args__ = (
        CheckConstraint(
            "status IN ('new', 'open', 'investigating', 'escalated', 'resolved', 'closed')", name="status"
        ),
        CheckConstraint("priority IN ('P1', 'P2', 'P3', 'P4')", name="priority"),
        CheckConstraint(
            "disposition IS NULL OR disposition IN ('true_positive', 'benign_true_positive', 'false_positive', "
            "'duplicate', 'insufficient_information')",
            name="disposition",
        ),
        CheckConstraint("status NOT IN ('resolved', 'closed') OR disposition IS NOT NULL", name="resolved_has_disposition"),
        CheckConstraint("status != 'escalated' OR escalation_target IS NOT NULL", name="escalated_has_target"),
        CheckConstraint("origin IN ('automatic', 'manual')", name="origin"),
        CheckConstraint("alert_count >= 0", name="alert_count"),
        Index(
            "uq_cases_one_active_per_key",
            "correlation_key",
            unique=True,
            sqlite_where=text(f"correlation_key IS NOT NULL AND {_ACTIVE_SQL}"),
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    priority: Mapped[str] = mapped_column(String(2), nullable=False)
    correlation_key: Mapped[str | None] = mapped_column(Text, nullable=True, index=True)
    origin: Mapped[str] = mapped_column(String(16), nullable=False)
    disposition: Mapped[str | None] = mapped_column(String(32), nullable=True)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    escalation_target: Mapped[str | None] = mapped_column(Text, nullable=True)
    assignee_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True, index=True)
    previous_case_id: Mapped[int | None] = mapped_column(ForeignKey("cases.id"), nullable=True)
    merged_into_case_id: Mapped[int | None] = mapped_column(ForeignKey("cases.id"), nullable=True)
    alert_count: Mapped[int] = mapped_column(Integer, nullable=False)
    last_alert_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)
    created_by: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)


class CaseAlert(Base):
    """An alert attached to a case. An alert belongs to at most one case."""

    __tablename__ = "case_alerts"

    alert_uid: Mapped[str] = mapped_column(ForeignKey("alerts.alert_uid"), primary_key=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), nullable=False, index=True)
    attached_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    attached_by: Mapped[str] = mapped_column(Text, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)


class CaseGroup(Base):
    """A correlation group linked to a case. A group can relate to successive cases over time."""

    __tablename__ = "case_groups"
    __table_args__ = (UniqueConstraint("case_id", "group_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), nullable=False, index=True)
    group_id: Mapped[int] = mapped_column(ForeignKey("alert_groups.id"), nullable=False, index=True)
    linked_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)


class CaseTransition(Base):
    """Every case status change (Requirement 12.3). Append-only."""

    __tablename__ = "case_transitions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), nullable=False, index=True)
    from_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    to_status: Mapped[str] = mapped_column(String(16), nullable=False)
    actor: Mapped[str] = mapped_column(Text, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    detail_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)


class CaseEvent(Base):
    """Case history other than status changes: creation, attachments, assignment, priority. Append-only."""

    __tablename__ = "case_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), nullable=False, index=True)
    event_type: Mapped[str] = mapped_column(String(32), nullable=False)
    actor: Mapped[str] = mapped_column(Text, nullable=False)
    detail_json: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)


class CaseEvaluation(Base):
    """The case engine's decision for one alert (processed once). Append-only."""

    __tablename__ = "case_evaluations"
    __table_args__ = (
        CheckConstraint(
            "outcome IN ('created_case', 'attached', 'already_attached', 'not_qualifying', 'duplicate_alert')",
            name="outcome",
        ),
    )

    alert_uid: Mapped[str] = mapped_column(ForeignKey("alerts.alert_uid"), primary_key=True)
    evaluated_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    assessment_id: Mapped[int | None] = mapped_column(ForeignKey("alert_assessments.id"), nullable=True)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    case_id: Mapped[int | None] = mapped_column(ForeignKey("cases.id"), nullable=True)
    reason: Mapped[str] = mapped_column(Text, nullable=False)


class AuditEvent(Base):
    """Append-only, hash-chained audit trail (Requirements 19.1-19.3)."""

    __tablename__ = "audit_events"
    __table_args__ = (CheckConstraint("outcome IN ('success', 'rejected', 'denied')", name="outcome"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    actor: Mapped[str] = mapped_column(Text, nullable=False)
    actor_role: Mapped[str] = mapped_column(String(16), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    target_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    outcome: Mapped[str] = mapped_column(String(16), nullable=False)
    detail_json: Mapped[str] = mapped_column(Text, nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)


EVIDENCE_TYPES = ("alert", "enrichment", "note", "file_reference", "external_reference")
TASK_STATUSES = ("open", "in_progress", "done", "cancelled")
RISK_CLASSES = ("A", "B", "C", "D")


class CaseEvidence(Base):
    """Evidence attached to a case (M5). Append-only; ``content_sha256`` allows integrity verification."""

    __tablename__ = "case_evidence"
    __table_args__ = (
        CheckConstraint(
            "evidence_type IN ('alert', 'enrichment', 'note', 'file_reference', 'external_reference')", name="type"
        ),
        CheckConstraint("source IN ('system', 'analyst')", name="source"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), nullable=False, index=True)
    evidence_type: Mapped[str] = mapped_column(String(32), nullable=False)
    source: Mapped[str] = mapped_column(String(16), nullable=False)
    content_ref: Mapped[str] = mapped_column(Text, nullable=False)
    content_json: Mapped[str] = mapped_column(Text, nullable=False)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    created_by: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)


class CaseTask(Base):
    """Investigation task on a case (M5). ``required`` tasks must be done or cancelled before resolution."""

    __tablename__ = "case_tasks"
    __table_args__ = (
        CheckConstraint("status IN ('open', 'in_progress', 'done', 'cancelled')", name="status"),
        CheckConstraint("origin IN ('template', 'analyst', 'workflow', 'approval')", name="origin"),
        CheckConstraint("(status = 'done') = (completed_at IS NOT NULL AND completed_by IS NOT NULL)", name="completion"),
        CheckConstraint("status != 'cancelled' OR cancel_reason IS NOT NULL", name="cancel_reason"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), nullable=False, index=True)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    required: Mapped[bool] = mapped_column(Boolean, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    origin: Mapped[str] = mapped_column(String(16), nullable=False)
    template_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    approval_request_id: Mapped[int | None] = mapped_column(ForeignKey("approval_requests.id"), nullable=True)
    assignee_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_by: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    completed_by: Mapped[str | None] = mapped_column(Text, nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)
    cancel_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False)


class DomainEvent(Base):
    """Outbox of domain events, written in the same transaction as the change (M5)."""

    __tablename__ = "domain_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    case_id: Mapped[int | None] = mapped_column(ForeignKey("cases.id"), nullable=True, index=True)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    processed_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)


class PlaybookRun(Base):
    __tablename__ = "playbook_runs"
    __table_args__ = (
        UniqueConstraint("playbook_id", "domain_event_id"),
        CheckConstraint("status IN ('completed', 'failed', 'halted')", name="status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    playbook_id: Mapped[str] = mapped_column(String(64), nullable=False)
    domain_event_id: Mapped[int] = mapped_column(ForeignKey("domain_events.id"), nullable=False, index=True)
    case_id: Mapped[int | None] = mapped_column(ForeignKey("cases.id"), nullable=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    started_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    finished_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)


class ActionRun(Base):
    """One action of one playbook run. ``idempotency_key`` is unique: an action never runs twice."""

    __tablename__ = "action_runs"
    __table_args__ = (
        CheckConstraint("risk_class IN ('A', 'B', 'C', 'D')", name="risk_class"),
        CheckConstraint(
            "status IN ('executed', 'approval_requested', 'skipped_kill_switch', 'failed', 'not_run')", name="status"
        ),
        CheckConstraint("risk_class != 'D' OR status != 'executed'", name="class_d_never_executed"),
        CheckConstraint("actor = 'system'", name="system_actor"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    playbook_run_id: Mapped[int] = mapped_column(ForeignKey("playbook_runs.id"), nullable=False, index=True)
    position: Mapped[int] = mapped_column(Integer, nullable=False)
    action_name: Mapped[str] = mapped_column(String(64), nullable=False)
    risk_class: Mapped[str] = mapped_column(String(1), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    inputs_json: Mapped[str] = mapped_column(Text, nullable=False)
    outputs_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    actor: Mapped[str] = mapped_column(String(16), nullable=False)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)


class ApprovalRequest(Base):
    """Approval for a restricted (Risk Class D) action. SOCmation never performs the action itself."""

    __tablename__ = "approval_requests"
    __table_args__ = (
        CheckConstraint("status IN ('pending', 'approved', 'rejected', 'expired')", name="status"),
        CheckConstraint(
            "(status IN ('approved', 'rejected')) = (decided_by_user_id IS NOT NULL AND decided_at IS NOT NULL)",
            name="decision_metadata",
        ),
        CheckConstraint(
            "requester_user_id IS NULL OR decided_by_user_id IS NULL OR requester_user_id != decided_by_user_id",
            name="separation_of_duties",
        ),
        CheckConstraint("status != 'approved' OR manual_task_id IS NOT NULL", name="approved_has_task"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), nullable=False, index=True)
    action_name: Mapped[str] = mapped_column(String(64), nullable=False)
    params_json: Mapped[str] = mapped_column(Text, nullable=False)
    justification: Mapped[str] = mapped_column(Text, nullable=False)
    requested_by: Mapped[str] = mapped_column(Text, nullable=False)
    requester_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    action_run_id: Mapped[int | None] = mapped_column(ForeignKey("action_runs.id"), nullable=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    decided_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    decision_comment: Mapped[str | None] = mapped_column(Text, nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)
    manual_task_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)


class Notification(Base):
    """In-app notification (M5). ``dedup_key`` is unique, so one event never notifies a user twice."""

    __tablename__ = "notifications"
    __table_args__ = (
        CheckConstraint("status IN ('pending', 'delivered', 'failed', 'suppressed')", name="status"),
        CheckConstraint("status != 'delivered' OR delivered_at IS NOT NULL", name="delivered_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    recipient_user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    notification_type: Mapped[str] = mapped_column(String(64), nullable=False)
    case_id: Mapped[int | None] = mapped_column(ForeignKey("cases.id"), nullable=True)
    approval_request_id: Mapped[int | None] = mapped_column(ForeignKey("approval_requests.id"), nullable=True)
    subject: Mapped[str] = mapped_column(Text, nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    dedup_key: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    channel: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    delivered_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)
    read_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)


CONNECTOR_STATUSES = (
    "pending_first_sync", "connecting", "current", "delayed", "no_data", "disconnected", "auth_failed",
    "tls_error", "config_error", "error",
)


class ConnectorState(Base):
    """Synchronization state of one connector profile (M6). Mutable; one row per profile.

    The cursor is the ``search_after`` sort position of the last committed alert
    and is changed only in the transaction that commits that alert's page.
    ``lease_owner``/``lease_expires_at`` serialize synchronization runs.
    """

    __tablename__ = "connector_state"
    __table_args__ = (
        CheckConstraint("status IN (" + ", ".join(f"'{s}'" for s in CONNECTOR_STATUSES) + ")", name="status"),
        CheckConstraint("consecutive_failures >= 0", name="failures_non_negative"),
        CheckConstraint("(lease_owner IS NULL) = (lease_expires_at IS NULL)", name="lease_pair"),
    )

    profile_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    integration_type: Mapped[str] = mapped_column(String(16), nullable=False)
    endpoint: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    status_detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    tls_insecure: Mapped[bool] = mapped_column(Boolean, nullable=False)
    cursor_sort_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    cursor_event_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    cursor_index: Mapped[str | None] = mapped_column(Text, nullable=True)
    cursor_doc_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_attempt_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)
    last_success_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_error_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)
    consecutive_failures: Mapped[int] = mapped_column(Integer, nullable=False)
    next_attempt_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)
    lease_owner: Mapped[str | None] = mapped_column(Text, nullable=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)
    alerts_ingested: Mapped[int] = mapped_column(Integer, nullable=False)
    manager_status: Mapped[str | None] = mapped_column(String(24), nullable=True)
    manager_detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    manager_checked_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)
    agents_known: Mapped[int | None] = mapped_column(Integer, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)


class ConnectorRejection(Base):
    """A source document that cannot become an alert (no usable ``_source``). Append-only (M6)."""

    __tablename__ = "connector_rejections"
    __table_args__ = (UniqueConstraint("source_index", "source_doc_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    profile_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    ingestion_run_id: Mapped[int] = mapped_column(ForeignKey("ingestion_runs.id"), nullable=False, index=True)
    source_index: Mapped[str] = mapped_column(Text, nullable=False)
    source_doc_id: Mapped[str] = mapped_column(Text, nullable=False)
    raw_record: Mapped[str] = mapped_column(Text, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)


class WazuhAgent(Base):
    """Agent inventory read from the Wazuh Server API (M6). A cache: rows are refreshed, never deleted."""

    __tablename__ = "wazuh_agents"

    profile_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    agent_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str | None] = mapped_column(Text, nullable=True)
    ip: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    os_name: Mapped[str | None] = mapped_column(Text, nullable=True)
    os_version: Mapped[str | None] = mapped_column(Text, nullable=True)
    agent_version: Mapped[str | None] = mapped_column(Text, nullable=True)
    node_name: Mapped[str | None] = mapped_column(Text, nullable=True)
    groups_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_keep_alive: Mapped[str | None] = mapped_column(Text, nullable=True)
    registered_at: Mapped[str | None] = mapped_column(Text, nullable=True)
    in_inventory: Mapped[bool] = mapped_column(Boolean, nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    fetched_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)


M6_TABLES = ("connector_state", "connector_rejections", "wazuh_agents")
M5_TABLES = (
    "case_evidence", "case_tasks", "domain_events", "playbook_runs", "action_runs", "approval_requests", "notifications",
)


M1_TABLES = (
    "ingestion_runs",
    "alerts",
    "alert_normalization_issues",
    "alert_dataset_labels",
    "ingestion_rejections",
)
M2_TABLES = ("alert_assessments", "ml_predictions")
M3_TABLES = ("alert_groups", "alert_processing", "alert_enrichments")
M4_TABLES = (
    "users", "cases", "case_alerts", "case_groups", "case_transitions", "case_events", "case_evaluations",
    "audit_events",
)
# Alert columns that M3 may set after insertion; everything else is immutable.
ALERT_MUTABLE_COLUMNS = ("fingerprint", "is_duplicate_of", "occurrence_count", "group_id")
