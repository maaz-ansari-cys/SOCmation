"""Repositories: the only code that reads and writes the application tables.

Repositories never commit. Callers run them inside ``Database.write()`` (atomic)
or ``Database.read()``. Issues, labels, rejections and assessments are
append-only. Alerts are append-only except for the M3 linkage columns
(``fingerprint``, ``is_duplicate_of``, ``occurrence_count``, ``group_id``), which
only ``CorrelationRepository`` sets; from migration 0004 the database itself
refuses any other alert update and any alert deletion.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import func, insert, select, type_coerce, update
from sqlalchemy.orm import Session

from socmation.ingestion.records import NormalizedRecord
from socmation.persistence.models import (
    ACTIVE_CASE_STATUSES,
    Alert,
    AlertAssessment,
    AlertDatasetLabels,
    AlertEnrichment,
    AlertGroup,
    AlertNormalizationIssue,
    AlertProcessing,
    Case,
    CaseAlert,
    CaseEvaluation,
    CaseEvent,
    CaseGroup,
    CaseTransition,
    IngestionRejection,
    IngestionRun,
    MlPrediction,
)
from socmation.persistence.types import UtcDateTime

# SQLite allows 32766 bound parameters per statement; keep IN lists well below that.
_IN_CHUNK = 900


def _chunks(items: Sequence, size: int = _IN_CHUNK) -> Iterable[Sequence]:
    for start in range(0, len(items), size):
        yield items[start : start + size]


def new_alert_uid() -> str:
    return uuid.uuid4().hex


@dataclass(frozen=True)
class RejectionInput:
    row_number: int
    raw_record: str
    field: str | None
    reason: str


class AlertRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def existing_doc_ids(self, source_index: str, doc_ids: Sequence[str]) -> set[str]:
        found: set[str] = set()
        for chunk in _chunks(list(doc_ids)):
            rows = self.session.execute(
                select(Alert.source_doc_id).where(Alert.source_index == source_index, Alert.source_doc_id.in_(chunk))
            )
            found.update(rows.scalars())
        return found

    def add_many(
        self, records: Sequence[NormalizedRecord], *, ingested_at: datetime, ingestion_run_id: int | None
    ) -> list[str]:
        """Insert alerts with their issues and dataset labels. Returns the new alert_uids.

        Raises ``IntegrityError`` if an alert with the same (source_index,
        source_doc_id) already exists; callers check ``existing_doc_ids`` first.
        """
        if not records:
            return []
        uids = [new_alert_uid() for _ in records]
        alert_rows, issue_rows, label_rows = [], [], []
        for uid, record in zip(uids, records):
            a = record.alert
            alert_rows.append(
                {
                    "alert_uid": uid,
                    "source_system": a.source_system,
                    "source_index": a.source_index,
                    "source_doc_id": a.source_doc_id,
                    "wazuh_alert_id": a.wazuh_alert_id,
                    "event_timestamp": a.event_timestamp,
                    "ingested_at": ingested_at,
                    "ingestion_run_id": ingestion_run_id,
                    "mapping_version": a.mapping_version,
                    "agent_id": a.agent_id,
                    "agent_name": a.agent_name,
                    "agent_ip": a.agent_ip,
                    "rule_id": a.rule_id,
                    "rule_level": a.rule_level,
                    "rule_description": a.rule_description,
                    "rule_groups_json": a.rule_groups_json,
                    "mitre_ids_json": a.mitre_ids_json,
                    "decoder": a.decoder,
                    "location": a.location,
                    "src_ip": a.src_ip,
                    "dst_ip": a.dst_ip,
                    "src_user": a.src_user,
                    "dst_user": a.dst_user,
                    "protocol": a.protocol,
                    "full_log": a.full_log,
                    "raw_record": a.raw_record,
                    "raw_format": a.raw_format,
                }
            )
            for issue in a.issues:
                issue_rows.append(
                    {
                        "alert_uid": uid,
                        "field": issue.field,
                        "source_field": issue.source_field,
                        "code": issue.code,
                        "message": issue.message,
                        "source_value": issue.source_value,
                        "affects_scoring": issue.affects_scoring,
                    }
                )
            if record.dataset_labels is not None:
                labels = record.dataset_labels
                label_rows.append(
                    {
                        "alert_uid": uid,
                        "scenario": labels.scenario,
                        "duplicate_group_id": labels.duplicate_group_id,
                        "original_label": labels.original_label,
                        "target": labels.target,
                    }
                )
        self.session.execute(insert(Alert), alert_rows)
        if issue_rows:
            self.session.execute(insert(AlertNormalizationIssue), issue_rows)
        if label_rows:
            self.session.execute(insert(AlertDatasetLabels), label_rows)
        return uids

    def get(self, alert_uid: str) -> Alert | None:
        return self.session.get(Alert, alert_uid)

    def get_by_source(self, source_index: str, source_doc_id: str) -> Alert | None:
        return self.session.execute(
            select(Alert).where(Alert.source_index == source_index, Alert.source_doc_id == source_doc_id)
        ).scalar_one_or_none()

    def list_by_source(self, source_index: str) -> list[Alert]:
        rows = self.session.execute(select(Alert).where(Alert.source_index == source_index))
        alerts = list(rows.scalars())
        alerts.sort(key=lambda alert: int(alert.source_doc_id) if alert.source_doc_id.isdigit() else alert.source_doc_id)
        return alerts

    def count(self, source_index: str | None = None) -> int:
        statement = select(func.count()).select_from(Alert)
        if source_index is not None:
            statement = statement.where(Alert.source_index == source_index)
        return int(self.session.execute(statement).scalar_one())

    def issues_for(self, alert_uid: str) -> list[AlertNormalizationIssue]:
        rows = self.session.execute(
            select(AlertNormalizationIssue)
            .where(AlertNormalizationIssue.alert_uid == alert_uid)
            .order_by(AlertNormalizationIssue.id)
        )
        return list(rows.scalars())

    def has_scoring_issues(self, alert_uid: str) -> bool:
        statement = select(func.count()).where(
            AlertNormalizationIssue.alert_uid == alert_uid, AlertNormalizationIssue.affects_scoring.is_(True)
        )
        return int(self.session.execute(statement).scalar_one()) > 0


class DatasetLabelRepository:
    """Read access to dataset labels, kept apart from operational alert queries (evaluation only)."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def get(self, alert_uid: str) -> AlertDatasetLabels | None:
        return self.session.get(AlertDatasetLabels, alert_uid)

    def count(self) -> int:
        return int(self.session.execute(select(func.count()).select_from(AlertDatasetLabels)).scalar_one())


class RejectionRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def existing_row_numbers(self, source_index: str, row_numbers: Sequence[int]) -> set[int]:
        found: set[int] = set()
        for chunk in _chunks(list(row_numbers)):
            rows = self.session.execute(
                select(IngestionRejection.row_number).where(
                    IngestionRejection.source_index == source_index, IngestionRejection.row_number.in_(chunk)
                )
            )
            found.update(rows.scalars())
        return found

    def add_many(
        self, rejections: Sequence[RejectionInput], *, source_index: str, ingestion_run_id: int, created_at: datetime
    ) -> None:
        if not rejections:
            return
        self.session.execute(
            insert(IngestionRejection),
            [
                {
                    "ingestion_run_id": ingestion_run_id,
                    "source_index": source_index,
                    "row_number": r.row_number,
                    "raw_record": r.raw_record,
                    "field": r.field,
                    "reason": r.reason,
                    "created_at": created_at,
                }
                for r in rejections
            ],
        )

    def list_for_source(self, source_index: str) -> list[IngestionRejection]:
        rows = self.session.execute(
            select(IngestionRejection)
            .where(IngestionRejection.source_index == source_index)
            .order_by(IngestionRejection.row_number)
        )
        return list(rows.scalars())

    def list_for_run(self, run_id: int) -> list[IngestionRejection]:
        rows = self.session.execute(
            select(IngestionRejection)
            .where(IngestionRejection.ingestion_run_id == run_id)
            .order_by(IngestionRejection.row_number)
        )
        return list(rows.scalars())


@dataclass(frozen=True)
class PredictionInput:
    model_name: str
    artifact_sha256: str
    probability: float
    decision: int
    is_primary: bool


@dataclass(frozen=True)
class AssessmentInput:
    alert_uid: str
    scoring_status: str
    not_scoreable_reasons_json: str | None
    primary_model: str
    coverage: int | None
    in_distribution: bool | None
    coverage_detail_json: str | None
    models_agree: bool | None
    score_spread: float | None
    disagreeing_models_json: str | None
    wazuh_severity: int | None
    priority: str
    priority_points: float
    priority_breakdown_json: str
    queue: str
    predictions: tuple[PredictionInput, ...] = ()


class AssessmentRepository:
    """Alert assessments and model predictions (M2). Append-only: rows are never updated or deleted.

    Queries here read only operational tables; dataset labels are never joined.
    """

    def __init__(self, session: Session) -> None:
        self.session = session

    def pending_alerts(self, model_set_id: str, priority_config_version: str, limit: int) -> list[Alert]:
        """Alerts without an assessment for this model set and priority-config version."""
        assessed = (
            select(AlertAssessment.id)
            .where(
                AlertAssessment.alert_uid == Alert.alert_uid,
                AlertAssessment.model_set_id == model_set_id,
                AlertAssessment.priority_config_version == priority_config_version,
            )
            .exists()
        )
        rows = self.session.execute(
            select(Alert).where(~assessed).order_by(Alert.ingested_at, Alert.alert_uid).limit(limit)
        )
        return list(rows.scalars())

    def scoring_issues_for(self, alert_uids: Sequence[str]) -> dict[str, list[AlertNormalizationIssue]]:
        found: dict[str, list[AlertNormalizationIssue]] = {}
        for chunk in _chunks(list(alert_uids)):
            rows = self.session.execute(
                select(AlertNormalizationIssue)
                .where(
                    AlertNormalizationIssue.alert_uid.in_(chunk), AlertNormalizationIssue.affects_scoring.is_(True)
                )
                .order_by(AlertNormalizationIssue.id)
            )
            for issue in rows.scalars():
                found.setdefault(issue.alert_uid, []).append(issue)
        return found

    def existing_for(self, alert_uids: Sequence[str], model_set_id: str, priority_config_version: str) -> set[str]:
        found: set[str] = set()
        for chunk in _chunks(list(alert_uids)):
            rows = self.session.execute(
                select(AlertAssessment.alert_uid).where(
                    AlertAssessment.alert_uid.in_(chunk),
                    AlertAssessment.model_set_id == model_set_id,
                    AlertAssessment.priority_config_version == priority_config_version,
                )
            )
            found.update(rows.scalars())
        return found

    def add_many(
        self, items: Sequence[AssessmentInput], *, model_set_id: str, priority_config_version: str, assessed_at: datetime
    ) -> list[int]:
        ids: list[int] = []
        for item in items:
            assessment = AlertAssessment(
                alert_uid=item.alert_uid,
                model_set_id=model_set_id,
                priority_config_version=priority_config_version,
                assessed_at=assessed_at,
                scoring_status=item.scoring_status,
                not_scoreable_reasons_json=item.not_scoreable_reasons_json,
                primary_model=item.primary_model,
                coverage=item.coverage,
                in_distribution=item.in_distribution,
                coverage_detail_json=item.coverage_detail_json,
                models_agree=item.models_agree,
                score_spread=item.score_spread,
                disagreeing_models_json=item.disagreeing_models_json,
                wazuh_severity=item.wazuh_severity,
                priority=item.priority,
                priority_points=item.priority_points,
                priority_breakdown_json=item.priority_breakdown_json,
                queue=item.queue,
            )
            self.session.add(assessment)
            self.session.flush()
            ids.append(assessment.id)
            if item.predictions:
                self.session.execute(
                    insert(MlPrediction),
                    [
                        {
                            "assessment_id": assessment.id,
                            "alert_uid": item.alert_uid,
                            "model_name": p.model_name,
                            "artifact_sha256": p.artifact_sha256,
                            "probability": p.probability,
                            "decision": p.decision,
                            "is_primary": p.is_primary,
                        }
                        for p in item.predictions
                    ],
                )
        return ids

    def history_for(self, alert_uid: str) -> list[AlertAssessment]:
        rows = self.session.execute(
            select(AlertAssessment).where(AlertAssessment.alert_uid == alert_uid).order_by(AlertAssessment.id)
        )
        return list(rows.scalars())

    def get_for(self, alert_uid: str, model_set_id: str, priority_config_version: str) -> AlertAssessment | None:
        return self.session.execute(
            select(AlertAssessment).where(
                AlertAssessment.alert_uid == alert_uid,
                AlertAssessment.model_set_id == model_set_id,
                AlertAssessment.priority_config_version == priority_config_version,
            )
        ).scalar_one_or_none()

    def predictions_for(self, assessment_id: int) -> list[MlPrediction]:
        rows = self.session.execute(
            select(MlPrediction).where(MlPrediction.assessment_id == assessment_id).order_by(MlPrediction.id)
        )
        return list(rows.scalars())

    def count(self) -> int:
        return int(self.session.execute(select(func.count()).select_from(AlertAssessment)).scalar_one())

    def prediction_count(self) -> int:
        return int(self.session.execute(select(func.count()).select_from(MlPrediction)).scalar_one())


class CorrelationRepository:
    """M3 duplicate links, groups, processing records and enrichments.

    Writes to ``alerts`` touch only the M3 linkage columns; the database refuses
    any other alert update. Dataset labels are never read.
    """

    def __init__(self, session: Session) -> None:
        self.session = session

    @staticmethod
    def reference_time_expression():
        return func.coalesce(Alert.event_timestamp, Alert.ingested_at)

    def pending_alerts(self, limit: int) -> list[Alert]:
        processed = select(AlertProcessing.alert_uid).where(AlertProcessing.alert_uid == Alert.alert_uid).exists()
        rows = self.session.execute(
            select(Alert).where(~processed).order_by(self.reference_time_expression(), Alert.alert_uid).limit(limit)
        )
        return list(rows.scalars())

    def find_primary(self, fingerprint: str, window_start: datetime, config_version: str) -> str | None:
        row = self.session.execute(
            select(Alert.alert_uid)
            .join(AlertProcessing, AlertProcessing.alert_uid == Alert.alert_uid)
            .where(
                Alert.fingerprint == fingerprint,
                Alert.is_duplicate_of.is_(None),
                AlertProcessing.dedup_status == "original",
                AlertProcessing.dedup_window_start == window_start,
                AlertProcessing.config_version == config_version,
            )
            .order_by(AlertProcessing.reference_time, Alert.alert_uid)
            .limit(1)
        ).scalar_one_or_none()
        return row

    def mark_original(self, alert_uid: str, fingerprint: str) -> None:
        self.session.execute(update(Alert).where(Alert.alert_uid == alert_uid).values(fingerprint=fingerprint))

    def mark_duplicate(self, alert_uid: str, fingerprint: str, primary_uid: str) -> None:
        self.session.execute(
            update(Alert).where(Alert.alert_uid == alert_uid).values(fingerprint=fingerprint, is_duplicate_of=primary_uid)
        )
        self.session.execute(
            update(Alert).where(Alert.alert_uid == primary_uid).values(occurrence_count=Alert.occurrence_count + 1)
        )

    def find_group(self, config_version: str, correlation_key: str, window_start: datetime) -> AlertGroup | None:
        return self.session.execute(
            select(AlertGroup).where(
                AlertGroup.config_version == config_version,
                AlertGroup.correlation_key == correlation_key,
                AlertGroup.window_start == window_start,
            )
        ).scalar_one_or_none()

    def create_group(
        self,
        *,
        config_version: str,
        correlation_key: str | None,
        key_strategy: Sequence[str] | None,
        window_start: datetime,
        window_end: datetime,
        first_alert_time: datetime,
        created_at: datetime,
    ) -> AlertGroup:
        group = AlertGroup(
            config_version=config_version,
            correlation_key=correlation_key,
            key_strategy_json=json.dumps(list(key_strategy)) if key_strategy is not None else None,
            window_start=window_start,
            window_end=window_end,
            first_seen=first_alert_time,
            last_activity=first_alert_time,
            alert_count=1,
            created_at=created_at,
        )
        self.session.add(group)
        self.session.flush()
        return group

    def add_to_group(self, group: AlertGroup, alert_time: datetime) -> None:
        group.alert_count += 1
        group.first_seen = min(group.first_seen, alert_time)
        group.last_activity = max(group.last_activity, alert_time)
        self.session.flush()

    def set_group(self, alert_uid: str, group_id: int) -> None:
        self.session.execute(update(Alert).where(Alert.alert_uid == alert_uid).values(group_id=group_id))

    def add_processing(self, row: AlertProcessing) -> None:
        self.session.add(row)
        self.session.flush()

    def add_enrichments(self, alert_uid: str, values: Sequence, recorded_at: datetime) -> None:
        if not values:
            return
        self.session.execute(
            insert(AlertEnrichment),
            [
                {
                    "alert_uid": alert_uid,
                    "source": v.source,
                    "attribute": v.attribute,
                    "value": v.value,
                    "source_ref": v.source_ref,
                    "recorded_at": recorded_at,
                }
                for v in values
            ],
        )

    def history(self, field: str, value: str, before: datetime) -> tuple[int, datetime | None]:
        """Stored alerts with ``field == value`` and a reference time strictly before ``before``."""
        column = getattr(Alert, field)
        reference = type_coerce(self.reference_time_expression(), UtcDateTime())
        row = self.session.execute(
            select(func.count(), type_coerce(func.min(reference), UtcDateTime())).where(column == value, reference < before)
        ).one()
        return int(row[0]), row[1]

    # ------------------------------------------------------------------ reads

    def processing_for(self, alert_uid: str) -> AlertProcessing | None:
        return self.session.get(AlertProcessing, alert_uid)

    def group(self, group_id: int) -> AlertGroup | None:
        return self.session.get(AlertGroup, group_id)

    def group_members(self, group_id: int) -> list[Alert]:
        rows = self.session.execute(select(Alert).where(Alert.group_id == group_id).order_by(Alert.alert_uid))
        return list(rows.scalars())

    def duplicates_of(self, alert_uid: str) -> list[Alert]:
        rows = self.session.execute(select(Alert).where(Alert.is_duplicate_of == alert_uid).order_by(Alert.alert_uid))
        return list(rows.scalars())

    def enrichments_for(self, alert_uid: str) -> list[AlertEnrichment]:
        rows = self.session.execute(
            select(AlertEnrichment).where(AlertEnrichment.alert_uid == alert_uid).order_by(AlertEnrichment.id)
        )
        return list(rows.scalars())

    def group_count(self) -> int:
        return int(self.session.execute(select(func.count()).select_from(AlertGroup)).scalar_one())

    def processed_count(self) -> int:
        return int(self.session.execute(select(func.count()).select_from(AlertProcessing)).scalar_one())


class CaseRepository:
    """Cases, their alerts, groups, history and engine evaluations (M4). History tables are append-only."""

    def __init__(self, session: Session) -> None:
        self.session = session

    # ------------------------------------------------------------------ cases

    def get(self, case_id: int) -> Case | None:
        return self.session.get(Case, case_id)

    def active_for_key(self, correlation_key: str) -> Case | None:
        return self.session.execute(
            select(Case).where(Case.correlation_key == correlation_key, Case.status.in_(ACTIVE_CASE_STATUSES))
        ).scalar_one_or_none()

    def latest_inactive_for_key(self, correlation_key: str) -> Case | None:
        return self.session.execute(
            select(Case)
            .where(Case.correlation_key == correlation_key, Case.status.not_in(ACTIVE_CASE_STATUSES))
            .order_by(Case.id.desc())
            .limit(1)
        ).scalar_one_or_none()

    def add(self, case: Case) -> Case:
        self.session.add(case)
        self.session.flush()
        return case

    def list(self, *, statuses: Sequence[str] | None = None) -> list[Case]:
        statement = select(Case).order_by(Case.id)
        if statuses:
            statement = statement.where(Case.status.in_(list(statuses)))
        return list(self.session.execute(statement).scalars())

    # ------------------------------------------------------------------ alerts and groups

    def case_of_alert(self, alert_uid: str) -> int | None:
        return self.session.execute(select(CaseAlert.case_id).where(CaseAlert.alert_uid == alert_uid)).scalar_one_or_none()

    def attach(self, case_id: int, alert_uid: str, *, at: datetime, by: str, reason: str) -> None:
        self.session.add(CaseAlert(alert_uid=alert_uid, case_id=case_id, attached_at=at, attached_by=by, reason=reason))
        self.session.flush()

    def move_alerts(self, from_case_id: int, to_case_id: int) -> list[str]:
        uids = list(self.session.execute(select(CaseAlert.alert_uid).where(CaseAlert.case_id == from_case_id)).scalars())
        if uids:
            self.session.execute(update(CaseAlert).where(CaseAlert.case_id == from_case_id).values(case_id=to_case_id))
        return uids

    def link_group(self, case_id: int, group_id: int, *, at: datetime) -> bool:
        exists = self.session.execute(
            select(CaseGroup.id).where(CaseGroup.case_id == case_id, CaseGroup.group_id == group_id)
        ).first()
        if exists:
            return False
        self.session.add(CaseGroup(case_id=case_id, group_id=group_id, linked_at=at))
        self.session.flush()
        return True

    def alerts_of(self, case_id: int) -> list[CaseAlert]:
        rows = self.session.execute(
            select(CaseAlert).where(CaseAlert.case_id == case_id).order_by(CaseAlert.attached_at, CaseAlert.alert_uid)
        )
        return list(rows.scalars())

    def groups_of(self, case_id: int) -> list[int]:
        rows = self.session.execute(select(CaseGroup.group_id).where(CaseGroup.case_id == case_id).order_by(CaseGroup.id))
        return list(rows.scalars())

    def unattached_group_members(self, group_id: int) -> list[Alert]:
        attached = select(CaseAlert.alert_uid).where(CaseAlert.alert_uid == Alert.alert_uid).exists()
        rows = self.session.execute(
            select(Alert)
            .where(Alert.group_id == group_id, Alert.is_duplicate_of.is_(None), ~attached)
            .order_by(Alert.alert_uid)
        )
        return list(rows.scalars())

    # ------------------------------------------------------------------ history

    def add_transition(self, row: CaseTransition) -> None:
        self.session.add(row)
        self.session.flush()

    def add_event(self, case_id: int, event_type: str, actor: str, detail: dict, at: datetime) -> None:
        self.session.add(
            CaseEvent(case_id=case_id, event_type=event_type, actor=actor, detail_json=json.dumps(detail, sort_keys=True), created_at=at)
        )
        self.session.flush()

    def transitions_of(self, case_id: int) -> list[CaseTransition]:
        rows = self.session.execute(select(CaseTransition).where(CaseTransition.case_id == case_id).order_by(CaseTransition.id))
        return list(rows.scalars())

    def events_of(self, case_id: int) -> list[CaseEvent]:
        rows = self.session.execute(select(CaseEvent).where(CaseEvent.case_id == case_id).order_by(CaseEvent.id))
        return list(rows.scalars())

    # ------------------------------------------------------------------ engine

    def pending_evaluation(self, limit: int) -> list[tuple[Alert, AlertProcessing]]:
        """Alerts processed by M3 and assessed by M2 that the case engine has not evaluated yet."""
        evaluated = select(CaseEvaluation.alert_uid).where(CaseEvaluation.alert_uid == Alert.alert_uid).exists()
        assessed = select(AlertAssessment.id).where(AlertAssessment.alert_uid == Alert.alert_uid).exists()
        rows = self.session.execute(
            select(Alert, AlertProcessing)
            .join(AlertProcessing, AlertProcessing.alert_uid == Alert.alert_uid)
            .where(~evaluated, assessed)
            .order_by(AlertProcessing.reference_time, Alert.alert_uid)
            .limit(limit)
        )
        return [(row[0], row[1]) for row in rows]

    def latest_assessment(self, alert_uid: str) -> AlertAssessment | None:
        return self.session.execute(
            select(AlertAssessment).where(AlertAssessment.alert_uid == alert_uid).order_by(AlertAssessment.id.desc()).limit(1)
        ).scalar_one_or_none()

    def add_evaluation(self, row: CaseEvaluation) -> None:
        self.session.add(row)
        self.session.flush()

    def evaluation_for(self, alert_uid: str) -> CaseEvaluation | None:
        return self.session.get(CaseEvaluation, alert_uid)


class IngestionRunRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def start(
        self,
        *,
        source_system: str,
        source_name: str,
        source_path: str,
        mapping_version: str,
        batch_size: int,
        started_at: datetime,
        source_sha256: str | None = None,
        source_index: str | None = None,
        source_format: str | None = None,
    ) -> IngestionRun:
        run = IngestionRun(
            source_system=source_system,
            source_name=source_name,
            source_path=source_path,
            source_sha256=source_sha256,
            source_index=source_index,
            source_format=source_format,
            mapping_version=mapping_version,
            batch_size=batch_size,
            status="running",
            rows_read=0,
            rows_accepted=0,
            rows_replayed=0,
            rows_rejected=0,
            started_at=started_at,
            last_activity_at=started_at,
        )
        self.session.add(run)
        self.session.flush()
        return run

    def set_header(self, run_id: int, header_text: str, header: Sequence[str], *, at: datetime) -> None:
        self.session.execute(
            update(IngestionRun)
            .where(IngestionRun.id == run_id)
            .values(header_text=header_text, header_json=json.dumps(list(header)), last_activity_at=at)
        )

    def add_counts(self, run_id: int, *, accepted: int, replayed: int, rejected: int, at: datetime) -> None:
        """Increment counters atomically with the batch that produced them, and record activity."""
        self.session.execute(
            update(IngestionRun)
            .where(IngestionRun.id == run_id)
            .values(
                rows_read=IngestionRun.rows_read + accepted + replayed + rejected,
                rows_accepted=IngestionRun.rows_accepted + accepted,
                rows_replayed=IngestionRun.rows_replayed + replayed,
                rows_rejected=IngestionRun.rows_rejected + rejected,
                last_activity_at=at,
            )
        )

    def finish(self, run_id: int, *, status: str, finished_at: datetime, error: str | None = None) -> None:
        """End a run that is still ``running``. A run already finished or abandoned is left unchanged."""
        if status not in ("completed", "failed"):
            raise ValueError(f"invalid final status {status!r}")
        self.session.execute(
            update(IngestionRun)
            .where(IngestionRun.id == run_id, IngestionRun.status == "running")
            .values(status=status, finished_at=finished_at, error=error, last_activity_at=finished_at)
        )

    def abandon_stale_runs(
        self, source_index: str, *, inactive_since: datetime, now: datetime, detected_by_run_id: int
    ) -> tuple[list[int], list[int]]:
        """Mark earlier ``running`` runs of a source with no activity since ``inactive_since`` as abandoned.

        Only ``status``, ``finished_at`` and ``error`` change. Counters and every
        alert or rejection the run committed are left exactly as they are.
        Returns (abandoned run ids, run ids still treated as active).
        """
        rows = self.session.execute(
            select(IngestionRun.id, IngestionRun.last_activity_at).where(
                IngestionRun.source_index == source_index,
                IngestionRun.status == "running",
                IngestionRun.id != detected_by_run_id,
            ).order_by(IngestionRun.id)
        ).all()
        abandoned, active = [], []
        for run_id, last_activity in rows:
            if last_activity >= inactive_since:
                active.append(run_id)
                continue
            self.session.execute(
                update(IngestionRun)
                .where(IngestionRun.id == run_id, IngestionRun.status == "running")
                .values(
                    status="abandoned",
                    finished_at=now,
                    error=(
                        f"abandoned: run did not finish; last activity {last_activity.isoformat()}; "
                        f"detected by run {detected_by_run_id}. Committed rows and counts are unchanged."
                    ),
                )
            )
            abandoned.append(run_id)
        return abandoned, active

    def get(self, run_id: int) -> IngestionRun | None:
        return self.session.get(IngestionRun, run_id)

    def list_for_source(self, source_index: str) -> list[IngestionRun]:
        rows = self.session.execute(
            select(IngestionRun).where(IngestionRun.source_index == source_index).order_by(IngestionRun.id)
        )
        return list(rows.scalars())
