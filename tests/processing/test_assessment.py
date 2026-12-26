"""Assessment service end to end: database, real models, persistence, idempotency, isolation (tasks 9.1-13)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone

import pytest
from sqlalchemy import event, func, select

from socmation.config.settings import PriorityConfig
from socmation.ingestion.csv_ingest import CsvIngestionService
from socmation.ingestion.records import RAW_FORMAT_CSV, NormalizedAlert, NormalizedRecord
from socmation.persistence.models import AlertAssessment, MlPrediction
from socmation.persistence.repositories import AlertRepository, AssessmentRepository
from socmation.processing.assessment import AlertAssessmentService
from tests.conftest import PROJECT_ROOT
from tests.dbsupport import make_database, row_text, write_text
from tests.probes import EXPECTED_SCORES, TOLERANCES

pytestmark = pytest.mark.real_models

HEADER = ["rule_level", "rule_id", "rule_groups", "decoder", "event_name", "protocol", "scenario", "original_label", "target"]
ROWS = {
    "A": ["5", "31101", '["web", "accesslog", "attack"]', "web-accesslog", "Web server 400 error code.", "GET"],
    "B": ["3", "52507", '["clamd", "freshclam", "virus"]', "freshclam", "ClamAV database update", ""],
    "C": ["7", "550", '["ossec", "syscheck", "syscheck_entry_modified", "syscheck_file"]', "syscheck_integrity_changed", "Integrity checksum changed.", ""],
    "D": ["10", "5712", '["syslog", "sshd", "authentication_failures"]', "sshd", "sshd: brute force trying to get access to the system. Non existent user.", ""],
    "E": ["3", "99999", '["custom"]', "web-accesslog", "Custom event", "GET"],
    "BAD_LEVEL": ["high", "31101", '["web", "accesslog", "attack"]', "web-accesslog", "Web server 400 error code.", "GET"],
    "BAD_GROUPS": ["9", "31101", "['web']", "web-accesslog", "Web server 400 error code.", "GET"],
    "NO_RULE_ID": ["5", "", '["web", "accesslog", "attack"]', "web-accesslog", "Web server 400 error code.", "GET"],
    "NO_DECODER": ["5", "31101", '["web", "accesslog", "attack"]', "", "Web server 400 error code.", "GET"],
    "RARE_PROTOCOL": ["5", "31101", '["web", "accesslog", "attack"]', "web-accesslog", "Web server 400 error code.", "DELETE"],
}
ORDER = list(ROWS)


class Clock:
    def __init__(self):
        self.now = datetime(2026, 12, 11, 15, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.now


@pytest.fixture()
def db(tmp_path):
    database = make_database(tmp_path / "m2.db")
    yield database
    database.dispose()


def _ingest(db, tmp_path, rows=ROWS, labels=("fox", "false_positive", "0"), name="probes.csv"):
    lines = [row_text(HEADER)] + [row_text(values + list(labels)) for values in rows.values()]
    path = write_text(tmp_path / name, "\n".join(lines) + "\n")
    summary = CsvIngestionService(db).ingest(path)
    assert summary.status == "completed"
    with db.read() as session:
        alerts = AlertRepository(session).list_by_source(summary.source_index)
    return {key: alert.alert_uid for key, alert in zip(rows, alerts)}


def _service(db, real_registry, config=None, batch_size=4):
    return AlertAssessmentService(db, real_registry, config or PriorityConfig(), batch_size=batch_size, clock=Clock())


def _load(db, service, uid):
    with db.read() as session:
        repo = AssessmentRepository(session)
        assessment = repo.get_for(uid, service.model_set_id, service.config_version)
        predictions = repo.predictions_for(assessment.id) if assessment else []
    return assessment, {p.model_name: p for p in predictions}


# ----------------------------------------------------------------------------- end to end (checkpoint 13)


def test_end_to_end_csv_to_assessment(db, tmp_path, real_registry):
    uids = _ingest(db, tmp_path)
    service = _service(db, real_registry)
    summary = service.assess_pending()
    assert (summary.assessed, summary.scored, summary.not_scoreable) == (10, 8, 2)
    assert summary.out_of_distribution == 4  # C, D, E, NO_RULE_ID
    assert summary.batches == 3

    expected = {
        "A": ("scored", 5, True, "P3", "triage_review"),
        "B": ("scored", 5, True, "P4", "low_priority_review"),
        "C": ("scored", 1, False, "P3", "triage_review"),
        "D": ("scored", 2, False, "P2", "case_candidate"),
        "E": ("scored", 2, False, "P4", "low_priority_review"),
        "BAD_LEVEL": ("not_scoreable", None, None, "P4", "triage_review"),
        "BAD_GROUPS": ("not_scoreable", None, None, "P3", "triage_review"),
        "NO_RULE_ID": ("scored", 4, False, "P4", "low_priority_review"),
        "NO_DECODER": ("scored", 5, True, "P3", "triage_review"),
        "RARE_PROTOCOL": ("scored", 5, True, "P3", "triage_review"),
    }
    for key, (status, coverage, in_distribution, priority, queue) in expected.items():
        assessment, predictions = _load(db, service, uids[key])
        assert (assessment.scoring_status, assessment.coverage, assessment.in_distribution) == (status, coverage, in_distribution), key
        assert (assessment.priority, assessment.queue) == (priority, queue), key
        assert len(predictions) == (3 if status == "scored" else 0), key

    for key in "ABCDE":
        assessment, predictions = _load(db, service, uids[key])
        for name, prediction in predictions.items():
            assert abs(prediction.probability - EXPECTED_SCORES[key][name]) <= TOLERANCES[key]
        assert predictions["logistic_regression"].is_primary and not predictions["decision_tree"].is_primary


def test_fields_stay_distinct_and_explained(db, tmp_path, real_registry):
    uids = _ingest(db, tmp_path)
    service = _service(db, real_registry)
    service.assess_pending()

    d, d_predictions = _load(db, service, uids["D"])
    breakdown = json.loads(d.priority_breakdown_json)
    factors = {f["name"]: f for f in breakdown["factors"]}
    assert d.wazuh_severity == 10 and factors["wazuh_severity"]["points"] == 50
    assert d_predictions["logistic_regression"].probability == pytest.approx(0.534, abs=5e-4)
    assert d_predictions["logistic_regression"].decision == 1
    assert not d.in_distribution and d.coverage == 2
    assert factors["model_score"]["applied"] is False and factors["model_score"]["points"] == 0
    assert factors["model_score"]["inputs"]["primary_probability"] == d_predictions["logistic_regression"].probability
    assert not d.models_agree and json.loads(d.disagreeing_models_json) == ["decision_tree", "random_forest"]
    probabilities = [p.probability for p in d_predictions.values()]
    assert d.score_spread == max(probabilities) - min(probabilities)
    assert d.priority == breakdown["priority"] == "P2" and d.priority_points == breakdown["total_points"] == 50.0
    assert sum(f["points"] for f in breakdown["factors"]) == d.priority_points
    assert factors["asset_criticality"]["available"] is False and factors["group_size"]["available"] is False

    detail = json.loads(d.coverage_detail_json)
    assert detail["unseen"] == ["rule_id", "rule_groups", "event_name"] and detail["coverage"] == 2


def test_disagreement_does_not_suppress_primary_factor(db, tmp_path, real_registry):
    uids = _ingest(db, tmp_path)
    service = _service(db, real_registry)
    service.assess_pending()
    assessment, predictions = _load(db, service, uids["NO_DECODER"])  # decoder imputed to 'Unknown'
    assert assessment.in_distribution and not assessment.models_agree
    assert json.loads(assessment.disagreeing_models_json) == ["decision_tree"]
    model = {f["name"]: f for f in json.loads(assessment.priority_breakdown_json)["factors"]}["model_score"]
    assert model["applied"] and model["points"] == pytest.approx(25 * predictions["logistic_regression"].probability)


def test_rare_category_is_recorded_as_infrequent(db, tmp_path, real_registry):
    uids = _ingest(db, tmp_path)
    service = _service(db, real_registry)
    service.assess_pending()
    assessment, _ = _load(db, service, uids["RARE_PROTOCOL"])
    detail = json.loads(assessment.coverage_detail_json)
    assert detail["infrequent"] == ["protocol"] and detail["unseen"] == [] and assessment.in_distribution


def test_missing_rule_id_is_scored_but_out_of_distribution(db, tmp_path, real_registry):
    uids = _ingest(db, tmp_path)
    service = _service(db, real_registry)
    service.assess_pending()
    assessment, predictions = _load(db, service, uids["NO_RULE_ID"])
    detail = json.loads(assessment.coverage_detail_json)
    assert assessment.scoring_status == "scored" and not assessment.in_distribution
    assert detail["unseen"] == ["rule_id"] and detail["features"]["rule_id"]["missing"] is True
    assert len(predictions) == 3


# ----------------------------------------------------------------------------- not scoreable


def test_not_scoreable_alerts_are_persisted_with_reasons_and_never_reach_models(db, tmp_path, real_registry, monkeypatch):
    uids = _ingest(db, tmp_path)
    service = _service(db, real_registry)
    seen_frames = []
    for model in real_registry.models():
        original = model.pipeline.predict_proba

        def spy(frame, _original=original):
            seen_frames.append(frame.copy())
            return _original(frame)

        monkeypatch.setattr(model.pipeline, "predict_proba", spy)
    service.assess_pending()

    passed_levels = {value for frame in seen_frames for value in frame["rule_level"].tolist()}
    passed_groups = {value for frame in seen_frames for value in frame["rule_groups"].tolist()}
    assert sum(len(f) for f in seen_frames) == 3 * 8  # only the 8 scoreable alerts, once per model
    assert 9.0 not in passed_levels  # BAD_GROUPS (level 9) was never sent
    assert "['web']" not in passed_groups

    bad, predictions = _load(db, service, uids["BAD_LEVEL"])
    reasons = json.loads(bad.not_scoreable_reasons_json)
    assert predictions == {}
    assert reasons == [{
        "source": "normalization_issue", "field": "rule_level", "source_field": "rule_level",
        "code": "invalid_integer", "message": "rule_level: must contain only the decimal digits 0-9",
    }]
    assert (bad.coverage, bad.in_distribution, bad.models_agree, bad.score_spread) == (None, None, None, None)
    assert bad.wazuh_severity is None and bad.queue == "triage_review"
    breakdown = json.loads(bad.priority_breakdown_json)
    assert "not scoreable" in breakdown["queue_reason"]
    assert {f["name"]: f for f in breakdown["factors"]}["model_score"]["applied"] is False

    groups, _ = _load(db, service, uids["BAD_GROUPS"])
    assert groups.wazuh_severity == 9 and groups.priority == "P3"  # severity still counts
    assert json.loads(groups.not_scoreable_reasons_json)[0]["field"] == "rule_groups_json"


def test_adapter_rejection_marks_alert_not_scoreable(db, real_registry):
    alert = NormalizedAlert(
        source_system="csv", source_index="csv:manual", source_doc_id="1", raw_record="x", raw_format=RAW_FORMAT_CSV,
        mapping_version="test", rule_level=5, rule_id="31101", rule_groups_json='{"not": "a list"}',
        decoder="web-accesslog", rule_description="d", protocol="GET",
    )
    with db.write() as session:
        (uid,) = AlertRepository(session).add_many([NormalizedRecord(alert)], ingested_at=Clock()(), ingestion_run_id=None)
    service = _service(db, real_registry)
    assert service.assess_pending().not_scoreable == 1
    assessment, predictions = _load(db, service, uid)
    reason = json.loads(assessment.not_scoreable_reasons_json)[0]
    assert assessment.scoring_status == "not_scoreable" and predictions == {}
    assert (reason["source"], reason["field"], reason["code"]) == ("adapter_rejection", "rule_groups", "adapter_rejected")


# ----------------------------------------------------------------------------- idempotency, history, rollback


def test_reprocessing_is_idempotent(db, tmp_path, real_registry):
    _ingest(db, tmp_path)
    service = _service(db, real_registry)
    first = service.assess_pending()
    second = service.assess_pending()
    third = _service(db, real_registry).assess_pending()
    assert first.assessed == 10 and second.assessed == third.assessed == 0
    with db.read() as session:
        assert AssessmentRepository(session).count() == 10
        assert AssessmentRepository(session).prediction_count() == 24


def test_reingesting_the_same_file_creates_no_new_assessments(db, tmp_path, real_registry):
    _ingest(db, tmp_path)
    service = _service(db, real_registry)
    service.assess_pending()
    summary = CsvIngestionService(db).ingest(tmp_path / "probes.csv")
    assert summary.rows_replayed == 10
    assert service.assess_pending().assessed == 0


def test_new_priority_config_adds_history_and_keeps_old_assessments(db, tmp_path, real_registry):
    uids = _ingest(db, tmp_path)
    original = _service(db, real_registry)
    original.assess_pending()
    changed = _service(db, real_registry, PriorityConfig(model_score_weight=40))
    assert changed.config_version != original.config_version
    assert changed.assess_pending().assessed == 10
    with db.read() as session:
        repo = AssessmentRepository(session)
        history = repo.history_for(uids["A"])
        assert repo.count() == 20
    assert [h.priority_config_version for h in history] == [original.config_version, changed.config_version]
    assert history[0].priority_points == pytest.approx(15 + 25 * 0.99990, abs=1e-3)
    assert history[1].priority_points == pytest.approx(15 + 40 * 0.99990, abs=1e-3)
    assert history[0].priority == "P3" and history[1].priority == "P2"


def test_failed_batch_rolls_back_and_rerun_completes(db, tmp_path, real_registry, monkeypatch):
    _ingest(db, tmp_path)
    service = _service(db, real_registry, batch_size=4)
    original = AssessmentRepository.add_many
    calls = {"n": 0}

    def failing(self, *args, **kwargs):
        calls["n"] += 1
        result = original(self, *args, **kwargs)
        if calls["n"] == 2:
            raise RuntimeError("injected failure after insert")
        return result

    monkeypatch.setattr(AssessmentRepository, "add_many", failing)
    with pytest.raises(RuntimeError):
        service.assess_pending()
    with db.read() as session:
        assert AssessmentRepository(session).count() == 4  # only batch 1
        predictions = AssessmentRepository(session).prediction_count()
        assigned = session.execute(select(func.count(func.distinct(MlPrediction.assessment_id)))).scalar_one()
    assert predictions == 3 * assigned  # no orphan or partial prediction rows

    monkeypatch.undo()
    summary = service.assess_pending()
    assert summary.assessed == 6
    with db.read() as session:
        assert AssessmentRepository(session).count() == 10
        assert AssessmentRepository(session).prediction_count() == 24


def test_assessments_are_unique_per_alert_model_set_and_config(db, tmp_path, real_registry):
    uids = _ingest(db, tmp_path, rows={"A": ROWS["A"]})
    service = _service(db, real_registry)
    service.assess_pending()
    with db.read() as session:
        alerts = [AlertRepository(session).get(uids["A"])]
    items = service.assess_batch(alerts, {})
    from sqlalchemy.exc import IntegrityError

    with pytest.raises(IntegrityError):
        with db.write() as session:
            AssessmentRepository(session).add_many(
                items, model_set_id=service.model_set_id, priority_config_version=service.config_version,
                assessed_at=Clock()(),
            )


# ----------------------------------------------------------------------------- dataset label isolation


def test_assessment_never_queries_dataset_labels(db, tmp_path, real_registry):
    _ingest(db, tmp_path)
    statements = []
    listener = lambda conn, cursor, statement, *args: statements.append(statement)  # noqa: E731
    event.listen(db.engine, "before_cursor_execute", listener)
    try:
        _service(db, real_registry).assess_pending()
    finally:
        event.remove(db.engine, "before_cursor_execute", listener)
    assert statements and not [s for s in statements if "alert_dataset_labels" in s]
    for label in ("original_label", "scenario", "duplicate_group_id"):
        assert not [s for s in statements if label in s]


def test_label_values_do_not_change_assessments(db, tmp_path, real_registry):
    positive = _ingest(db, tmp_path, labels=("fox", "true_positive", "1"), name="pos.csv")
    negative = _ingest(db, tmp_path, labels=("wilson", "false_positive", "0"), name="neg.csv")
    service = _service(db, real_registry)
    service.assess_pending()
    exact = ("scoring_status", "coverage", "in_distribution", "coverage_detail_json", "models_agree",
             "disagreeing_models_json", "wazuh_severity", "priority", "priority_points", "priority_breakdown_json", "queue")
    for key in ROWS:
        a, a_pred = _load(db, service, positive[key])
        b, b_pred = _load(db, service, negative[key])
        assert {c: getattr(a, c) for c in exact} == {c: getattr(b, c) for c in exact}, key
        # The Random Forest (n_jobs=2) can differ in the last floating-point digit between identical
        # calls (M0 finding), so probabilities and the spread are compared within 1e-12.
        if a.score_spread is not None:
            assert abs(a.score_spread - b.score_spread) <= 1e-12, key
        assert set(a_pred) == set(b_pred)
        for name in a_pred:
            assert a_pred[name].decision == b_pred[name].decision, key
            assert abs(a_pred[name].probability - b_pred[name].probability) <= 1e-12, key


# ----------------------------------------------------------------------------- CLI


def test_assess_cli(tmp_path):
    db_path = tmp_path / "cli.db"
    database = make_database(db_path)
    _ingest(database, tmp_path)
    database.dispose()
    command = [sys.executable, "-m", "socmation.processing.assess_cli", "--database", str(db_path), "--batch-size", "3"]
    first = subprocess.run(command, capture_output=True, text=True, cwd=PROJECT_ROOT, timeout=300)
    assert first.returncode == 0, first.stdout + first.stderr
    assert "assessed         10" in first.stdout and "not scoreable  2" in first.stdout
    assert "out of distr.  4" in first.stdout and "P2               1" in first.stdout
    second = subprocess.run(command, capture_output=True, text=True, cwd=PROJECT_ROOT, timeout=300)
    assert second.returncode == 0 and "assessed         0" in second.stdout


def test_assess_cli_refuses_missing_database(tmp_path):
    result = subprocess.run(
        [sys.executable, "-m", "socmation.processing.assess_cli", "--database", str(tmp_path / "none.db")],
        capture_output=True, text=True, cwd=PROJECT_ROOT, timeout=300,
    )
    assert result.returncode == 2 and "does not exist" in result.stdout
