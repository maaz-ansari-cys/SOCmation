"""M2: alert assessments (coverage, model agreement, priority) and per-model predictions.

New tables only; no existing table is altered.

Revision ID: 0003_m2_assessment
Revises: 0002_m1_closeout
Create Date: 2026-12-11
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0003_m2_assessment"
down_revision = "0002_m1_closeout"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "alert_assessments",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("alert_uid", sa.String(length=32), nullable=False),
        sa.Column("model_set_id", sa.String(length=64), nullable=False),
        sa.Column("priority_config_version", sa.String(length=64), nullable=False),
        sa.Column("assessed_at", sa.String(length=32), nullable=False),
        sa.Column("scoring_status", sa.String(length=16), nullable=False),
        sa.Column("not_scoreable_reasons_json", sa.Text(), nullable=True),
        sa.Column("primary_model", sa.String(length=64), nullable=False),
        sa.Column("coverage", sa.Integer(), nullable=True),
        sa.Column("in_distribution", sa.Boolean(), nullable=True),
        sa.Column("coverage_detail_json", sa.Text(), nullable=True),
        sa.Column("models_agree", sa.Boolean(), nullable=True),
        sa.Column("score_spread", sa.Float(), nullable=True),
        sa.Column("disagreeing_models_json", sa.Text(), nullable=True),
        sa.Column("wazuh_severity", sa.Integer(), nullable=True),
        sa.Column("priority", sa.String(length=2), nullable=False),
        sa.Column("priority_points", sa.Float(), nullable=False),
        sa.Column("priority_breakdown_json", sa.Text(), nullable=False),
        sa.Column("queue", sa.String(length=64), nullable=False),
        sa.CheckConstraint(
            "scoring_status IN ('scored', 'not_scoreable')", name=op.f("ck_alert_assessments_scoring_status")
        ),
        sa.CheckConstraint("priority IN ('P1', 'P2', 'P3', 'P4')", name=op.f("ck_alert_assessments_priority")),
        sa.CheckConstraint(
            "coverage IS NULL OR (coverage >= 0 AND coverage <= 5)", name=op.f("ck_alert_assessments_coverage_range")
        ),
        sa.CheckConstraint(
            "score_spread IS NULL OR (score_spread >= 0 AND score_spread <= 1)",
            name=op.f("ck_alert_assessments_spread_range"),
        ),
        sa.CheckConstraint(
            "(scoring_status = 'scored' AND coverage IS NOT NULL AND in_distribution IS NOT NULL "
            "AND models_agree IS NOT NULL AND score_spread IS NOT NULL AND not_scoreable_reasons_json IS NULL) "
            "OR (scoring_status = 'not_scoreable' AND coverage IS NULL AND in_distribution IS NULL "
            "AND models_agree IS NULL AND score_spread IS NULL AND not_scoreable_reasons_json IS NOT NULL)",
            name=op.f("ck_alert_assessments_status_fields"),
        ),
        sa.ForeignKeyConstraint(
            ["alert_uid"], ["alerts.alert_uid"], name=op.f("fk_alert_assessments_alert_uid_alerts")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_alert_assessments")),
        sa.UniqueConstraint(
            "alert_uid",
            "model_set_id",
            "priority_config_version",
            name=op.f("uq_alert_assessments_alert_uid_model_set_id_priority_config_version"),
        ),
    )
    op.create_index(op.f("ix_alert_assessments_alert_uid"), "alert_assessments", ["alert_uid"], unique=False)

    op.create_table(
        "ml_predictions",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("assessment_id", sa.Integer(), nullable=False),
        sa.Column("alert_uid", sa.String(length=32), nullable=False),
        sa.Column("model_name", sa.String(length=64), nullable=False),
        sa.Column("artifact_sha256", sa.String(length=64), nullable=False),
        sa.Column("probability", sa.Float(), nullable=False),
        sa.Column("decision", sa.Integer(), nullable=False),
        sa.Column("is_primary", sa.Boolean(), nullable=False),
        sa.CheckConstraint("probability >= 0 AND probability <= 1", name=op.f("ck_ml_predictions_probability_range")),
        sa.CheckConstraint("decision IN (0, 1)", name=op.f("ck_ml_predictions_decision_values")),
        sa.ForeignKeyConstraint(
            ["assessment_id"], ["alert_assessments.id"], name=op.f("fk_ml_predictions_assessment_id_alert_assessments")
        ),
        sa.ForeignKeyConstraint(["alert_uid"], ["alerts.alert_uid"], name=op.f("fk_ml_predictions_alert_uid_alerts")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ml_predictions")),
        sa.UniqueConstraint("assessment_id", "model_name", name=op.f("uq_ml_predictions_assessment_id_model_name")),
    )
    op.create_index(op.f("ix_ml_predictions_assessment_id"), "ml_predictions", ["assessment_id"], unique=False)
    op.create_index(op.f("ix_ml_predictions_alert_uid"), "ml_predictions", ["alert_uid"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_ml_predictions_alert_uid"), table_name="ml_predictions")
    op.drop_index(op.f("ix_ml_predictions_assessment_id"), table_name="ml_predictions")
    op.drop_table("ml_predictions")
    op.drop_index(op.f("ix_alert_assessments_alert_uid"), table_name="alert_assessments")
    op.drop_table("alert_assessments")
