"""M1 baseline: alerts, normalization issues, dataset labels, ingestion runs and rejections.

Only M1 tables are created (decision D1). Later milestones add their tables in
their own migrations.

Revision ID: 0001_m1_baseline
Revises:
Create Date: 2026-12-11
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0001_m1_baseline"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ingestion_runs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("source_system", sa.String(length=16), nullable=False),
        sa.Column("source_name", sa.Text(), nullable=False),
        sa.Column("source_path", sa.Text(), nullable=False),
        sa.Column("source_sha256", sa.String(length=64), nullable=True),
        sa.Column("source_index", sa.Text(), nullable=True),
        sa.Column("header_text", sa.Text(), nullable=True),
        sa.Column("header_json", sa.Text(), nullable=True),
        sa.Column("mapping_version", sa.String(length=64), nullable=False),
        sa.Column("batch_size", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("rows_read", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("rows_accepted", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("rows_replayed", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("rows_rejected", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("started_at", sa.String(length=32), nullable=False),
        sa.Column("finished_at", sa.String(length=32), nullable=True),
        sa.CheckConstraint("status IN ('running', 'completed', 'failed')", name=op.f("ck_ingestion_runs_status")),
        sa.CheckConstraint(
            "rows_read = rows_accepted + rows_replayed + rows_rejected",
            name=op.f("ck_ingestion_runs_row_accounting"),
        ),
        sa.CheckConstraint(
            "rows_read >= 0 AND rows_accepted >= 0 AND rows_replayed >= 0 AND rows_rejected >= 0",
            name=op.f("ck_ingestion_runs_non_negative_counts"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ingestion_runs")),
    )
    op.create_index(op.f("ix_ingestion_runs_source_index"), "ingestion_runs", ["source_index"], unique=False)

    op.create_table(
        "alerts",
        sa.Column("alert_uid", sa.String(length=32), nullable=False),
        sa.Column("source_system", sa.String(length=16), nullable=False),
        sa.Column("source_index", sa.Text(), nullable=False),
        sa.Column("source_doc_id", sa.Text(), nullable=False),
        sa.Column("wazuh_alert_id", sa.Text(), nullable=True),
        sa.Column("event_timestamp", sa.String(length=32), nullable=True),
        sa.Column("ingested_at", sa.String(length=32), nullable=False),
        sa.Column("ingestion_run_id", sa.Integer(), nullable=True),
        sa.Column("mapping_version", sa.String(length=64), nullable=False),
        sa.Column("agent_id", sa.Text(), nullable=True),
        sa.Column("agent_name", sa.Text(), nullable=True),
        sa.Column("agent_ip", sa.Text(), nullable=True),
        sa.Column("rule_id", sa.Text(), nullable=True),
        sa.Column("rule_level", sa.Integer(), nullable=True),
        sa.Column("rule_description", sa.Text(), nullable=True),
        sa.Column("rule_groups_json", sa.Text(), nullable=True),
        sa.Column("mitre_ids_json", sa.Text(), nullable=True),
        sa.Column("decoder", sa.Text(), nullable=True),
        sa.Column("location", sa.Text(), nullable=True),
        sa.Column("src_ip", sa.Text(), nullable=True),
        sa.Column("dst_ip", sa.Text(), nullable=True),
        sa.Column("src_user", sa.Text(), nullable=True),
        sa.Column("dst_user", sa.Text(), nullable=True),
        sa.Column("protocol", sa.Text(), nullable=True),
        sa.Column("full_log", sa.Text(), nullable=True),
        sa.Column("raw_record", sa.Text(), nullable=False),
        sa.Column("raw_format", sa.String(length=16), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=True),
        sa.Column("is_duplicate_of", sa.String(length=32), nullable=True),
        sa.Column("occurrence_count", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column("group_id", sa.Integer(), nullable=True),
        sa.CheckConstraint("raw_format IN ('csv_row', 'json')", name=op.f("ck_alerts_raw_format")),
        sa.CheckConstraint("occurrence_count >= 1", name=op.f("ck_alerts_occurrence_count_positive")),
        sa.ForeignKeyConstraint(
            ["ingestion_run_id"], ["ingestion_runs.id"], name=op.f("fk_alerts_ingestion_run_id_ingestion_runs")
        ),
        sa.ForeignKeyConstraint(
            ["is_duplicate_of"], ["alerts.alert_uid"], name=op.f("fk_alerts_is_duplicate_of_alerts")
        ),
        sa.PrimaryKeyConstraint("alert_uid", name=op.f("pk_alerts")),
        sa.UniqueConstraint("source_index", "source_doc_id", name=op.f("uq_alerts_source_index_source_doc_id")),
    )
    op.create_index(op.f("ix_alerts_ingestion_run_id"), "alerts", ["ingestion_run_id"], unique=False)

    op.create_table(
        "alert_normalization_issues",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("alert_uid", sa.String(length=32), nullable=False),
        sa.Column("field", sa.String(length=64), nullable=False),
        sa.Column("source_field", sa.Text(), nullable=False),
        sa.Column("code", sa.String(length=64), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("source_value", sa.Text(), nullable=True),
        sa.Column("affects_scoring", sa.Boolean(), nullable=False),
        sa.ForeignKeyConstraint(
            ["alert_uid"], ["alerts.alert_uid"], name=op.f("fk_alert_normalization_issues_alert_uid_alerts")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_alert_normalization_issues")),
    )
    op.create_index(
        op.f("ix_alert_normalization_issues_alert_uid"), "alert_normalization_issues", ["alert_uid"], unique=False
    )

    op.create_table(
        "alert_dataset_labels",
        sa.Column("alert_uid", sa.String(length=32), nullable=False),
        sa.Column("scenario", sa.Text(), nullable=True),
        sa.Column("duplicate_group_id", sa.Text(), nullable=True),
        sa.Column("original_label", sa.Text(), nullable=True),
        sa.Column("target", sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(
            ["alert_uid"], ["alerts.alert_uid"], name=op.f("fk_alert_dataset_labels_alert_uid_alerts")
        ),
        sa.PrimaryKeyConstraint("alert_uid", name=op.f("pk_alert_dataset_labels")),
    )

    op.create_table(
        "ingestion_rejections",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("ingestion_run_id", sa.Integer(), nullable=False),
        sa.Column("source_index", sa.Text(), nullable=False),
        sa.Column("row_number", sa.Integer(), nullable=False),
        sa.Column("raw_record", sa.Text(), nullable=False),
        sa.Column("field", sa.Text(), nullable=True),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("created_at", sa.String(length=32), nullable=False),
        sa.ForeignKeyConstraint(
            ["ingestion_run_id"],
            ["ingestion_runs.id"],
            name=op.f("fk_ingestion_rejections_ingestion_run_id_ingestion_runs"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ingestion_rejections")),
        sa.UniqueConstraint(
            "source_index", "row_number", name=op.f("uq_ingestion_rejections_source_index_row_number")
        ),
    )
    op.create_index(
        op.f("ix_ingestion_rejections_ingestion_run_id"), "ingestion_rejections", ["ingestion_run_id"], unique=False
    )


def downgrade() -> None:
    op.drop_index(op.f("ix_ingestion_rejections_ingestion_run_id"), table_name="ingestion_rejections")
    op.drop_table("ingestion_rejections")
    op.drop_table("alert_dataset_labels")
    op.drop_index(op.f("ix_alert_normalization_issues_alert_uid"), table_name="alert_normalization_issues")
    op.drop_table("alert_normalization_issues")
    op.drop_index(op.f("ix_alerts_ingestion_run_id"), table_name="alerts")
    op.drop_table("alerts")
    op.drop_index(op.f("ix_ingestion_runs_source_index"), table_name="ingestion_runs")
    op.drop_table("ingestion_runs")
