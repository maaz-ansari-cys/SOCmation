"""M3: alert groups, per-alert processing records, enrichments; alert immutability triggers.

* New tables ``alert_groups``, ``alert_processing``, ``alert_enrichments``.
* ``alerts`` is rebuilt (SQLite cannot add a foreign key in place) to give
  ``group_id`` its foreign key to ``alert_groups`` and to index ``fingerprint``
  and ``group_id``. ``copy_from`` supplies the exact previous definition so the
  CHECK constraints are kept. Data is copied unchanged.
* Triggers refuse UPDATE of every provenance, raw-record and normalized alert
  column, and DELETE of alerts. Only the M3 linkage columns (``fingerprint``,
  ``is_duplicate_of``, ``occurrence_count``, ``group_id``) can change.

Revision ID: 0004_m3_correlation
Revises: 0003_m2_assessment
Create Date: 2026-12-11
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0004_m3_correlation"
down_revision = "0003_m2_assessment"
branch_labels = None
depends_on = None

IMMUTABLE_ALERT_COLUMNS = (
    "alert_uid", "source_system", "source_index", "source_doc_id", "wazuh_alert_id", "event_timestamp",
    "ingested_at", "ingestion_run_id", "mapping_version", "agent_id", "agent_name", "agent_ip", "rule_id",
    "rule_level", "rule_description", "rule_groups_json", "mitre_ids_json", "decoder", "location", "src_ip",
    "dst_ip", "src_user", "dst_user", "protocol", "full_log", "raw_record", "raw_format",
)


def _alerts_v1() -> sa.Table:
    """The alerts table exactly as created by 0001_m1_baseline."""
    metadata = sa.MetaData()
    sa.Table("ingestion_runs", metadata, sa.Column("id", sa.Integer(), primary_key=True))
    return sa.Table(
        "alerts",
        metadata,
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
        sa.CheckConstraint("raw_format IN ('csv_row', 'json')", name="ck_alerts_raw_format"),
        sa.CheckConstraint("occurrence_count >= 1", name="ck_alerts_occurrence_count_positive"),
        sa.ForeignKeyConstraint(
            ["ingestion_run_id"], ["ingestion_runs.id"], name="fk_alerts_ingestion_run_id_ingestion_runs"
        ),
        sa.ForeignKeyConstraint(["is_duplicate_of"], ["alerts.alert_uid"], name="fk_alerts_is_duplicate_of_alerts"),
        sa.PrimaryKeyConstraint("alert_uid", name="pk_alerts"),
        sa.UniqueConstraint("source_index", "source_doc_id", name="uq_alerts_source_index_source_doc_id"),
        sa.Index("ix_alerts_ingestion_run_id", "ingestion_run_id"),
    )


def _alerts_v4() -> sa.Table:
    table = _alerts_v1()
    sa.Table("alert_groups", table.metadata, sa.Column("id", sa.Integer(), primary_key=True))
    table.append_constraint(
        sa.ForeignKeyConstraint(["group_id"], ["alert_groups.id"], name="fk_alerts_group_id_alert_groups")
    )
    sa.Index("ix_alerts_fingerprint", table.c.fingerprint)
    sa.Index("ix_alerts_group_id", table.c.group_id)
    return table


def _create_triggers() -> None:
    columns = ", ".join(IMMUTABLE_ALERT_COLUMNS)
    op.execute(
        f"CREATE TRIGGER trg_alerts_immutable_fields BEFORE UPDATE OF {columns} ON alerts "
        "BEGIN SELECT RAISE(ABORT, 'alert provenance, raw record and normalized fields are immutable'); END"
    )
    op.execute(
        "CREATE TRIGGER trg_alerts_no_delete BEFORE DELETE ON alerts "
        "BEGIN SELECT RAISE(ABORT, 'alerts are evidence and cannot be deleted'); END"
    )


def upgrade() -> None:
    op.create_table(
        "alert_groups",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("config_version", sa.String(length=64), nullable=False),
        sa.Column("correlation_key", sa.Text(), nullable=True),
        sa.Column("key_strategy_json", sa.Text(), nullable=True),
        sa.Column("window_start", sa.String(length=32), nullable=False),
        sa.Column("window_end", sa.String(length=32), nullable=False),
        sa.Column("first_seen", sa.String(length=32), nullable=False),
        sa.Column("last_activity", sa.String(length=32), nullable=False),
        sa.Column("alert_count", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.String(length=32), nullable=False),
        sa.CheckConstraint("alert_count >= 1", name=op.f("ck_alert_groups_alert_count_positive")),
        sa.CheckConstraint("first_seen <= last_activity", name=op.f("ck_alert_groups_time_order")),
        sa.CheckConstraint(
            "(correlation_key IS NULL AND key_strategy_json IS NULL AND alert_count = 1) "
            "OR (correlation_key IS NOT NULL AND key_strategy_json IS NOT NULL)",
            name=op.f("ck_alert_groups_key_consistency"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_alert_groups")),
        sa.UniqueConstraint(
            "config_version", "correlation_key", "window_start",
            name=op.f("uq_alert_groups_config_version_correlation_key_window_start"),
        ),
    )

    with op.batch_alter_table("alerts", copy_from=_alerts_v1(), recreate="always") as batch:
        batch.create_foreign_key(op.f("fk_alerts_group_id_alert_groups"), "alert_groups", ["group_id"], ["id"])
        batch.create_index(op.f("ix_alerts_fingerprint"), ["fingerprint"], unique=False)
        batch.create_index(op.f("ix_alerts_group_id"), ["group_id"], unique=False)

    op.create_table(
        "alert_processing",
        sa.Column("alert_uid", sa.String(length=32), nullable=False),
        sa.Column("config_version", sa.String(length=64), nullable=False),
        sa.Column("processed_at", sa.String(length=32), nullable=False),
        sa.Column("time_basis", sa.String(length=16), nullable=False),
        sa.Column("reference_time", sa.String(length=32), nullable=False),
        sa.Column("dedup_status", sa.String(length=16), nullable=False),
        sa.Column("dedup_reason", sa.Text(), nullable=False),
        sa.Column("dedup_window_start", sa.String(length=32), nullable=True),
        sa.Column("group_status", sa.String(length=32), nullable=False),
        sa.Column("correlation_reason", sa.Text(), nullable=False),
        sa.CheckConstraint(
            "time_basis IN ('event_timestamp', 'ingested_at')", name=op.f("ck_alert_processing_time_basis")
        ),
        sa.CheckConstraint(
            "dedup_status IN ('original', 'duplicate', 'ineligible')", name=op.f("ck_alert_processing_dedup_status")
        ),
        sa.CheckConstraint(
            "group_status IN ('grouped', 'own_group', 'not_grouped_duplicate')",
            name=op.f("ck_alert_processing_group_status"),
        ),
        sa.CheckConstraint(
            "(dedup_status = 'ineligible' AND dedup_window_start IS NULL) "
            "OR (dedup_status != 'ineligible' AND dedup_window_start IS NOT NULL)",
            name=op.f("ck_alert_processing_dedup_window"),
        ),
        sa.CheckConstraint(
            "(dedup_status = 'duplicate') = (group_status = 'not_grouped_duplicate')",
            name=op.f("ck_alert_processing_duplicate_not_grouped"),
        ),
        sa.ForeignKeyConstraint(
            ["alert_uid"], ["alerts.alert_uid"], name=op.f("fk_alert_processing_alert_uid_alerts")
        ),
        sa.PrimaryKeyConstraint("alert_uid", name=op.f("pk_alert_processing")),
    )

    op.create_table(
        "alert_enrichments",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("alert_uid", sa.String(length=32), nullable=False),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column("attribute", sa.String(length=64), nullable=False),
        sa.Column("value", sa.Text(), nullable=False),
        sa.Column("source_ref", sa.Text(), nullable=False),
        sa.Column("recorded_at", sa.String(length=32), nullable=False),
        sa.ForeignKeyConstraint(
            ["alert_uid"], ["alerts.alert_uid"], name=op.f("fk_alert_enrichments_alert_uid_alerts")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_alert_enrichments")),
        sa.UniqueConstraint(
            "alert_uid", "source", "attribute", name=op.f("uq_alert_enrichments_alert_uid_source_attribute")
        ),
    )
    op.create_index(op.f("ix_alert_enrichments_alert_uid"), "alert_enrichments", ["alert_uid"], unique=False)

    _create_triggers()


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS trg_alerts_no_delete")
    op.execute("DROP TRIGGER IF EXISTS trg_alerts_immutable_fields")
    op.drop_index(op.f("ix_alert_enrichments_alert_uid"), table_name="alert_enrichments")
    op.drop_table("alert_enrichments")
    op.drop_table("alert_processing")
    # M3 linkage is meaningless without its tables; clear it before removing them.
    op.execute("UPDATE alerts SET fingerprint = NULL, is_duplicate_of = NULL, occurrence_count = 1, group_id = NULL")
    with op.batch_alter_table("alerts", copy_from=_alerts_v4(), recreate="always") as batch:
        batch.drop_index(op.f("ix_alerts_group_id"))
        batch.drop_index(op.f("ix_alerts_fingerprint"))
        batch.drop_constraint(op.f("fk_alerts_group_id_alert_groups"), type_="foreignkey")
    op.drop_table("alert_groups")
