"""M6: connector state, connector rejections, Wazuh agent inventory.

* ``connector_state``: one mutable row per connector profile (cursor, health,
  back-off, lease). No DELETE: removing it would silently reset the cursor.
* ``connector_rejections``: append-only (no UPDATE, no DELETE).
* ``wazuh_agents``: inventory cache from the read-only Server API; refreshed in place, never deleted.

New tables only; no existing table is altered.

Revision ID: 0007_m6_connectors
Revises: 0006_m5_workflow
Create Date: 2026-12-12
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0007_m6_connectors"
down_revision = "0006_m5_workflow"
branch_labels = None
depends_on = None

STATUSES = (
    "pending_first_sync", "connecting", "current", "delayed", "no_data", "disconnected", "auth_failed",
    "tls_error", "config_error", "error",
)
NO_DELETE = ("connector_state", "connector_rejections", "wazuh_agents")


def _ts(name: str, nullable: bool = False) -> sa.Column:
    return sa.Column(name, sa.String(length=32), nullable=nullable)


def upgrade() -> None:
    op.create_table(
        "connector_state",
        sa.Column("profile_id", sa.String(length=32), nullable=False),
        sa.Column("integration_type", sa.String(length=16), nullable=False),
        sa.Column("endpoint", sa.Text(), nullable=True),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("status_detail", sa.Text(), nullable=True),
        sa.Column("tls_insecure", sa.Boolean(), nullable=False),
        sa.Column("cursor_sort_json", sa.Text(), nullable=True),
        sa.Column("cursor_event_ms", sa.Integer(), nullable=True),
        sa.Column("cursor_index", sa.Text(), nullable=True),
        sa.Column("cursor_doc_id", sa.Text(), nullable=True),
        _ts("last_attempt_at", True), _ts("last_success_at", True),
        sa.Column("last_error", sa.Text(), nullable=True),
        _ts("last_error_at", True),
        sa.Column("consecutive_failures", sa.Integer(), nullable=False),
        _ts("next_attempt_at", True),
        sa.Column("lease_owner", sa.Text(), nullable=True),
        _ts("lease_expires_at", True),
        sa.Column("alerts_ingested", sa.Integer(), nullable=False),
        sa.Column("manager_status", sa.String(length=24), nullable=True),
        sa.Column("manager_detail", sa.Text(), nullable=True),
        _ts("manager_checked_at", True),
        sa.Column("agents_known", sa.Integer(), nullable=True),
        _ts("updated_at"),
        sa.CheckConstraint(
            "status IN (" + ", ".join(f"'{s}'" for s in STATUSES) + ")", name=op.f("ck_connector_state_status")
        ),
        sa.CheckConstraint("consecutive_failures >= 0", name=op.f("ck_connector_state_failures_non_negative")),
        sa.CheckConstraint("(lease_owner IS NULL) = (lease_expires_at IS NULL)", name=op.f("ck_connector_state_lease_pair")),
        sa.PrimaryKeyConstraint("profile_id", name=op.f("pk_connector_state")),
    )
    op.create_table(
        "connector_rejections",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("profile_id", sa.String(length=32), nullable=False),
        sa.Column("ingestion_run_id", sa.Integer(), nullable=False),
        sa.Column("source_index", sa.Text(), nullable=False),
        sa.Column("source_doc_id", sa.Text(), nullable=False),
        sa.Column("raw_record", sa.Text(), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        _ts("created_at"),
        sa.ForeignKeyConstraint(
            ["ingestion_run_id"], ["ingestion_runs.id"], name=op.f("fk_connector_rejections_ingestion_run_id_ingestion_runs")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_connector_rejections")),
        sa.UniqueConstraint("source_index", "source_doc_id", name=op.f("uq_connector_rejections_source_index_source_doc_id")),
    )
    op.create_index(op.f("ix_connector_rejections_profile_id"), "connector_rejections", ["profile_id"], unique=False)
    op.create_index(op.f("ix_connector_rejections_ingestion_run_id"), "connector_rejections", ["ingestion_run_id"], unique=False)
    op.create_table(
        "wazuh_agents",
        sa.Column("profile_id", sa.String(length=32), nullable=False),
        sa.Column("agent_id", sa.String(length=32), nullable=False),
        sa.Column("name", sa.Text(), nullable=True),
        sa.Column("ip", sa.Text(), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=True),
        sa.Column("os_name", sa.Text(), nullable=True),
        sa.Column("os_version", sa.Text(), nullable=True),
        sa.Column("agent_version", sa.Text(), nullable=True),
        sa.Column("node_name", sa.Text(), nullable=True),
        sa.Column("groups_json", sa.Text(), nullable=True),
        sa.Column("last_keep_alive", sa.Text(), nullable=True),
        sa.Column("registered_at", sa.Text(), nullable=True),
        sa.Column("in_inventory", sa.Boolean(), nullable=False),
        _ts("first_seen_at"), _ts("fetched_at"),
        sa.PrimaryKeyConstraint("profile_id", "agent_id", name=op.f("pk_wazuh_agents")),
    )
    op.execute("CREATE TRIGGER trg_connector_rejections_no_update BEFORE UPDATE ON connector_rejections "
               "BEGIN SELECT RAISE(ABORT, 'connector_rejections is append-only'); END")
    for table in NO_DELETE:
        op.execute(f"CREATE TRIGGER trg_{table}_no_delete BEFORE DELETE ON {table} "
                   f"BEGIN SELECT RAISE(ABORT, 'rows in {table} cannot be deleted'); END")


def downgrade() -> None:
    for table in NO_DELETE:
        op.execute(f"DROP TRIGGER IF EXISTS trg_{table}_no_delete")
    op.execute("DROP TRIGGER IF EXISTS trg_connector_rejections_no_update")
    op.drop_table("wazuh_agents")
    op.drop_index(op.f("ix_connector_rejections_ingestion_run_id"), table_name="connector_rejections")
    op.drop_index(op.f("ix_connector_rejections_profile_id"), table_name="connector_rejections")
    op.drop_table("connector_rejections")
    op.drop_table("connector_state")
