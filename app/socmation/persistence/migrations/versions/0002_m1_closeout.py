"""M1 closeout: source format provenance, run heartbeat and the 'abandoned' run status.

Changes to ``ingestion_runs``:

* ``source_format`` (nullable): ``csv`` or ``csv+gzip``, detected from the file
  content. Existing rows get NULL because their format was not recorded.
* ``last_activity_at`` (NOT NULL): updated with every committed batch. Existing
  rows are backfilled with ``finished_at`` or, if absent, ``started_at``.
* The status CHECK constraint gains ``abandoned``.

SQLite cannot alter a CHECK constraint in place, so the table is rebuilt with
Alembic batch mode. ``copy_from`` supplies the exact previous definition because
SQLite reflection does not return CHECK constraints, which would otherwise be
lost. The migration environment runs this with foreign keys off and checks
``PRAGMA foreign_key_check`` before commit.

Downgrade converts ``abandoned`` runs to ``failed`` (with an explanatory prefix
on ``error``) so the older constraint holds, then removes the two columns.

Revision ID: 0002_m1_closeout
Revises: 0001_m1_baseline
Create Date: 2026-12-11
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0002_m1_closeout"
down_revision = "0001_m1_baseline"
branch_labels = None
depends_on = None

_STATUS_V1 = "status IN ('running', 'completed', 'failed')"
_STATUS_V2 = "status IN ('running', 'completed', 'failed', 'abandoned')"


def _runs_table(*, status_check: str, closeout_columns: bool, last_activity_nullable: bool = False) -> sa.Table:
    columns = [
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
    ]
    if closeout_columns:
        columns += [
            sa.Column("source_format", sa.String(length=16), nullable=True),
            sa.Column("last_activity_at", sa.String(length=32), nullable=last_activity_nullable),
        ]
    return sa.Table(
        "ingestion_runs",
        sa.MetaData(),
        *columns,
        sa.CheckConstraint(status_check, name="ck_ingestion_runs_status"),
        sa.CheckConstraint(
            "rows_read = rows_accepted + rows_replayed + rows_rejected", name="ck_ingestion_runs_row_accounting"
        ),
        sa.CheckConstraint(
            "rows_read >= 0 AND rows_accepted >= 0 AND rows_replayed >= 0 AND rows_rejected >= 0",
            name="ck_ingestion_runs_non_negative_counts",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_ingestion_runs"),
        sa.Index("ix_ingestion_runs_source_index", "source_index"),
    )


def upgrade() -> None:
    with op.batch_alter_table(
        "ingestion_runs",
        copy_from=_runs_table(status_check=_STATUS_V1, closeout_columns=False),
        recreate="always",
    ) as batch:
        batch.add_column(sa.Column("source_format", sa.String(length=16), nullable=True))
        batch.add_column(sa.Column("last_activity_at", sa.String(length=32), nullable=True))
        batch.drop_constraint(op.f("ck_ingestion_runs_status"), type_="check")
        batch.create_check_constraint(op.f("ck_ingestion_runs_status"), _STATUS_V2)

    op.execute("UPDATE ingestion_runs SET last_activity_at = COALESCE(finished_at, started_at)")

    with op.batch_alter_table(
        "ingestion_runs",
        copy_from=_runs_table(status_check=_STATUS_V2, closeout_columns=True, last_activity_nullable=True),
        recreate="always",
    ) as batch:
        batch.alter_column("last_activity_at", existing_type=sa.String(length=32), nullable=False)


def downgrade() -> None:
    op.execute(
        "UPDATE ingestion_runs SET status = 'failed', "
        "error = 'abandoned (status converted by downgrade): ' || COALESCE(error, '') "
        "WHERE status = 'abandoned'"
    )
    with op.batch_alter_table(
        "ingestion_runs",
        copy_from=_runs_table(status_check=_STATUS_V2, closeout_columns=True),
        recreate="always",
    ) as batch:
        batch.drop_constraint(op.f("ck_ingestion_runs_status"), type_="check")
        batch.create_check_constraint(op.f("ck_ingestion_runs_status"), _STATUS_V1)
        batch.drop_column("last_activity_at")
        batch.drop_column("source_format")
