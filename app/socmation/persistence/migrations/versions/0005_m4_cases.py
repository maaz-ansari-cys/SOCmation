"""M4: users, cases, case links and history, case-engine evaluations, hash-chained audit trail.

* ``uq_cases_one_active_per_key``: a partial unique index, so the database itself
  allows at most one active (new/open/investigating/escalated) case per
  correlation key (Requirement 11.5).
* Triggers make ``audit_events``, ``case_transitions``, ``case_events`` and
  ``case_evaluations`` append-only (no UPDATE, no DELETE), and refuse DELETE on
  ``users``, ``cases``, ``case_alerts`` and ``case_groups``.

New tables only; no existing table is altered.

Revision ID: 0005_m4_cases
Revises: 0004_m3_correlation
Create Date: 2026-12-11
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0005_m4_cases"
down_revision = "0004_m3_correlation"
branch_labels = None
depends_on = None

APPEND_ONLY = ("audit_events", "case_transitions", "case_events", "case_evaluations")
NO_DELETE = ("users", "cases", "case_alerts", "case_groups")
ACTIVE = "status IN ('new', 'open', 'investigating', 'escalated')"


def _ts(name: str, nullable: bool = False) -> sa.Column:
    return sa.Column(name, sa.String(length=32), nullable=nullable)


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("username", sa.String(length=64), nullable=False),
        sa.Column("display_name", sa.Text(), nullable=False),
        sa.Column("password_hash", sa.Text(), nullable=False),
        sa.Column("role", sa.String(length=16), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        _ts("created_at"), _ts("updated_at"), _ts("last_login_at", True),
        sa.CheckConstraint("role IN ('l1', 'lead', 'admin')", name=op.f("ck_users_role")),
        sa.CheckConstraint(
            "username = lower(username) AND length(username) >= 3", name=op.f("ck_users_username_canonical")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_users")),
        sa.UniqueConstraint("username", name=op.f("uq_users_username")),
    )

    op.create_table(
        "cases",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("priority", sa.String(length=2), nullable=False),
        sa.Column("correlation_key", sa.Text(), nullable=True),
        sa.Column("origin", sa.String(length=16), nullable=False),
        sa.Column("disposition", sa.String(length=32), nullable=True),
        sa.Column("summary", sa.Text(), nullable=True),
        sa.Column("escalation_target", sa.Text(), nullable=True),
        sa.Column("assignee_id", sa.Integer(), nullable=True),
        sa.Column("previous_case_id", sa.Integer(), nullable=True),
        sa.Column("merged_into_case_id", sa.Integer(), nullable=True),
        sa.Column("alert_count", sa.Integer(), nullable=False),
        _ts("last_alert_at", True),
        sa.Column("created_by", sa.Text(), nullable=False),
        _ts("created_at"), _ts("updated_at"),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.CheckConstraint(
            "status IN ('new', 'open', 'investigating', 'escalated', 'resolved', 'closed')", name=op.f("ck_cases_status")
        ),
        sa.CheckConstraint("priority IN ('P1', 'P2', 'P3', 'P4')", name=op.f("ck_cases_priority")),
        sa.CheckConstraint(
            "disposition IS NULL OR disposition IN ('true_positive', 'benign_true_positive', 'false_positive', "
            "'duplicate', 'insufficient_information')",
            name=op.f("ck_cases_disposition"),
        ),
        sa.CheckConstraint(
            "status NOT IN ('resolved', 'closed') OR disposition IS NOT NULL", name=op.f("ck_cases_resolved_has_disposition")
        ),
        sa.CheckConstraint(
            "status != 'escalated' OR escalation_target IS NOT NULL", name=op.f("ck_cases_escalated_has_target")
        ),
        sa.CheckConstraint("origin IN ('automatic', 'manual')", name=op.f("ck_cases_origin")),
        sa.CheckConstraint("alert_count >= 0", name=op.f("ck_cases_alert_count")),
        sa.ForeignKeyConstraint(["assignee_id"], ["users.id"], name=op.f("fk_cases_assignee_id_users")),
        sa.ForeignKeyConstraint(["previous_case_id"], ["cases.id"], name=op.f("fk_cases_previous_case_id_cases")),
        sa.ForeignKeyConstraint(["merged_into_case_id"], ["cases.id"], name=op.f("fk_cases_merged_into_case_id_cases")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_cases")),
    )
    op.create_index(op.f("ix_cases_correlation_key"), "cases", ["correlation_key"], unique=False)
    op.create_index(op.f("ix_cases_assignee_id"), "cases", ["assignee_id"], unique=False)
    op.create_index(
        "uq_cases_one_active_per_key", "cases", ["correlation_key"], unique=True,
        sqlite_where=sa.text(f"correlation_key IS NOT NULL AND {ACTIVE}"),
    )

    op.create_table(
        "case_alerts",
        sa.Column("alert_uid", sa.String(length=32), nullable=False),
        sa.Column("case_id", sa.Integer(), nullable=False),
        _ts("attached_at"),
        sa.Column("attached_by", sa.Text(), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(["alert_uid"], ["alerts.alert_uid"], name=op.f("fk_case_alerts_alert_uid_alerts")),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"], name=op.f("fk_case_alerts_case_id_cases")),
        sa.PrimaryKeyConstraint("alert_uid", name=op.f("pk_case_alerts")),
    )
    op.create_index(op.f("ix_case_alerts_case_id"), "case_alerts", ["case_id"], unique=False)

    op.create_table(
        "case_groups",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("case_id", sa.Integer(), nullable=False),
        sa.Column("group_id", sa.Integer(), nullable=False),
        _ts("linked_at"),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"], name=op.f("fk_case_groups_case_id_cases")),
        sa.ForeignKeyConstraint(["group_id"], ["alert_groups.id"], name=op.f("fk_case_groups_group_id_alert_groups")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_case_groups")),
        sa.UniqueConstraint("case_id", "group_id", name=op.f("uq_case_groups_case_id_group_id")),
    )
    op.create_index(op.f("ix_case_groups_case_id"), "case_groups", ["case_id"], unique=False)
    op.create_index(op.f("ix_case_groups_group_id"), "case_groups", ["group_id"], unique=False)

    for table, extra in (
        ("case_transitions", [
            sa.Column("from_status", sa.String(length=16), nullable=True),
            sa.Column("to_status", sa.String(length=16), nullable=False),
            sa.Column("actor", sa.Text(), nullable=False),
            sa.Column("reason", sa.Text(), nullable=False),
            sa.Column("detail_json", sa.Text(), nullable=True),
        ]),
        ("case_events", [
            sa.Column("event_type", sa.String(length=32), nullable=False),
            sa.Column("actor", sa.Text(), nullable=False),
            sa.Column("detail_json", sa.Text(), nullable=False),
        ]),
    ):
        op.create_table(
            table,
            sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
            sa.Column("case_id", sa.Integer(), nullable=False),
            *extra,
            _ts("created_at"),
            sa.ForeignKeyConstraint(["case_id"], ["cases.id"], name=op.f(f"fk_{table}_case_id_cases")),
            sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{table}")),
        )
        op.create_index(op.f(f"ix_{table}_case_id"), table, ["case_id"], unique=False)

    op.create_table(
        "case_evaluations",
        sa.Column("alert_uid", sa.String(length=32), nullable=False),
        _ts("evaluated_at"),
        sa.Column("assessment_id", sa.Integer(), nullable=True),
        sa.Column("outcome", sa.String(length=32), nullable=False),
        sa.Column("case_id", sa.Integer(), nullable=True),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.CheckConstraint(
            "outcome IN ('created_case', 'attached', 'already_attached', 'not_qualifying', 'duplicate_alert')",
            name=op.f("ck_case_evaluations_outcome"),
        ),
        sa.ForeignKeyConstraint(["alert_uid"], ["alerts.alert_uid"], name=op.f("fk_case_evaluations_alert_uid_alerts")),
        sa.ForeignKeyConstraint(
            ["assessment_id"], ["alert_assessments.id"], name=op.f("fk_case_evaluations_assessment_id_alert_assessments")
        ),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"], name=op.f("fk_case_evaluations_case_id_cases")),
        sa.PrimaryKeyConstraint("alert_uid", name=op.f("pk_case_evaluations")),
    )

    op.create_table(
        "audit_events",
        sa.Column("id", sa.Integer(), autoincrement=False, nullable=False),
        _ts("created_at"),
        sa.Column("actor", sa.Text(), nullable=False),
        sa.Column("actor_role", sa.String(length=16), nullable=False),
        sa.Column("action", sa.String(length=64), nullable=False),
        sa.Column("target_type", sa.String(length=32), nullable=False),
        sa.Column("target_id", sa.Text(), nullable=True),
        sa.Column("outcome", sa.String(length=16), nullable=False),
        sa.Column("detail_json", sa.Text(), nullable=False),
        sa.Column("prev_hash", sa.String(length=64), nullable=False),
        sa.Column("entry_hash", sa.String(length=64), nullable=False),
        sa.CheckConstraint("outcome IN ('success', 'rejected', 'denied')", name=op.f("ck_audit_events_outcome")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_audit_events")),
        sa.UniqueConstraint("entry_hash", name=op.f("uq_audit_events_entry_hash")),
    )

    for table in APPEND_ONLY:
        op.execute(
            f"CREATE TRIGGER trg_{table}_no_update BEFORE UPDATE ON {table} "
            f"BEGIN SELECT RAISE(ABORT, '{table} is append-only'); END"
        )
    for table in APPEND_ONLY + NO_DELETE:
        op.execute(
            f"CREATE TRIGGER trg_{table}_no_delete BEFORE DELETE ON {table} "
            f"BEGIN SELECT RAISE(ABORT, 'rows in {table} cannot be deleted'); END"
        )


def downgrade() -> None:
    for table in APPEND_ONLY + NO_DELETE:
        op.execute(f"DROP TRIGGER IF EXISTS trg_{table}_no_delete")
    for table in APPEND_ONLY:
        op.execute(f"DROP TRIGGER IF EXISTS trg_{table}_no_update")
    op.drop_table("audit_events")
    op.drop_table("case_evaluations")
    for table in ("case_events", "case_transitions"):
        op.drop_index(op.f(f"ix_{table}_case_id"), table_name=table)
        op.drop_table(table)
    op.drop_index(op.f("ix_case_groups_group_id"), table_name="case_groups")
    op.drop_index(op.f("ix_case_groups_case_id"), table_name="case_groups")
    op.drop_table("case_groups")
    op.drop_index(op.f("ix_case_alerts_case_id"), table_name="case_alerts")
    op.drop_table("case_alerts")
    op.drop_index("uq_cases_one_active_per_key", table_name="cases")
    op.drop_index(op.f("ix_cases_assignee_id"), table_name="cases")
    op.drop_index(op.f("ix_cases_correlation_key"), table_name="cases")
    op.drop_table("cases")
    op.drop_table("users")
