"""M5: evidence, investigation tasks, domain-event outbox, playbook/action runs, approvals, notifications.

* ``case_evidence``, ``playbook_runs`` and ``action_runs`` are append-only (no UPDATE, no DELETE).
* No DELETE on any M5 table.
* ``action_runs`` CHECK: a Risk Class D action can never have status ``executed``.
* ``approval_requests`` CHECK: decider differs from requester; an approved request has a manual task.
* ``approval_requests`` triggers: a decided or expired request never changes, and the requested action,
  parameters, justification, requester and expiry of a pending request never change.

New tables only; no existing table is altered.

Revision ID: 0006_m5_workflow
Revises: 0005_m4_cases
Create Date: 2026-12-11
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0006_m5_workflow"
down_revision = "0005_m4_cases"
branch_labels = None
depends_on = None

APPEND_ONLY = ("case_evidence", "playbook_runs", "action_runs")
APPROVAL_REQUEST_FIELDS = (
    "case_id, action_name, params_json, justification, requested_by, requester_user_id, expires_at, created_at"
)
NO_DELETE = ("case_evidence", "case_tasks", "domain_events", "playbook_runs", "action_runs", "approval_requests", "notifications")


def _ts(name: str, nullable: bool = False) -> sa.Column:
    return sa.Column(name, sa.String(length=32), nullable=nullable)


def _id() -> sa.Column:
    return sa.Column("id", sa.Integer(), autoincrement=True, nullable=False)


def _fk(table: str, column: str, target: str) -> sa.ForeignKeyConstraint:
    ref_table = target.split(".")[0]
    return sa.ForeignKeyConstraint([column], [target], name=op.f(f"fk_{table}_{column}_{ref_table}"))


def upgrade() -> None:
    op.create_table(
        "case_evidence", _id(),
        sa.Column("case_id", sa.Integer(), nullable=False),
        sa.Column("evidence_type", sa.String(length=32), nullable=False),
        sa.Column("source", sa.String(length=16), nullable=False),
        sa.Column("content_ref", sa.Text(), nullable=False),
        sa.Column("content_json", sa.Text(), nullable=False),
        sa.Column("content_sha256", sa.String(length=64), nullable=False),
        sa.Column("created_by", sa.Text(), nullable=False),
        _ts("created_at"),
        sa.CheckConstraint(
            "evidence_type IN ('alert', 'enrichment', 'note', 'file_reference', 'external_reference')",
            name=op.f("ck_case_evidence_type"),
        ),
        sa.CheckConstraint("source IN ('system', 'analyst')", name=op.f("ck_case_evidence_source")),
        _fk("case_evidence", "case_id", "cases.id"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_case_evidence")),
    )
    op.create_index(op.f("ix_case_evidence_case_id"), "case_evidence", ["case_id"], unique=False)

    op.create_table(
        "domain_events", _id(),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("case_id", sa.Integer(), nullable=True),
        sa.Column("payload_json", sa.Text(), nullable=False),
        _ts("created_at"), _ts("processed_at", True),
        _fk("domain_events", "case_id", "cases.id"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_domain_events")),
    )
    op.create_index(op.f("ix_domain_events_event_type"), "domain_events", ["event_type"], unique=False)
    op.create_index(op.f("ix_domain_events_case_id"), "domain_events", ["case_id"], unique=False)

    op.create_table(
        "playbook_runs", _id(),
        sa.Column("playbook_id", sa.String(length=64), nullable=False),
        sa.Column("domain_event_id", sa.Integer(), nullable=False),
        sa.Column("case_id", sa.Integer(), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        _ts("started_at"), _ts("finished_at"),
        sa.CheckConstraint("status IN ('completed', 'failed', 'halted')", name=op.f("ck_playbook_runs_status")),
        _fk("playbook_runs", "domain_event_id", "domain_events.id"),
        _fk("playbook_runs", "case_id", "cases.id"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_playbook_runs")),
        sa.UniqueConstraint("playbook_id", "domain_event_id", name=op.f("uq_playbook_runs_playbook_id_domain_event_id")),
    )
    op.create_index(op.f("ix_playbook_runs_domain_event_id"), "playbook_runs", ["domain_event_id"], unique=False)

    op.create_table(
        "action_runs", _id(),
        sa.Column("playbook_run_id", sa.Integer(), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("action_name", sa.String(length=64), nullable=False),
        sa.Column("risk_class", sa.String(length=1), nullable=False),
        sa.Column("idempotency_key", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("inputs_json", sa.Text(), nullable=False),
        sa.Column("outputs_json", sa.Text(), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("actor", sa.String(length=16), nullable=False),
        _ts("created_at"),
        sa.CheckConstraint("risk_class IN ('A', 'B', 'C', 'D')", name=op.f("ck_action_runs_risk_class")),
        sa.CheckConstraint(
            "status IN ('executed', 'approval_requested', 'skipped_kill_switch', 'failed', 'not_run')",
            name=op.f("ck_action_runs_status"),
        ),
        sa.CheckConstraint("risk_class != 'D' OR status != 'executed'", name=op.f("ck_action_runs_class_d_never_executed")),
        sa.CheckConstraint("actor = 'system'", name=op.f("ck_action_runs_system_actor")),
        _fk("action_runs", "playbook_run_id", "playbook_runs.id"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_action_runs")),
        sa.UniqueConstraint("idempotency_key", name=op.f("uq_action_runs_idempotency_key")),
    )
    op.create_index(op.f("ix_action_runs_playbook_run_id"), "action_runs", ["playbook_run_id"], unique=False)

    op.create_table(
        "approval_requests", _id(),
        sa.Column("case_id", sa.Integer(), nullable=False),
        sa.Column("action_name", sa.String(length=64), nullable=False),
        sa.Column("params_json", sa.Text(), nullable=False),
        sa.Column("justification", sa.Text(), nullable=False),
        sa.Column("requested_by", sa.Text(), nullable=False),
        sa.Column("requester_user_id", sa.Integer(), nullable=True),
        sa.Column("action_run_id", sa.Integer(), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        _ts("expires_at"),
        sa.Column("decided_by_user_id", sa.Integer(), nullable=True),
        sa.Column("decision_comment", sa.Text(), nullable=True),
        _ts("decided_at", True),
        sa.Column("manual_task_id", sa.Integer(), nullable=True),
        _ts("created_at"),
        sa.CheckConstraint(
            "status IN ('pending', 'approved', 'rejected', 'expired')", name=op.f("ck_approval_requests_status")
        ),
        sa.CheckConstraint(
            "(status IN ('approved', 'rejected')) = (decided_by_user_id IS NOT NULL AND decided_at IS NOT NULL)",
            name=op.f("ck_approval_requests_decision_metadata"),
        ),
        sa.CheckConstraint(
            "requester_user_id IS NULL OR decided_by_user_id IS NULL OR requester_user_id != decided_by_user_id",
            name=op.f("ck_approval_requests_separation_of_duties"),
        ),
        sa.CheckConstraint(
            "status != 'approved' OR manual_task_id IS NOT NULL", name=op.f("ck_approval_requests_approved_has_task")
        ),
        _fk("approval_requests", "case_id", "cases.id"),
        _fk("approval_requests", "requester_user_id", "users.id"),
        _fk("approval_requests", "action_run_id", "action_runs.id"),
        _fk("approval_requests", "decided_by_user_id", "users.id"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_approval_requests")),
    )
    op.create_index(op.f("ix_approval_requests_case_id"), "approval_requests", ["case_id"], unique=False)

    op.create_table(
        "case_tasks", _id(),
        sa.Column("case_id", sa.Integer(), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("required", sa.Boolean(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("origin", sa.String(length=16), nullable=False),
        sa.Column("template_id", sa.String(length=64), nullable=True),
        sa.Column("approval_request_id", sa.Integer(), nullable=True),
        sa.Column("assignee_id", sa.Integer(), nullable=True),
        sa.Column("created_by", sa.Text(), nullable=False),
        _ts("created_at"), _ts("updated_at"),
        sa.Column("completed_by", sa.Text(), nullable=True),
        _ts("completed_at", True),
        sa.Column("cancel_reason", sa.Text(), nullable=True),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.CheckConstraint("status IN ('open', 'in_progress', 'done', 'cancelled')", name=op.f("ck_case_tasks_status")),
        sa.CheckConstraint(
            "origin IN ('template', 'analyst', 'workflow', 'approval')", name=op.f("ck_case_tasks_origin")
        ),
        sa.CheckConstraint(
            "(status = 'done') = (completed_at IS NOT NULL AND completed_by IS NOT NULL)", name=op.f("ck_case_tasks_completion")
        ),
        sa.CheckConstraint("status != 'cancelled' OR cancel_reason IS NOT NULL", name=op.f("ck_case_tasks_cancel_reason")),
        _fk("case_tasks", "case_id", "cases.id"),
        _fk("case_tasks", "approval_request_id", "approval_requests.id"),
        _fk("case_tasks", "assignee_id", "users.id"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_case_tasks")),
    )
    op.create_index(op.f("ix_case_tasks_case_id"), "case_tasks", ["case_id"], unique=False)

    op.create_table(
        "notifications", _id(),
        sa.Column("recipient_user_id", sa.Integer(), nullable=False),
        sa.Column("notification_type", sa.String(length=64), nullable=False),
        sa.Column("case_id", sa.Integer(), nullable=True),
        sa.Column("approval_request_id", sa.Integer(), nullable=True),
        sa.Column("subject", sa.Text(), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("dedup_key", sa.String(length=128), nullable=False),
        sa.Column("channel", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("last_error", sa.Text(), nullable=True),
        _ts("created_at"), _ts("delivered_at", True), _ts("read_at", True),
        sa.CheckConstraint(
            "status IN ('pending', 'delivered', 'failed', 'suppressed')", name=op.f("ck_notifications_status")
        ),
        sa.CheckConstraint("status != 'delivered' OR delivered_at IS NOT NULL", name=op.f("ck_notifications_delivered_at")),
        _fk("notifications", "recipient_user_id", "users.id"),
        _fk("notifications", "case_id", "cases.id"),
        _fk("notifications", "approval_request_id", "approval_requests.id"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_notifications")),
        sa.UniqueConstraint("dedup_key", name=op.f("uq_notifications_dedup_key")),
    )
    op.create_index(op.f("ix_notifications_recipient_user_id"), "notifications", ["recipient_user_id"], unique=False)

    for table in APPEND_ONLY:
        op.execute(f"CREATE TRIGGER trg_{table}_no_update BEFORE UPDATE ON {table} "
                   f"BEGIN SELECT RAISE(ABORT, '{table} is append-only'); END")
    for table in NO_DELETE:
        op.execute(f"CREATE TRIGGER trg_{table}_no_delete BEFORE DELETE ON {table} "
                   f"BEGIN SELECT RAISE(ABORT, 'rows in {table} cannot be deleted'); END")
    op.execute("CREATE TRIGGER trg_approval_requests_final BEFORE UPDATE ON approval_requests "
               "WHEN OLD.status != 'pending' "
               "BEGIN SELECT RAISE(ABORT, 'a decided or expired approval request cannot change'); END")
    op.execute(f"CREATE TRIGGER trg_approval_requests_fixed_fields BEFORE UPDATE OF {APPROVAL_REQUEST_FIELDS} "
               "ON approval_requests "
               "BEGIN SELECT RAISE(ABORT, 'the request fields of an approval request cannot change'); END")


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS trg_approval_requests_fixed_fields")
    op.execute("DROP TRIGGER IF EXISTS trg_approval_requests_final")
    for table in NO_DELETE:
        op.execute(f"DROP TRIGGER IF EXISTS trg_{table}_no_delete")
    for table in APPEND_ONLY:
        op.execute(f"DROP TRIGGER IF EXISTS trg_{table}_no_update")
    for table, indexes in (
        ("notifications", ["recipient_user_id"]), ("case_tasks", ["case_id"]), ("approval_requests", ["case_id"]),
        ("action_runs", ["playbook_run_id"]), ("playbook_runs", ["domain_event_id"]),
        ("domain_events", ["case_id", "event_type"]), ("case_evidence", ["case_id"]),
    ):
        for column in indexes:
            op.drop_index(op.f(f"ix_{table}_{column}"), table_name=table)
        op.drop_table(table)
