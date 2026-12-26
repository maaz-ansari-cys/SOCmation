"""In-app notifications (task 26.1; Requirements 17.1-17.3).

* Rows in ``notifications`` are the in-app inbox. Delivery goes through a
  ``DeliveryChannel``; the only channel is ``InAppChannel``, which has nothing
  to send because the stored row is what the user sees. No external
  integration (mail, chat, webhooks) exists.
* ``dedup_key`` is unique, so one cause (an event or an action run) notifies a
  recipient at most once, however often it is processed.
* Rate limit: at most ``rate_limit_count`` notifications of one type for one
  case and recipient within ``rate_limit_window_seconds``; further ones are
  stored with status ``suppressed`` and are not delivered.
* A delivery failure is recorded (``attempts``, ``last_error``); the row stays
  ``pending`` for retry until ``max_delivery_attempts``, then becomes ``failed``.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from datetime import datetime, timedelta
from typing import Protocol

from sqlalchemy import func, select

from socmation.auth.principal import Principal
from socmation.config.settings import NotificationsConfig
from socmation.persistence.database import Database
from socmation.persistence.models import Notification, User
from socmation.persistence.types import utc_now

PENDING, DELIVERED, FAILED, SUPPRESSED = "pending", "delivered", "failed", "suppressed"


class DeliveryChannel(Protocol):
    name: str

    def deliver(self, notification: Notification) -> None:
        """Deliver one notification; raise on failure."""


class InAppChannel:
    """The stored row is the in-app notification, so delivery has nothing external to do."""

    name = "in_app"

    def deliver(self, notification: Notification) -> None:
        return None


def active_users_with_roles(session, roles: Iterable[str]) -> list[int]:
    return list(session.execute(
        select(User.id).where(User.role.in_(list(roles)), User.is_active.is_(True)).order_by(User.id)
    ).scalars())


class Notifier:
    """Creates and delivers notifications inside the caller's transaction."""

    def __init__(self, session, config: NotificationsConfig, channel: DeliveryChannel, now: datetime) -> None:
        self.session = session
        self.config = config
        self.channel = channel
        self.now = now
        self.created = 0
        self.suppressed = 0
        self.duplicates = 0

    def notify(
        self, recipients: Iterable[int], *, notification_type: str, case_id: int | None, subject: str, body: str,
        dedup_base: str, approval_request_id: int | None = None,
    ) -> list[Notification]:
        rows = []
        for user_id in sorted(set(recipients)):
            key = f"{dedup_base}:user:{user_id}"
            if self.session.scalar(select(Notification.id).where(Notification.dedup_key == key)) is not None:
                self.duplicates += 1
                continue
            window_start = self.now - timedelta(seconds=self.config.rate_limit_window_seconds)
            recent = self.session.scalar(
                select(func.count(Notification.id)).where(
                    Notification.notification_type == notification_type,
                    Notification.case_id.is_(None) if case_id is None else Notification.case_id == case_id,
                    Notification.recipient_user_id == user_id,
                    Notification.status != SUPPRESSED,
                    Notification.created_at >= window_start,
                )
            )
            row = Notification(
                recipient_user_id=user_id, notification_type=notification_type, case_id=case_id,
                approval_request_id=approval_request_id, subject=subject, body=body, dedup_key=key,
                channel=self.channel.name, status=SUPPRESSED if recent >= self.config.rate_limit_count else PENDING,
                attempts=0, created_at=self.now,
            )
            self.session.add(row)
            self.session.flush()
            if row.status == SUPPRESSED:
                self.suppressed += 1
            else:
                self.created += 1
                deliver(row, self.channel, self.config, self.now)
            rows.append(row)
        return rows


def deliver(row: Notification, channel: DeliveryChannel, config: NotificationsConfig, now: datetime) -> bool:
    row.attempts += 1
    try:
        channel.deliver(row)
    except Exception as exc:  # any channel failure is recorded, never raised into the workflow
        row.last_error = f"{type(exc).__name__}: {exc}"[:500]
        row.status = FAILED if row.attempts >= config.max_delivery_attempts else PENDING
        return False
    row.status, row.delivered_at = DELIVERED, now
    return True


class NotificationService:
    """User-facing notification operations: inbox, mark read, retry pending deliveries."""

    def __init__(
        self, database: Database, *, config: NotificationsConfig = NotificationsConfig(),
        channel: DeliveryChannel | None = None, clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self.database = database
        self.config = config
        self.channel = channel or InAppChannel()
        self.clock = clock

    def inbox(self, actor: Principal, *, unread_only: bool = False) -> list[dict]:
        if actor.user_id is None:
            return []
        with self.database.read() as session:
            query = select(Notification).where(
                Notification.recipient_user_id == actor.user_id, Notification.status == DELIVERED
            )
            if unread_only:
                query = query.where(Notification.read_at.is_(None))
            return [
                {"id": n.id, "type": n.notification_type, "case_id": n.case_id, "subject": n.subject, "body": n.body,
                 "created_at": n.created_at, "read_at": n.read_at}
                for n in session.execute(query.order_by(Notification.id.desc())).scalars()
            ]

    def mark_read(self, actor: Principal, notification_id: int) -> bool:
        """Only the recipient can mark a notification read. Returns False if it is not theirs."""
        with self.database.write() as session:
            row = session.get(Notification, notification_id)
            if row is None or row.recipient_user_id != actor.user_id:
                return False
            if row.read_at is None:
                row.read_at = self.clock()
            return True

    def retry_pending(self) -> int:
        """Retry deliveries that failed earlier and have attempts left. Returns the number delivered."""
        delivered = 0
        with self.database.write() as session:
            now = self.clock()
            rows = session.execute(
                select(Notification).where(
                    Notification.status == PENDING, Notification.attempts > 0,
                    Notification.attempts < self.config.max_delivery_attempts,
                ).order_by(Notification.id)
            ).scalars().all()
            for row in rows:
                delivered += deliver(row, self.channel, self.config, now)
        return delivered
