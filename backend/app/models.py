import uuid
from datetime import UTC, datetime

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Uuid
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


def utcnow() -> datetime:
    return datetime.now(UTC)


class Workspace(Base):
    __tablename__ = "workspaces"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    plan: Mapped[str] = mapped_column(String(20), default="trial")
    trial_ends_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    min_confidence: Mapped[float] = mapped_column(Float, default=0.5)
    model_improvement_opt_in: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    users: Mapped[list["User"]] = relationship(back_populates="workspace")
    sensors: Mapped[list["Sensor"]] = relationship(back_populates="workspace")


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    workspace_id: Mapped[int | None] = mapped_column(ForeignKey("workspaces.id"))
    name: Mapped[str] = mapped_column(String(100))
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(100))
    role: Mapped[str] = mapped_column(String(20))
    email_verified: Mapped[bool] = mapped_column(Boolean, default=False)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    token_version: Mapped[int] = mapped_column(Integer, default=0)
    is_suspended: Mapped[bool] = mapped_column(Boolean, default=False)
    # Two-step login (app/mfa.py). Secrets are encrypted. mfa_secret is None while MFA is off;
    # the pending one waits for the first correct code. Codes up to mfa_last_step are used.
    mfa_secret: Mapped[str | None] = mapped_column(String(255))
    mfa_pending_secret: Mapped[str | None] = mapped_column(String(255))
    mfa_last_step: Mapped[int | None] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    workspace: Mapped[Workspace | None] = relationship(back_populates="users")


class AuthToken(Base):
    __tablename__ = "auth_tokens"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    purpose: Mapped[str] = mapped_column(String(10))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class MfaBackupCode(Base):
    """One backup code for when the phone is lost. Works once, and only its hash is saved."""

    __tablename__ = "mfa_backup_codes"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    code_hash: Mapped[str] = mapped_column(String(64))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Sensor(Base):
    __tablename__ = "sensors"

    id: Mapped[int] = mapped_column(primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    name: Mapped[str] = mapped_column(String(100))
    # Only the SHA-256 of the key is stored, so a database leak does not leak working keys.
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    interface: Mapped[str | None] = mapped_column(String(50))
    version: Mapped[str | None] = mapped_column(String(20))
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    # Soft delete: the key stops working, but past flows and alerts keep their sensor (UC-SU-29).
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    workspace: Mapped[Workspace] = relationship(back_populates="sensors")


class FlowRecord(Base):
    __tablename__ = "flows"

    id: Mapped[int] = mapped_column(primary_key=True)
    # Made by the sensor; unique so a resent batch is not stored twice.
    flow_id: Mapped[uuid.UUID] = mapped_column(Uuid, unique=True, index=True)
    sensor_id: Mapped[int] = mapped_column(ForeignKey("sensors.id"), index=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, index=True
    )
    # The whole flow as sent (formats.md section 1). JSONB on PostgreSQL, plain JSON in tests.
    data: Mapped[dict] = mapped_column(JSON().with_variant(JSONB, "postgresql"))


class Alert(Base):
    """One alert raised by the scorer for one flow (formats.md section 3)."""

    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    # One flow raises at most one alert, so scoring a resent or repeated flow cannot duplicate it.
    flow_pk: Mapped[int] = mapped_column(ForeignKey("flows.id"), unique=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, index=True
    )
    severity: Mapped[str] = mapped_column(String(10), index=True)
    confidence: Mapped[float] = mapped_column(Float)
    detection_type: Mapped[str] = mapped_column(String(20), index=True)
    attack_category: Mapped[str | None] = mapped_column(String(100))
    mitre_tactic: Mapped[str | None] = mapped_column(String(100))
    mitre_technique: Mapped[str | None] = mapped_column(String(150))
    # SHAP top features. Empty until the explanation step is built (the frontend handles null).
    explanation: Mapped[list | None] = mapped_column(JSON().with_variant(JSONB, "postgresql"))
    status: Mapped[str] = mapped_column(String(20), default="New", index=True)
    assigned_to_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    disposition: Mapped[str | None] = mapped_column(String(20), index=True)
    disposition_reason: Mapped[str | None] = mapped_column(String(1000))
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    closed_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), index=True)
    # Names are copied so the alert still shows them after a sensor is renamed or deleted.
    sensor_names: Mapped[list] = mapped_column(JSON().with_variant(JSONB, "postgresql"))

    flow: Mapped[FlowRecord] = relationship()
    assigned_to: Mapped[User | None] = relationship(foreign_keys=[assigned_to_id])
    # Set when a custom detection rule raised the alert (no new column: the link is its own table).
    rule_link: Mapped["RuleAlert | None"] = relationship(viewonly=True, uselist=False)
    # The Activity log, oldest first. Read only: events are added through AlertEvent.
    events: Mapped[list["AlertEvent"]] = relationship(
        viewonly=True, order_by="AlertEvent.at, AlertEvent.id"
    )


class AlertEvent(Base):
    """One line of an alert's activity timeline (UC-SU-13)."""

    __tablename__ = "alert_events"

    id: Mapped[int] = mapped_column(primary_key=True)
    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id", ondelete="CASCADE"), index=True)
    # None means the system did it (for example "Alert created").
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    action: Mapped[str] = mapped_column(String(100))
    note: Mapped[str | None] = mapped_column(String(1000))
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    user: Mapped[User | None] = relationship()


class DetectionRule(Base):
    """A workspace's own rule: flows that match its conditions raise an alert (UC-SU-40 to 43)."""

    __tablename__ = "detection_rules"

    id: Mapped[int] = mapped_column(primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    name: Mapped[str] = mapped_column(String(100))
    description: Mapped[str | None] = mapped_column(String(500))
    # [{"field": "dst_port", "operator": "equals", "value": "22", "value_to": null}, ...]
    conditions: Mapped[list] = mapped_column(JSON().with_variant(JSONB, "postgresql"))
    # "all" joins the conditions with AND, "any" with OR.
    match: Mapped[str] = mapped_column(String(3), default="all")
    severity: Mapped[str] = mapped_column(String(10))
    attack_category: Mapped[str] = mapped_column(String(100))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class RuleAlert(Base):
    """Links an alert to the rule that raised it, so each rule can show how often it fired."""

    __tablename__ = "rule_alerts"

    id: Mapped[int] = mapped_column(primary_key=True)
    alert_id: Mapped[int] = mapped_column(
        ForeignKey("alerts.id", ondelete="CASCADE"), unique=True
    )
    # Set to None when the rule is deleted; the alert stays in the queue (UC-SU-43 post-condition 2).
    rule_id: Mapped[int | None] = mapped_column(
        ForeignKey("detection_rules.id", ondelete="SET NULL"), index=True
    )
    # Copied so the alert still names its rule after the rule is renamed or deleted.
    rule_name: Mapped[str] = mapped_column(String(100))


class ThresholdRange(Base):
    """Global confidence range and default set by the ML Engineer (UC-ML-12). One row only.

    Until the ML Engineer saves a range, the defaults in app/thresholds.py are used.
    """

    __tablename__ = "threshold_range"

    id: Mapped[int] = mapped_column(primary_key=True)
    min_confidence: Mapped[float] = mapped_column(Float)
    max_confidence: Mapped[float] = mapped_column(Float)
    default_confidence: Mapped[float] = mapped_column(Float)
    updated_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuditEntry(Base):
    """One line of the audit log: who changed what (UC-SU-40 to 44, read by UC-AD-14)."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(primary_key=True)
    # None for staff actions that belong to no workspace.
    workspace_id: Mapped[int | None] = mapped_column(ForeignKey("workspaces.id"), index=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), index=True)
    action: Mapped[str] = mapped_column(String(100), index=True)
    # What the action was done to, for example "Rule 3" (the PRD's who, action, target).
    target: Mapped[str | None] = mapped_column(String(200))
    detail: Mapped[str | None] = mapped_column(String(1000))
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class Feedback(Base):
    """Feedback a customer sends about Vigil (UC-SU-22), read by Vigil admins (UC-AD-18)."""

    __tablename__ = "feedback"

    id: Mapped[int] = mapped_column(primary_key=True)
    # Kept if the user is deleted, so the admin still sees the feedback (as "Deleted user").
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    workspace_id: Mapped[int | None] = mapped_column(
        ForeignKey("workspaces.id", ondelete="SET NULL"), index=True
    )
    category: Mapped[str] = mapped_column(String(20), index=True)
    rating: Mapped[int] = mapped_column(Integer, index=True)
    comments: Mapped[str] = mapped_column(String(1000))
    status: Mapped[str] = mapped_column(String(10), default="New", index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, index=True
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    reviewed_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))

    user: Mapped[User | None] = relationship(foreign_keys=[user_id])
    workspace: Mapped[Workspace | None] = relationship()


class ModelImprovementConsent(Base):
    """Each time an Owner turns label sharing on or off (UC-SU-51), kept as the PDPA consent record.

    Workspace.model_improvement_opt_in holds the current choice; the latest "on" row gives the
    date of consent. A new table, so `python -m app.init_db` adds it to an existing database.
    """

    __tablename__ = "model_improvement_consents"

    id: Mapped[int] = mapped_column(primary_key=True)
    workspace_id: Mapped[int] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), index=True
    )
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    opted_in: Mapped[bool] = mapped_column(Boolean)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
