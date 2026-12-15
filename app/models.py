from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class AdminUser(Base):
    __tablename__ = "admin_users"

    id = Column(Integer, primary_key=True)
    username = Column(String(80), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(32), nullable=False, default="admin")
    is_active = Column(Boolean, nullable=False, default=True)
    failed_logins = Column(Integer, nullable=False, default=0)
    locked_until = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    last_login_at = Column(DateTime(timezone=True), nullable=True)

    alerts = relationship("AlertEvent", back_populates="acknowledged_by_user")


class PolicyDomain(Base):
    __tablename__ = "policy_domains"
    __table_args__ = (UniqueConstraint("domain", "list_type", name="uq_policy_domain_type"),)

    id = Column(Integer, primary_key=True)
    domain = Column(String(255), nullable=False, index=True)
    list_type = Column(String(16), nullable=False, index=True)
    match_subdomains = Column(Boolean, nullable=False, default=True)
    reason = Column(String(255), nullable=True)
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)


class ThreatFeedDomain(Base):
    __tablename__ = "threat_feed_domains"
    __table_args__ = (UniqueConstraint("domain", "feed_source", name="uq_feed_domain_source"),)

    id = Column(Integer, primary_key=True)
    domain = Column(String(255), nullable=False, index=True)
    feed_source = Column(String(64), nullable=False, index=True)
    threat_type = Column(String(64), nullable=True)
    feed_checksum = Column(String(128), nullable=True)
    first_seen_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    last_seen_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, index=True)
    is_active = Column(Boolean, nullable=False, default=True)


class QueryLog(Base):
    __tablename__ = "query_logs"

    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime(timezone=True), nullable=False, default=utc_now, index=True)
    client_identifier = Column(String(128), nullable=False, index=True)
    queried_domain = Column(String(255), nullable=False, index=True)
    query_type = Column(String(16), nullable=False, default="A")
    decision = Column(String(16), nullable=False, index=True)
    reason = Column(String(255), nullable=False)
    response_type = Column(String(32), nullable=False)
    heuristic_score = Column(Float, nullable=True)
    latency_ms = Column(Float, nullable=True)


class AlertEvent(Base):
    __tablename__ = "alert_events"

    id = Column(Integer, primary_key=True)
    triggered_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, index=True)
    client_identifier = Column(String(128), nullable=False, index=True)
    trigger_count = Column(Integer, nullable=False)
    window_seconds = Column(Integer, nullable=False)
    sample_domain = Column(String(255), nullable=True)
    channel = Column(String(32), nullable=False)
    delivery_status = Column(String(32), nullable=False, default="sent")
    details = Column(Text, nullable=True)
    acknowledged = Column(Boolean, nullable=False, default=False)
    acknowledged_by = Column(Integer, ForeignKey("admin_users.id"), nullable=True)

    acknowledged_by_user = relationship("AdminUser", back_populates="alerts")