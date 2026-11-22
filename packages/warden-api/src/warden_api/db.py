"""Database layer for warden-api (A2: persistent state).

SQLAlchemy 2.0 models + session factory. `DATABASE_URL` selects the backend:
Postgres in production/compose, sqlite in tests/local dev.
"""

from __future__ import annotations

import os
from collections.abc import Generator
from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    create_engine,
)
from sqlalchemy.orm import declarative_base, sessionmaker

DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///./warden_dev.db")

_connect_args: dict[str, object] = {}
if DATABASE_URL.startswith("sqlite"):
    _connect_args["check_same_thread"] = False

engine = create_engine(DATABASE_URL, connect_args=_connect_args, pool_pre_ping=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_session() -> Generator:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    """Create all tables (idempotent). Alembic is the source of truth in prod;
    this is a convenience for dev/compose and tests."""
    Base.metadata.create_all(bind=engine)


class Org(Base):
    __tablename__ = "orgs"

    id = Column(String, primary_key=True)
    name = Column(String, nullable=False)
    slug = Column(String, nullable=False, unique=True)
    created_at = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))


class Scan(Base):
    __tablename__ = "scans"

    id = Column(String, primary_key=True)
    org_id = Column(String, ForeignKey("orgs.id"), index=True, nullable=False)
    project_id = Column(String, nullable=True)
    commit_sha = Column(String, nullable=True)
    started_at = Column(DateTime, nullable=False)
    finished_at = Column(DateTime, nullable=True)
    status = Column(String, nullable=False)
    config_json = Column(JSON, nullable=False, default={})
    llm_enabled = Column(Boolean, nullable=False, default=False)


class Finding(Base):
    __tablename__ = "findings"

    id = Column(String, primary_key=True)
    scan_run_id = Column(String, ForeignKey("scans.id"), index=True, nullable=False)
    rule_id = Column(String, nullable=False)
    severity = Column(String, nullable=False)
    title = Column(String, nullable=False)
    evidence = Column(JSON, nullable=False, default={})
    owasp = Column(String, nullable=False, default="")
    source = Column(String, nullable=False, default="static")
    fingerprint = Column(String, nullable=False, default="")
    suppressed = Column(Boolean, nullable=False, default=False)
    status = Column(String, nullable=False, default="open")


class Approval(Base):
    __tablename__ = "approvals"

    id = Column(String, primary_key=True)
    org_id = Column(String, index=True, nullable=False)
    session_ref = Column(String, nullable=False)
    server_id = Column(String, nullable=True)
    tool_name = Column(String, nullable=False)
    arguments_digest = Column(String, nullable=False)
    status = Column(String, nullable=False, default="pending")
    requested_at = Column(DateTime, nullable=False)
    decided_at = Column(DateTime, nullable=True)
    decision_reason = Column(Text, nullable=True)
    decided_by = Column(String, nullable=True)
    ttl_expires_at = Column(DateTime, nullable=False)


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id = Column(Integer, primary_key=True, autoincrement=True)
    org_id = Column(String, index=True, nullable=False)
    ts = Column(DateTime, nullable=False)
    actor = Column(String, nullable=False)
    server_id = Column(String, nullable=True)
    tool_name = Column(String, nullable=True)
    arguments_digest = Column(String, nullable=False)
    decision = Column(String, nullable=False)
    rule_ids = Column(JSON, nullable=False, default=[])
    approver_id = Column(String, nullable=True)
    prev_hash = Column(String, nullable=False)
    row_hash = Column(String, nullable=False, unique=True)


class Policy(Base):
    __tablename__ = "policies"

    id = Column(String, primary_key=True)
    org_id = Column(String, index=True, nullable=False)
    name = Column(String, nullable=False)
    pack_ref = Column(String, nullable=False)
    body_json = Column(JSON, nullable=False, default={})
    version = Column(String, nullable=False, default="1.0.0")
    updated_at = Column(DateTime, nullable=False)
