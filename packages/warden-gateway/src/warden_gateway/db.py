"""Database layer for warden-gateway (A2: persistent state).

SQLAlchemy 2.0 models + session factory. `DATABASE_URL` selects the backend:
Postgres in production/compose, sqlite in tests/local dev.
The AuditEvent model matches warden_api's schema so both services share the
same hash-chained audit table.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Generator

from sqlalchemy import (
    Column,
    DateTime,
    Integer,
    JSON,
    String,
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
