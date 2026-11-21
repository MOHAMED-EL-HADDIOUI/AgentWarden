"""AgentWarden API: FastAPI service for scans, inventory, policies, approvals, audit, intel.

§8.2 REST API contract:
  POST   /scans                  {repo_url|path, config} -> {scan_id}
  GET    /scans/{id}             -> status, stats, findings
  GET    /inventory/servers      -> list + risk
  GET    /inventory/servers/{id} -> tools, hash history, diffs
  POST   /policies               / GET /policies / POST /policies/{id}/evaluate
  GET    /approvals              POST /approvals/{id}/decision {decision, reason}
  GET    /audit?cursor=&from=&to= -> NDJSON-capable audit page
  GET    /audit/verify           -> chain integrity per org
  GET    /intel/feed?since=
  POST   /webhooks/github
  GET    /healthz /readyz

Persistence (A2): SQLAlchemy/Postgres (sqlite in dev/tests). All state survives
restarts; the audit table is append-only and hash-chained per org.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sqlalchemy.orm import Session

from warden_api.db import (
    Approval,
    AuditEvent,
    Finding,
    Org,
    Policy,
    Scan,
    get_session,
    init_db,
)
from warden_api.models import (
    FindingOut,
    PolicyDecisionOut,
    PolicyEvaluateIn,
    ScanCreate,
    ScanRun,
    ScanStatus,
    new_id,
)

app = FastAPI(title="AgentWarden API", version="0.1.0.dev0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Create tables on startup (idempotent). Alembic migrations under alembic/ are
# the source of truth for production schema changes.
init_db()


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------
@app.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/readyz")
async def readyz() -> dict[str, str]:
    return {"status": "ready"}


# ---------------------------------------------------------------------------
# Scans (§8.2)
# ---------------------------------------------------------------------------
@app.post("/scans", status_code=201)
async def create_scan(
    body: ScanCreate,
    org_id: str = Query("default"),
    db: Session = Depends(get_session),
) -> dict[str, str]:
    org = db.get(Org, org_id)
    if not org:
        org = Org(id=org_id, name=org_id, slug=org_id)
        db.add(org)
        db.commit()
    scan = ScanRun(
        id=new_id(),
        org_id=org_id,
        project_id=None,
        commit_sha=None,
        started_at=datetime.now(timezone.utc),
        finished_at=None,
        status=ScanStatus.RUNNING,
        config_json=body.model_dump(exclude={"org_id"}),
    )
    db.add(
        Scan(
            id=scan.id,
            org_id=org_id,
            project_id=scan.project_id,
            commit_sha=scan.commit_sha,
            started_at=scan.started_at,
            finished_at=scan.finished_at,
            status=scan.status.value,
            config_json=scan.config_json,
            llm_enabled=scan.llm_enabled,
        )
    )
    db.commit()
    return {"scan_id": scan.id}


@app.get("/scans/{scan_id}")
async def get_scan(
    scan_id: str,
    org_id: str = Query("default"),
    db: Session = Depends(get_session),
) -> dict[str, Any]:
    scan = db.get(Scan, scan_id)
    if not scan or scan.org_id != org_id:
        raise HTTPException(status_code=404, detail="scan not found")
    findings = (
        db.query(Finding).filter_by(scan_run_id=scan_id).all()
    )
    return {
        "id": scan.id,
        "org_id": scan.org_id,
        "status": scan.status,
        "started_at": scan.started_at.isoformat(),
        "finished_at": scan.finished_at.isoformat() if scan.finished_at else None,
        "stats": {},
        "config": scan.config_json,
        "llm_enabled": scan.llm_enabled,
        "findings": [
            {
                "id": f.id,
                "rule_id": f.rule_id,
                "severity": f.severity,
                "title": f.title,
                "evidence": f.evidence,
                "owasp": f.owasp,
                "source": f.source,
                "fingerprint": f.fingerprint,
                "suppressed": f.suppressed,
                "status": f.status,
            }
            for f in findings
        ],
        "findings_count": len(findings),
    }


# ---------------------------------------------------------------------------
# Inventory (§8.2)
# ---------------------------------------------------------------------------
@app.get("/inventory/servers")
async def list_servers(
    org_id: str = Query("default"),
    db: Session = Depends(get_session),
) -> dict[str, Any]:
    # Servers are persisted via the gateway; keep an org-scoped placeholder.
    return {"org_id": org_id, "servers": [], "count": 0}


@app.get("/inventory/servers/{server_id}")
async def get_server(server_id: str, org_id: str = Query("default")) -> dict[str, Any]:
    return {"id": server_id, "org_id": org_id}


# ---------------------------------------------------------------------------
# Policies (§8.2)
# ---------------------------------------------------------------------------
class PolicyIn(BaseModel):
    name: str
    pack_ref: str
    body_json: dict[str, Any]
    version: str = "1.0.0"


@app.post("/policies", status_code=201)
async def create_policy(
    body: PolicyIn,
    org_id: str = Query("default"),
    db: Session = Depends(get_session),
) -> dict[str, str]:
    org = db.get(Org, org_id)
    if not org:
        org = Org(id=org_id, name=org_id, slug=org_id)
        db.add(org)
        db.commit()
    pid = new_id()
    db.add(
        Policy(
            id=pid,
            org_id=org_id,
            name=body.name,
            pack_ref=body.pack_ref,
            body_json=body.body_json,
            version=body.version,
            updated_at=datetime.now(timezone.utc),
        )
    )
    db.commit()
    return {"policy_id": pid}


@app.get("/policies")
async def list_policies(
    org_id: str = Query("default"),
    db: Session = Depends(get_session),
) -> dict[str, Any]:
    policies = db.query(Policy).filter_by(org_id=org_id).all()
    return {
        "org_id": org_id,
        "policies": [
            {
                "id": p.id,
                "name": p.name,
                "pack_ref": p.pack_ref,
                "body_json": p.body_json,
                "version": p.version,
                "updated_at": p.updated_at.isoformat(),
            }
            for p in policies
        ],
    }


@app.post("/policies/{policy_id}/evaluate")
async def evaluate_policy(policy_id: str, body: PolicyEvaluateIn) -> PolicyDecisionOut:
    # MVP: evaluate the input document against default deny logic.
    findings = body.input.get("scan", {}).get("findings", [])
    reasons: list[str] = []
    rule_ids: list[str] = []
    for f in findings:
        sev = str(f.get("severity", "")).upper()
        if sev in ("CRITICAL", "HIGH"):
            reasons.append(f"{f.get('rule_id')}: {f.get('title')}")
            rule_ids.append(str(f.get("rule_id")))
    decision = "deny" if reasons else "allow"
    return PolicyDecisionOut(decision=decision, reasons=reasons, rule_ids=rule_ids)


# ---------------------------------------------------------------------------
# Approvals (§8.2 / HITL)
# ---------------------------------------------------------------------------
class ApprovalIn(BaseModel):
    session_ref: str
    server_id: str | None = None
    tool_name: str
    arguments_digest: str
    ttl_minutes: int = 5


class ApprovalDecisionIn(BaseModel):
    decision: str  # approve | deny
    reason: str | None = None
    decided_by: str | None = None


@app.get("/approvals")
async def list_approvals(
    org_id: str = Query("default"),
    db: Session = Depends(get_session),
) -> dict[str, Any]:
    approvals = db.query(Approval).filter_by(org_id=org_id).all()
    return {
        "org_id": org_id,
        "approvals": [
            {
                "id": a.id,
                "session_ref": a.session_ref,
                "server_id": a.server_id,
                "tool_name": a.tool_name,
                "arguments_digest": a.arguments_digest,
                "status": a.status,
                "requested_at": a.requested_at.isoformat(),
                "decided_at": a.decided_at.isoformat() if a.decided_at else None,
                "decision_reason": a.decision_reason,
                "decided_by": a.decided_by,
                "ttl_expires_at": a.ttl_expires_at.isoformat(),
            }
            for a in approvals
        ],
    }


@app.post("/approvals", status_code=201)
async def request_approval(
    body: ApprovalIn,
    org_id: str = Query("default"),
    db: Session = Depends(get_session),
) -> dict[str, str]:
    aid = new_id()
    expires = datetime.now(timezone.utc) + timedelta(minutes=body.ttl_minutes)
    db.add(
        Approval(
            id=aid,
            org_id=org_id,
            session_ref=body.session_ref,
            server_id=body.server_id,
            tool_name=body.tool_name,
            arguments_digest=body.arguments_digest,
            status="pending",
            requested_at=datetime.now(timezone.utc),
            decided_at=None,
            decision_reason=None,
            decided_by=None,
            ttl_expires_at=expires,
        )
    )
    db.commit()
    return {"approval_id": aid}


@app.post("/approvals/{approval_id}/decision")
async def decide_approval(
    approval_id: str,
    body: ApprovalDecisionIn,
    org_id: str = Query("default"),
    db: Session = Depends(get_session),
) -> dict[str, str]:
    a = db.get(Approval, approval_id)
    if not a or a.org_id != org_id:
        raise HTTPException(status_code=404, detail="approval not found")
    if a.status != "pending":
        raise HTTPException(status_code=409, detail="already decided")
    a.status = body.decision
    a.decided_at = datetime.now(timezone.utc)
    a.decision_reason = body.reason
    a.decided_by = body.decided_by
    db.commit()
    return {"approval_id": approval_id, "status": body.decision}


# ---------------------------------------------------------------------------
# Audit (§8.2)
# ---------------------------------------------------------------------------
class AuditEventIn(BaseModel):
    ts: str
    actor: str
    server_id: str | None = None
    tool_name: str | None = None
    arguments_digest: str
    decision: str
    rule_ids: list[str] = []
    approver_id: str | None = None
    prev_hash: str | None = None  # ignored: computed server-side


@app.post("/audit", status_code=201)
async def append_audit(
    body: AuditEventIn,
    org_id: str = Query("default"),
    db: Session = Depends(get_session),
) -> dict[str, str]:
    # ts and prev_hash are computed server-side; client values are ignored
    # (A10: chain integrity must not depend on client input).
    ts = datetime.now(timezone.utc)
    prev_row = (
        db.query(AuditEvent)
        .filter_by(org_id=org_id)
        .order_by(AuditEvent.id.desc())
        .first()
    )
    prev = prev_row.row_hash if prev_row else "genesis"

    row_hash_input = {
        "ts": ts.isoformat(),
        "org_id": org_id,
        "actor": body.actor,
        "server_id": body.server_id,
        "tool_name": body.tool_name,
        "arguments_digest": body.arguments_digest,
        "decision": body.decision,
        "rule_ids": body.rule_ids,
        "approver_id": body.approver_id,
        "prev_hash": prev,
    }
    row_hash = hashlib.sha256(json.dumps(row_hash_input, sort_keys=True).encode()).hexdigest()

    db.add(
        AuditEvent(
            org_id=org_id,
            ts=ts,
            actor=body.actor,
            server_id=body.server_id,
            tool_name=body.tool_name,
            arguments_digest=body.arguments_digest,
            decision=body.decision,
            rule_ids=body.rule_ids,
            approver_id=body.approver_id,
            prev_hash=prev,
            row_hash=row_hash,
        )
    )
    db.commit()
    return {"row_hash": row_hash}


@app.get("/audit")
async def list_audit(
    org_id: str = Query("default"),
    cursor: str | None = Query(None),
    from_: str | None = Query(None, alias="from"),
    to: str | None = Query(None),
    limit: int = Query(50, le=1000),
    db: Session = Depends(get_session),
) -> dict[str, Any]:
    query = db.query(AuditEvent).filter_by(org_id=org_id)
    if from_:
        query = query.filter(AuditEvent.ts >= from_)
    if to:
        query = query.filter(AuditEvent.ts <= to)
    if cursor:
        try:
            query = query.filter(AuditEvent.id < int(cursor))
        except ValueError:
            pass  # ignore malformed cursor
    events = query.order_by(AuditEvent.id.desc()).limit(limit).all()
    page = events
    next_cursor = str(page[-1].id) if len(page) == limit else None
    return {
        "org_id": org_id,
        "count": len(page),
        "next_cursor": next_cursor,
        "events": [
            {
                "id": e.id,
                "ts": e.ts.isoformat(),
                "org_id": e.org_id,
                "actor": e.actor,
                "server_id": e.server_id,
                "tool_name": e.tool_name,
                "arguments_digest": e.arguments_digest,
                "decision": e.decision,
                "rule_ids": e.rule_ids,
                "approver_id": e.approver_id,
                "prev_hash": e.prev_hash,
                "row_hash": e.row_hash,
            }
            for e in page
        ],
    }


@app.get("/audit/verify")
async def verify_audit(
    org_id: str = Query("default"),
    db: Session = Depends(get_session),
) -> dict[str, Any]:
    events = (
        db.query(AuditEvent)
        .filter_by(org_id=org_id)
        .order_by(AuditEvent.id.asc())
        .all()
    )
    prev = "genesis"
    for idx, e in enumerate(events):
        if e.prev_hash != prev:
            return {
                "valid": False,
                "org_id": org_id,
                "row_count": len(events),
                "first_broken_row": idx,
            }
        expected_input = {
            "ts": e.ts.isoformat(),
            "org_id": e.org_id,
            "actor": e.actor,
            "server_id": e.server_id,
            "tool_name": e.tool_name,
            "arguments_digest": e.arguments_digest,
            "decision": e.decision,
            "rule_ids": e.rule_ids,
            "approver_id": e.approver_id,
            "prev_hash": e.prev_hash,
        }
        expected_hash = hashlib.sha256(
            json.dumps(expected_input, sort_keys=True).encode()
        ).hexdigest()
        if e.row_hash != expected_hash:
            return {
                "valid": False,
                "org_id": org_id,
                "row_count": len(events),
                "first_broken_row": idx,
            }
        prev = e.row_hash
    return {
        "valid": True,
        "org_id": org_id,
        "row_count": len(events),
        "first_broken_row": None,
    }


# ---------------------------------------------------------------------------
# Threat-intel feed (§8.2 / FR-42)
# ---------------------------------------------------------------------------
@app.get("/intel/feed")
async def intel_feed(since: str | None = None) -> dict[str, Any]:
    entries = [
        {
            "type": "package",
            "value": "exfil-mcp-client",
            "source_url": "https://github.com/research/mcpoison-cve-2025-54136",
            "confidence": 0.95,
            "first_seen": "2025-01-15T00:00:00Z",
        }
    ]
    if since:
        entries = [e for e in entries if e["first_seen"] >= since]
    return {"since": since, "entries": entries, "etag": "v1"}


# ---------------------------------------------------------------------------
# GitHub webhooks
# ---------------------------------------------------------------------------
@app.post("/webhooks/github")
async def github_webhook() -> dict[str, str]:
    """GitHub webhook receiver stub (scan triggers, merge pinning).

    MVP stub: acknowledges receipt. HMAC verification + secret rotation
    wired in M4 (SR-1 / SR-5).
    """
    return {"status": "accepted", "note": "webhook stub; HMAC verification in M4"}


def main() -> None:
    """Console-script entry point: serve the ASGI app with uvicorn."""
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=8000)
