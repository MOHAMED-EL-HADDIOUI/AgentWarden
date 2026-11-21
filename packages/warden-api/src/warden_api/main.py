"""AgentWarden API: FastAPI service for scans, inventory, policies, approvals, audit, intel.

§8.2 REST API contract:
  POST   /scans                  {repo_url|path, config} -> {scan_id}
  GET    /scans/{id}             -> status, stats, findings
  GET    /inventory/servers      -> list + risk
  GET    /inventory/servers/{id} -> tools, hash history, diffs
  POST   /policies               / GET /policies / POST /policies/{id}/evaluate
  GET    /approvals              POST /approvals/{id}/decision {decision, reason}
  GET    /audit?cursor=&from=&to= -> NDJSON-capable audit page
  GET    /intel/feed?since=
  POST   /webhooks/github
  GET    /healthz /readyz

MVP store: in-memory (replaceable with SQLAlchemy/Postgres). Org-scoped on every query.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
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

# ---------------------------------------------------------------------------
# In-memory MVP store (org-scoped). Replace with SQLAlchemy/Postgres in M4+.
# ---------------------------------------------------------------------------
class _Store:
    def __init__(self) -> None:
        self.orgs: dict[str, dict] = {}
        self.scans: dict[str, ScanRun] = {}
        self.findings: dict[str, list[FindingOut]] = {}  # scan_id -> findings
        self.servers: dict[str, dict] = {}
        self.approvals: dict[str, dict] = {}
        self.audit: list[dict] = []
        self.policies: dict[str, dict] = {}

    def org(self, org_id: str) -> dict:
        if org_id not in self.orgs:
            self.orgs[org_id] = {
                "id": org_id,
                "name": org_id,
                "slug": org_id,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
        return self.orgs[org_id]


store = _Store()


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
async def create_scan(body: ScanCreate, org_id: str = Query("default")) -> dict[str, str]:
    store.org(org_id)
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
    store.scans[scan.id] = scan
    return {"scan_id": scan.id}


@app.get("/scans/{scan_id}")
async def get_scan(scan_id: str) -> dict[str, Any]:
    scan = store.scans.get(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="scan not found")
    findings = store.findings.get(scan_id, [])
    return {
        "id": scan.id,
        "org_id": scan.org_id,
        "status": scan.status.value,
        "started_at": scan.started_at.isoformat(),
        "finished_at": scan.finished_at.isoformat() if scan.finished_at else None,
        "stats": scan.stats_json,
        "config": scan.config_json,
        "llm_enabled": scan.llm_enabled,
        "findings": [f.model_dump() for f in findings],
        "findings_count": len(findings),
    }


# ---------------------------------------------------------------------------
# Inventory (§8.2)
# ---------------------------------------------------------------------------
@app.get("/inventory/servers")
async def list_servers(org_id: str = Query("default")) -> dict[str, Any]:
    store.org(org_id)
    servers = [s for s in store.servers.values() if s.get("org_id") == org_id]
    return {"org_id": org_id, "servers": servers, "count": len(servers)}


@app.get("/inventory/servers/{server_id}")
async def get_server(server_id: str, org_id: str = Query("default")) -> dict[str, Any]:
    s = store.servers.get(server_id)
    if not s or s.get("org_id") != org_id:
        raise HTTPException(status_code=404, detail="server not found")
    return s


# ---------------------------------------------------------------------------
# Policies (§8.2)
# ---------------------------------------------------------------------------
class PolicyIn(BaseModel):
    name: str
    pack_ref: str
    body_json: dict[str, Any]
    version: str = "1.0.0"


@app.post("/policies", status_code=201)
async def create_policy(body: PolicyIn, org_id: str = Query("default")) -> dict[str, str]:
    store.org(org_id)
    pid = new_id()
    store.policies[pid] = {
        "id": pid,
        "org_id": org_id,
        "name": body.name,
        "pack_ref": body.pack_ref,
        "body_json": body.body_json,
        "version": body.version,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    return {"policy_id": pid}


@app.get("/policies")
async def list_policies(org_id: str = Query("default")) -> dict[str, Any]:
    store.org(org_id)
    policies = [p for p in store.policies.values() if p.get("org_id") == org_id]
    return {"org_id": org_id, "policies": policies}


@app.post("/policies/{policy_id}/evaluate")
async def evaluate_policy(policy_id: str, body: PolicyEvaluateIn) -> PolicyDecisionOut:
    # MVP: evaluate the input document against default deny logic.
    # policy_id namespaces the evaluation; the policy row is optional.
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
async def list_approvals(org_id: str = Query("default")) -> dict[str, Any]:
    store.org(org_id)
    approvals = [a for a in store.approvals.values() if a.get("org_id") == org_id]
    return {"org_id": org_id, "approvals": approvals}


@app.post("/approvals", status_code=201)
async def request_approval(body: ApprovalIn, org_id: str = Query("default")) -> dict[str, str]:
    store.org(org_id)
    from datetime import timedelta

    aid = new_id()
    expires = datetime.now(timezone.utc) + timedelta(minutes=body.ttl_minutes)
    store.approvals[aid] = {
        "id": aid,
        "org_id": org_id,
        "session_ref": body.session_ref,
        "server_id": body.server_id,
        "tool_name": body.tool_name,
        "arguments_digest": body.arguments_digest,
        "requested_at": datetime.now(timezone.utc).isoformat(),
        "status": "pending",
        "decided_by": None,
        "decided_at": None,
        "decision_reason": None,
        "ttl_expires_at": expires.isoformat(),
    }
    return {"approval_id": aid}


@app.post("/approvals/{approval_id}/decision")
async def decide_approval(
    approval_id: str, body: ApprovalDecisionIn, org_id: str = Query("default")
) -> dict[str, str]:
    a = store.approvals.get(approval_id)
    if not a or a.get("org_id") != org_id:
        raise HTTPException(status_code=404, detail="approval not found")
    if a["status"] != "pending":
        raise HTTPException(status_code=409, detail="already decided")
    a["status"] = body.decision
    a["decided_at"] = datetime.now(timezone.utc).isoformat()
    a["decision_reason"] = body.reason
    a["decided_by"] = body.decided_by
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
    prev_hash: str | None = None


@app.post("/audit", status_code=201)
async def append_audit(body: AuditEventIn, org_id: str = Query("default")) -> dict[str, str]:
    store.org(org_id)
    import hashlib

    prev = body.prev_hash or (store.audit[-1]["row_hash"] if store.audit else "genesis")
    row = {
        "ts": body.ts,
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
    payload = json.dumps(row, sort_keys=True).encode()
    row_hash = hashlib.sha256(payload).hexdigest()
    row["row_hash"] = row_hash
    store.audit.append(row)
    return {"row_hash": row_hash}


@app.get("/audit")
async def list_audit(
    org_id: str = Query("default"),
    cursor: str | None = Query(None),
    from_: str | None = Query(None, alias="from"),
    to: str | None = Query(None),
    limit: int = Query(50, le=1000),
) -> dict[str, Any]:
    store.org(org_id)
    events = [e for e in store.audit if e.get("org_id") == org_id]
    if from_:
        events = [e for e in events if e["ts"] >= from_]
    if to:
        events = [e for e in events if e["ts"] <= to]
    # cursor pagination: return events older than cursor (ts < cursor)
    if cursor:
        events = [e for e in events if e["ts"] < cursor]
    events.sort(key=lambda e: e["ts"], reverse=True)
    page = events[:limit]
    next_cursor = page[-1]["ts"] if len(page) == limit else None
    return {
        "org_id": org_id,
        "count": len(page),
        "next_cursor": next_cursor,
        "events": page,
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
