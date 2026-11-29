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
import logging
import os
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse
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
    PolicyDecisionOut,
    PolicyEvaluateIn,
    ScanCreate,
    ScanRun,
    ScanStatus,
    new_id,
)
from warden_core.opa_client import OPAClient


# ---------------------------------------------------------------------------
# Auth (A1): API key -> org mapping via WARDEN_API_KEYS (JSON object or
# "key:org,key2:org2"). Presented as X-Warden-Api-Key or Authorization: Bearer.
# When WARDEN_API_KEYS is unset, auth is disabled (dev mode) and org_id is
# taken from the query param as before. Client-supplied org_id is validated
# against the authenticated org, never trusted as a boundary.
# ---------------------------------------------------------------------------
def _api_keys() -> dict[str, str]:
    raw = os.environ.get("WARDEN_API_KEYS", "").strip()
    if not raw:
        return {}
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        mapping: dict[str, str] = {}
        for pair in raw.split(","):
            if ":" in pair:
                k, v = pair.split(":", 1)
                mapping[k.strip()] = v.strip()
        return mapping


def _extract_key(request: Request) -> str | None:
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[len("bearer "):].strip()
    return request.headers.get("x-warden-api-key")


async def current_org(request: Request, org_id: str | None = Query(None)) -> str:
    keys = _api_keys()
    if keys:
        key = _extract_key(request)
        if not key:
            raise HTTPException(status_code=401, detail="missing API key")
        org = keys.get(key)
        if not org:
            raise HTTPException(status_code=401, detail="invalid API key")
    else:
        org = org_id or "default"
    if org_id is not None and org_id != org:
        raise HTTPException(status_code=403, detail="org_id does not match authenticated org")
    return org


# ---------------------------------------------------------------------------
# CORS (A1): never combine wildcard origins with credentials.
# ---------------------------------------------------------------------------
_cors_origins = [o.strip() for o in os.environ.get("WARDEN_CORS_ORIGINS", "").split(",") if o.strip()]

app = FastAPI(title="AgentWarden API", version="0.1.0.dev0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=bool(_cors_origins),
    allow_methods=["*"],
    allow_headers=["*"],
)

_logger = logging.getLogger("warden-api")

# ---------------------------------------------------------------------------
# Metrics (P3): dependency-free Prometheus exposition. Counters live in-process;
# label on the route template (not the raw path) so scan IDs cannot explode
# cardinality. No org or payload data is exposed.
# ---------------------------------------------------------------------------
_metrics_lock = threading.Lock()
_request_counts: dict[tuple[str, str, str], int] = {}
_request_duration_sums: dict[tuple[str, str, str], float] = {}


def _record_metric(method: str, path: str, status: int, duration_s: float) -> None:
    key = (method, path, str(status))
    with _metrics_lock:
        _request_counts[key] = _request_counts.get(key, 0) + 1
        _request_duration_sums[key] = _request_duration_sums.get(key, 0.0) + duration_s


def _route_label(request: Request) -> str:
    route = request.scope.get("route")
    return getattr(route, "path", request.url.path)


def _prom_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


@app.middleware("http")
async def _request_logging(request: Request, call_next):
    start = time.time()
    try:
        response = await call_next(request)
    except Exception:
        _logger.exception("request failed: %s %s", request.method, request.url.path)
        raise
    duration_s = time.time() - start
    path = _route_label(request)
    _record_metric(request.method, path, response.status_code, duration_s)
    _logger.info(
        "%s %s %s %.1fms",
        request.method,
        path,
        response.status_code,
        duration_s * 1000,
    )
    return response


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


@app.get("/metrics", include_in_schema=False)
async def metrics() -> PlainTextResponse:
    with _metrics_lock:
        counts = dict(_request_counts)
        sums = dict(_request_duration_sums)
    lines = [
        "# HELP warden_http_requests_total Total HTTP requests by route.",
        "# TYPE warden_http_requests_total counter",
    ]
    for (method, path, status), count in sorted(counts.items()):
        labels = (
            f'method="{_prom_label(method)}",'
            f'path="{_prom_label(path)}",'
            f'status="{_prom_label(status)}"'
        )
        lines.append(f"warden_http_requests_total{{{labels}}} {count}")
    lines += [
        "# HELP warden_http_request_duration_seconds_sum Cumulative request time.",
        "# TYPE warden_http_request_duration_seconds_sum counter",
    ]
    for (method, path, status), total in sorted(sums.items()):
        labels = (
            f'method="{_prom_label(method)}",'
            f'path="{_prom_label(path)}",'
            f'status="{_prom_label(status)}"'
        )
        lines.append(f"warden_http_request_duration_seconds_sum{{{labels}}} {total:.6f}")
    lines += [
        "# HELP warden_http_request_duration_seconds_count Request count for latency.",
        "# TYPE warden_http_request_duration_seconds_count counter",
    ]
    for (method, path, status), count in sorted(counts.items()):
        labels = (
            f'method="{_prom_label(method)}",'
            f'path="{_prom_label(path)}",'
            f'status="{_prom_label(status)}"'
        )
        lines.append(f"warden_http_request_duration_seconds_count{{{labels}}} {count}")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/plain; version=0.0.4")


# ---------------------------------------------------------------------------
# Scans (§8.2)
# ---------------------------------------------------------------------------
@app.post("/scans", status_code=201)
async def create_scan(
    body: ScanCreate,
    org: str = Depends(current_org),
    db: Session = Depends(get_session),  # noqa: B008
) -> dict[str, str]:
    db_org = db.get(Org, org)
    if not db_org:
        db_org = Org(id=org, name=org, slug=org)
        db.add(db_org)
        db.commit()
    scan = ScanRun(
        id=new_id(),
        org_id=org,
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
            org_id=org,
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


@app.get("/scans")
async def list_scans(
    org: str = Depends(current_org),
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_session),  # noqa: B008
) -> dict[str, Any]:
    scans = (
        db.query(Scan)
        .filter_by(org_id=org)
        .order_by(Scan.started_at.desc())
        .limit(limit)
        .all()
    )
    items: list[dict[str, Any]] = []
    for s in scans:
        findings_count = db.query(Finding).filter_by(scan_run_id=s.id).count()
        duration = None
        if s.finished_at and s.started_at:
            duration = round((s.finished_at - s.started_at).total_seconds(), 2)
        items.append(
            {
                "id": s.id,
                "org_id": s.org_id,
                "commit": s.commit_sha or "-",
                "status": s.status,
                "findings": findings_count,
                "duration": duration,
                "llm": s.llm_enabled,
                "started_at": s.started_at.isoformat(),
            }
        )
    return {"org_id": org, "count": len(items), "scans": items}


@app.get("/scans/{scan_id}")
async def get_scan(
    scan_id: str,
    org: str = Depends(current_org),
    db: Session = Depends(get_session),  # noqa: B008
) -> dict[str, Any]:
    scan = db.get(Scan, scan_id)
    if not scan or scan.org_id != org:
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
    org: str = Depends(current_org),
    db: Session = Depends(get_session),  # noqa: B008
) -> dict[str, Any]:
    # Servers are persisted via the gateway; keep an org-scoped placeholder.
    return {"org_id": org, "servers": [], "count": 0}


@app.get("/inventory/servers/{server_id}")
async def get_server(server_id: str, org: str = Depends(current_org)) -> dict[str, Any]:
    return {"id": server_id, "org_id": org}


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
    org: str = Depends(current_org),
    db: Session = Depends(get_session),  # noqa: B008
) -> dict[str, str]:
    db_org = db.get(Org, org)
    if not db_org:
        db_org = Org(id=org, name=org, slug=org)
        db.add(db_org)
        db.commit()
    pid = new_id()
    db.add(
        Policy(
            id=pid,
            org_id=org,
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
    org: str = Depends(current_org),
    db: Session = Depends(get_session),  # noqa: B008
) -> dict[str, Any]:
    policies = db.query(Policy).filter_by(org_id=org).all()
    return {
        "org_id": org,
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
async def evaluate_policy(
    policy_id: str,
    body: PolicyEvaluateIn,
    db: Session = Depends(get_session),  # noqa: B008
) -> PolicyDecisionOut:
    # Evaluate the input document against the policy's Rego pack via OPA.
    # Fail closed (deny) if the policy is missing or OPA is unreachable.
    policy = db.get(Policy, policy_id)
    if policy is None:
        return PolicyDecisionOut(
            decision="deny",
            reasons=[f"policy {policy_id} not found"],
            rule_ids=[],
        )

    pack_ref = policy.pack_ref or "owasp-mcp-top10"
    # Prefer the OPA server (OPA_URL) — in compose OPA already has the pack
    # loaded from /policies. Fall back to a local `opa` binary if OPA_URL is
    # unset. Fail closed (deny) if neither is reachable.
    opa_url = os.environ.get("OPA_URL", "").strip()
    if opa_url:
        client = OPAClient(server_url=opa_url)
    else:
        client = OPAClient(
            opa_path=os.environ.get("OPA_BIN", "opa"),
            bundle_path=pack_ref,
        )
    try:
        input_doc = dict(body.input)
        # The Rego pack reads findings under input.scan.findings.
        if "scan" not in input_doc and "findings" in input_doc:
            input_doc = {"scan": {"findings": input_doc["findings"]}}
        result = client.evaluate(input_doc, policy_path="data.warden.owasp")
    except Exception:  # noqa: BLE001 - OPA unreachable -> fail closed
        return PolicyDecisionOut(
            decision="deny",
            reasons=[f"OPA unavailable for pack {pack_ref}"],
            rule_ids=[],
        )

    return PolicyDecisionOut(
        decision=str(result.decision.value),
        reasons=list(result.reasons),
        rule_ids=list(result.rule_ids),
    )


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
    org: str = Depends(current_org),
    db: Session = Depends(get_session),  # noqa: B008
) -> dict[str, Any]:
    approvals = db.query(Approval).filter_by(org_id=org).all()
    return {
        "org_id": org,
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
    org: str = Depends(current_org),
    db: Session = Depends(get_session),  # noqa: B008
) -> dict[str, str]:
    aid = new_id()
    expires = datetime.now(timezone.utc) + timedelta(minutes=body.ttl_minutes)
    db.add(
        Approval(
            id=aid,
            org_id=org,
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
    org: str = Depends(current_org),
    db: Session = Depends(get_session),  # noqa: B008
) -> dict[str, str]:
    a = db.get(Approval, approval_id)
    if not a or a.org_id != org:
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
def _canonical_ts(ts: datetime) -> str:
    """Stable timestamp string for hash chaining.

    Normalise to UTC and drop tzinfo: the append path hashes an aware
    datetime (`...+00:00`) but Postgres returns it naive on read, which made
    `ts.isoformat()` differ between write and verify and broke every chain.
    """
    if ts.tzinfo is not None:
        ts = ts.astimezone(timezone.utc).replace(tzinfo=None)
    return ts.isoformat()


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
    org: str = Depends(current_org),
    db: Session = Depends(get_session),  # noqa: B008
) -> dict[str, str]:
    # ts and prev_hash are computed server-side; client values are ignored
    # (A10: chain integrity must not depend on client input).
    ts = datetime.now(timezone.utc)
    prev_row = (
        db.query(AuditEvent)
        .filter_by(org_id=org)
        .order_by(AuditEvent.id.desc())
        .first()
    )
    prev = prev_row.row_hash if prev_row else "genesis"

    row_hash_input = {
        "ts": _canonical_ts(ts),
        "org_id": org,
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
            org_id=org,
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
    org: str = Depends(current_org),
    cursor: str | None = Query(None),
    from_: str | None = Query(None, alias="from"),
    to: str | None = Query(None),
    limit: int = Query(50, le=1000),
    db: Session = Depends(get_session),  # noqa: B008
) -> dict[str, Any]:
    query = db.query(AuditEvent).filter_by(org_id=org)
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
        "org_id": org,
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
    org: str = Depends(current_org),
    db: Session = Depends(get_session),  # noqa: B008
) -> dict[str, Any]:
    events = (
        db.query(AuditEvent)
        .filter_by(org_id=org)
        .order_by(AuditEvent.id.asc())
        .all()
    )
    prev = "genesis"
    for idx, e in enumerate(events):
        if e.prev_hash != prev:
            return {
                "valid": False,
                "org_id": org,
                "row_count": len(events),
                "first_broken_row": idx,
            }
        expected_input = {
            "ts": _canonical_ts(e.ts),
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
                "org_id": org,
                "row_count": len(events),
                "first_broken_row": idx,
            }
        prev = e.row_hash
    return {
        "valid": True,
        "org_id": org,
        "row_count": len(events),
        "first_broken_row": None,
    }


# ---------------------------------------------------------------------------
# Threat-intel feed (§8.2 / FR-42)
# ---------------------------------------------------------------------------
@app.get("/intel/feed")
async def intel_feed(since: str | None = None) -> dict[str, Any]:
    """Serve the curated threat-intel dataset (intel/seed.jsonl).

    Previously returned a single hardcoded stub entry while the real 50-entry
    feed existed on disk — the dashboard showed one indicator and the claim
    "50+ cited indicators" was untrue through the API.
    """
    entries: list[dict[str, Any]] = []
    path = Path(os.environ.get("WARDEN_INTEL_PATH", "intel/seed.jsonl"))
    if not path.is_absolute():
        # Try cwd, then alongside the package (installed layouts).
        candidates = [Path.cwd() / path, Path(__file__).resolve().parents[4] / path]
        path = next((c for c in candidates if c.exists()), path)
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError:
                continue
            value = raw.get("value") or raw.get("name")
            entries.append(
                {
                    "type": raw.get("type", "package"),
                    "value": value,
                    "ecosystem": raw.get("ecosystem"),
                    "source_url": raw.get("source_url", ""),
                    "confidence": raw.get("confidence", 0.0),
                    "first_seen": raw.get("first_seen", ""),
                    "citation": raw.get("citation"),
                    "tags": raw.get("tags", []),
                    "active": raw.get("active", True),
                    "unverified": raw.get("unverified", False),
                }
            )
    if since:
        entries = [e for e in entries if (e["first_seen"] or "") >= since]
    etag = f"v-{len(entries)}"
    return {"since": since, "entries": entries, "etag": etag}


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
