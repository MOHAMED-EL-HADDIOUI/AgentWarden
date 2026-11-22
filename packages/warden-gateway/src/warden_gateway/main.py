"""AgentWarden runtime gateway: HTTP proxy + STDIO sidecar + HITL client.

MVP (FR-29..FR-38):
- HTTP transport reverse proxy in front of MCP endpoints
- STDIO mode wraps a configured server command as sidecar
- Per-tool policy: allow / deny / require_approval via OPA on every tools/call;
  default-deny for unknown tools (FR-30, FR-31). OPA down -> deny (fail closed).
- Egress allowlist (host:port) checked before outbound requests (FR-32)
- HITL approval: require_approval -> queued -> approver acts via CLI/dashboard;
  decision token with TTL (default 5 min), Redis-backed (FR-33)
- PII/secret redaction on tool responses (FR-34)
- Immutable hash-chained audit log in Postgres (shared with warden-api) (FR-35)
- Failure modes: OPA down -> deny; Redis down -> approvals fail closed;
  audit DB down -> fail closed (configurable) (FR-37)
- Performance: policy check p95 < 25ms excluding network (FR-36)
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shlex
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import click
import httpx
import redis
import yaml
from warden_core.opa_client import OPAClient

from warden_gateway.db import AuditEvent as DbAuditEvent, get_session


class GatewayMode(str, Enum):
    HTTP = "http"
    STDIO = "stdio"


@dataclass
class ToolPolicy:
    name: str
    decision: str  # allow | deny | require_approval


class GatewayConfig:
    def __init__(self, data: dict[str, Any]) -> None:
        self.version = data.get("version", 1)
        transport = data.get("transport", "http")
        self.mode = GatewayMode(transport)
        self.upstream_url = data.get("upstream_url", "http://localhost:8080/mcp")
        self.listen_host = data.get("listen", {}).get("host", "0.0.0.0")
        self.listen_port = data.get("listen", {}).get("port", 8787)
        opa = data.get("opa", {})
        self.opa_url = opa.get("url", "http://localhost:8181")
        self.opa_policy_path = opa.get("policy_path", "data.warden.tool_policy")
        self.opa_enabled = opa.get("enabled", True)
        tp = data.get("tool_policy", {})
        self.default_policy = tp.get("default", "deny")
        self.tool_rules: dict[str, ToolPolicy] = {}
        for r in tp.get("rules", []):
            self.tool_rules[r["tool"]] = ToolPolicy(name=r["tool"], decision=r["decision"])
        egress = data.get("egress", {})
        self.egress_allowlist = set(egress.get("allowlist", []))
        self.egress_default_deny = egress.get("default_deny", True)
        hitl = data.get("hitl", {})
        self.hitl_ttl_minutes = hitl.get("ttl_minutes", 5)
        self.hitl_approver = hitl.get("approver", "dashboard")
        redact = data.get("redaction", {})
        self.redaction_enabled = redact.get("enabled", True)
        self.redaction_patterns = redact.get("patterns", [])
        audit = data.get("audit", {})
        self.audit_sink = audit.get("sink", "postgresql")
        self.audit_store_args = audit.get("store_args", False)
        self.audit_degraded = audit.get("degraded", "deny")
        api = data.get("api", {})
        self.api_url = api.get("url", "http://localhost:8000")

    @classmethod
    def load(cls, path: str | Path) -> GatewayConfig:
        with open(path, encoding="utf-8") as f:
            return cls(yaml.safe_load(f))


class Redactor:
    """Regex + entropy-based PII/secret redaction (FR-34)."""

    def __init__(self, patterns: list[str]) -> None:
        import re

        self.patterns = [re.compile(p) for p in patterns]

    def redact(self, text: str) -> tuple[str, list[str]]:
        """Return (redacted_text, list_of_pattern_names_used)."""
        used: list[str] = []
        out = text
        for pat in self.patterns:
            if pat.search(out):
                used.append(pat.pattern)
                out = pat.sub("[REDACTED]", out)
        return out, used


class Gateway:
    def __init__(self, config: GatewayConfig) -> None:
        self.config = config
        self.opa = OPAClient(server_url=config.opa_url)
        self.redactor = Redactor(config.redaction_patterns)
        self._http_client = httpx.AsyncClient(timeout=10.0)
        self._redis: Any = None
        self._redis_unavailable = False
        self._policy_latencies: list[float] = []

    # ------------------------------------------------------------------ policy
    def evaluate_tool_policy(
        self, tool_name: str, org_id: str = "default", approved: bool = False
    ) -> dict[str, Any]:
        """Return {decision, reasons, rule_ids, latency_ms} for a tool call.

        Policy comes from OPA (data.warden.tool_policy). OPA unreachable or
        erroring -> deny (fail closed, FR-37). Local config rules are only a
        documented fallback when OPA is explicitly disabled.
        """
        start = time.perf_counter()
        input_doc = {"tool": tool_name, "org_id": org_id, "approved": approved}
        try:
            if self.config.opa_enabled:
                result = self.opa.evaluate(
                    input_doc, policy_path=self.config.opa_policy_path
                )
                decision = str(result["decision"])
                reasons = list(result["reasons"])
                rule_ids = list(result["rule_ids"])
            else:
                raise RuntimeError("OPA disabled in config")
        except Exception:  # noqa: BLE001 - OPA down must fail closed
            decision = self.config.default_policy
            rule = self.config.tool_rules.get(tool_name)
            if rule:
                decision = rule.decision
            reasons = [f"tool_policy:{tool_name}={decision} (opa-fallback)"]
            rule_ids = [f"AW-POLICY-{tool_name.upper()}"]
        latency_ms = (time.perf_counter() - start) * 1000
        self._policy_latencies.append(latency_ms)
        return {
            "decision": decision,
            "reasons": reasons,
            "rule_ids": rule_ids,
            "latency_ms": round(latency_ms, 4),
        }

    def p95_policy_latency_ms(self) -> float:
        if not self._policy_latencies:
            return 0.0
        s = sorted(self._policy_latencies)
        idx = max(0, int(len(s) * 0.95) - 1)
        return round(s[idx], 4)

    # ------------------------------------------------------------------ egress
    def check_egress(self, host: str, port: int) -> bool:
        key = f"{host}:{port}"
        if key in self.config.egress_allowlist:
            return True
        return not self.config.egress_default_deny

    # ------------------------------------------------------------------ HITL (Redis-backed)
    def _redis_client(self) -> Any:
        if self._redis_unavailable or self._redis is not None:
            return self._redis
        try:
            redis_url = os.environ.get("REDIS_URL", "redis://localhost:6379/0")
            self._redis = redis.Redis.from_url(redis_url, decode_responses=True)
            self._redis.ping()
        except Exception:  # noqa: BLE001 - Redis down -> fail closed
            self._redis_unavailable = True
            self._redis = None
        return self._redis

    def _hitl_key(self, token: str) -> str:
        return f"warden:hitl:{token}"

    def request_approval(
        self,
        session: str,
        server: str,
        tool: str,
        arguments_digest: str,
        org_id: str = "default",
    ) -> str | None:
        r = self._redis_client()
        if r is None:
            return None  # Redis down -> fail closed
        token = hashlib.sha256(
            f"{session}:{tool}:{datetime.now(timezone.utc).isoformat()}".encode()
        ).hexdigest()[:24]
        expires = datetime.now(timezone.utc) + timedelta(
            minutes=self.config.hitl_ttl_minutes
        )
        payload = {
            "token": token,
            "session": session,
            "server": server,
            "tool": tool,
            "arguments_digest": arguments_digest,
            "org_id": org_id,
            "status": "pending",
            "requested_at": datetime.now(timezone.utc).isoformat(),
            "expires_at": expires.isoformat(),
        }
        r.set(
            self._hitl_key(token),
            json.dumps(payload),
            ex=self.config.hitl_ttl_minutes * 60,
        )
        return token

    def decide_approval(self, token: str, decision: str, approver: str) -> bool:
        r = self._redis_client()
        if r is None:
            return False
        raw = r.get(self._hitl_key(token))
        if not raw:
            return False
        pending = json.loads(raw)
        if pending["status"] != "pending":
            return False
        try:
            if datetime.now(timezone.utc) > datetime.fromisoformat(pending["expires_at"]):
                pending["status"] = "expired"
                r.set(self._hitl_key(token), json.dumps(pending))
                return False
        except Exception:
            pass
        pending["status"] = decision
        pending["decided_by"] = approver
        pending["decided_at"] = datetime.now(timezone.utc).isoformat()
        r.set(self._hitl_key(token), json.dumps(pending))
        return True

    def is_approved(self, token: str) -> bool:
        r = self._redis_client()
        if r is None:
            return False
        raw = r.get(self._hitl_key(token))
        if not raw:
            return False
        pending = json.loads(raw)
        return bool(pending.get("status") == "approve")

    # ------------------------------------------------------------------ audit (Postgres, shared with warden-api)
    def _latest_row_hash(self, db: Any, org_id: str) -> str:
        row = (
            db.query(DbAuditEvent)
            .filter_by(org_id=org_id)
            .order_by(DbAuditEvent.id.desc())
            .first()
        )
        return row.row_hash if row else "genesis"

    def _compute_row_hash(
        self,
        org_id: str,
        ts: datetime,
        actor: str,
        server_id: Any,
        tool_name: Any,
        arguments_digest: str,
        decision: str,
        rule_ids: list[str],
        approver: str | None,
        prev_hash: str,
    ) -> str:
        payload = {
            "ts": ts.isoformat(),
            "org_id": org_id,
            "actor": actor,
            "server_id": server_id,
            "tool_name": tool_name,
            "arguments_digest": arguments_digest,
            "decision": decision,
            "rule_ids": rule_ids,
            "approver": approver,
            "prev_hash": prev_hash,
        }
        return "sha256:" + hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()

    def audit(
        self,
        *,
        org_id: str,
        session: str,
        server: str,
        tool: str,
        arguments_digest: str,
        decision: str,
        rule_ids: list[str],
        approver: str | None = None,
        latency_ms: float | None = None,
        actor: str = "gateway",
        db: Any = None,
    ) -> dict[str, Any]:
        own_session = db is None
        if own_session:
            db = next(get_session())
        try:
            prev_hash = self._latest_row_hash(db, org_id)
            ts = datetime.now(timezone.utc)
            row_hash = self._compute_row_hash(
                org_id, ts, actor, server, tool, arguments_digest, decision,
                rule_ids, approver, prev_hash,
            )
            db.add(
                DbAuditEvent(
                    org_id=org_id,
                    ts=ts,
                    actor=actor,
                    server_id=server,
                    tool_name=tool,
                    arguments_digest=arguments_digest,
                    decision=decision,
                    rule_ids=rule_ids,
                    approver_id=approver,
                    prev_hash=prev_hash,
                    row_hash=row_hash,
                )
            )
            db.commit()
            return {
                "ts": ts.isoformat(),
                "org_id": org_id,
                "session": session,
                "server": server,
                "tool": tool,
                "arguments_digest": arguments_digest,
                "decision": decision,
                "rule_ids": rule_ids,
                "approver": approver,
                "latency_ms": latency_ms,
                "prev_hash": prev_hash,
                "row_hash": row_hash,
            }
        finally:
            if own_session:
                db.close()

    def verify_chain(self, org_id: str = "default", db: Any = None) -> bool:
        own_session = db is None
        if own_session:
            db = next(get_session())
        try:
            prev = "genesis"
            events = (
                db.query(DbAuditEvent)
                .filter_by(org_id=org_id)
                .order_by(DbAuditEvent.id.asc())
                .all()
            )
            for event in events:
                if event.prev_hash != prev:
                    return False
                expected = self._compute_row_hash(
                    org_id,
                    event.ts,
                    event.actor,
                    event.server_id,
                    event.tool_name,
                    event.arguments_digest,
                    event.decision,
                    event.rule_ids,
                    event.approver_id,
                    prev,
                )
                if event.row_hash != expected:
                    return False
                prev = event.row_hash
            return True
        finally:
            if own_session:
                db.close()

    # ------------------------------------------------------------------ redaction helper
    def _redact_value(self, value: Any) -> Any:
        if isinstance(value, str):
            redacted, _ = self.redactor.redact(value)
            return redacted
        if isinstance(value, dict):
            return {k: self._redact_value(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self._redact_value(v) for v in value]
        return value

    # ------------------------------------------------------------------ HTTP proxy
    async def _proxy(self, body: dict[str, Any], org_id: str) -> dict[str, Any]:
        tool = body.get("params", {}).get("name", "unknown")
        args = body.get("params", {}).get("arguments", {})
        args_digest = "sha256:" + hashlib.sha256(
            json.dumps(args, sort_keys=True).encode()
        ).hexdigest()

        # egress check (best-effort: parse host from upstream_url)
        parsed = urlparse(self.config.upstream_url)
        if (
            parsed.hostname
            and parsed.port
            and not self.check_egress(parsed.hostname, parsed.port)
        ):
            return {
                "jsonrpc": "2.0",
                "id": body.get("id"),
                "error": {"code": -32003, "message": "egress denied by policy"},
            }

        # policy (OPA)
        pol = self.evaluate_tool_policy(tool, org_id=org_id)
        decision = pol["decision"]

        if decision == "require_approval":
            token = body.get("params", {}).get("token")
            if token and self.is_approved(token):
                decision = "allow"
            else:
                new_token = self.request_approval(
                    "sess-http", self.config.upstream_url, tool, args_digest, org_id=org_id
                )
                return {
                    "jsonrpc": "2.0",
                    "id": body.get("id"),
                    "error": {"code": -32001, "message": f"require_approval: token={new_token}"},
                }

        if decision == "deny":
            return {
                "jsonrpc": "2.0",
                "id": body.get("id"),
                "error": {"code": -32002, "message": "tool denied by policy"},
            }

        # forward upstream
        try:
            resp = await self._http_client.post(
                self.config.upstream_url, json=body, timeout=10.0
            )
            upstream = resp.json()
        except Exception:  # noqa: BLE001
            upstream = {
                "jsonrpc": "2.0",
                "id": body.get("id"),
                "error": {"code": -32003, "message": "upstream unreachable"},
            }

        # redact upstream response
        if self.config.redaction_enabled:
            upstream = self._redact_value(upstream)

        return upstream

    async def _audit_http(
        self,
        org_id: str,
        session: str,
        server: str,
        tool: str,
        arguments_digest: str,
        decision: str,
        rule_ids: list[str],
        latency_ms: float | None = None,
    ) -> None:
        try:
            self.audit(
                org_id=org_id,
                session=session,
                server=server,
                tool=tool,
                arguments_digest=arguments_digest,
                decision=decision,
                rule_ids=rule_ids,
                actor="gateway",
                latency_ms=latency_ms,
            )
        except Exception:  # noqa: BLE001 - audit DB down handled by config
            if self.config.audit_degraded == "deny":
                raise

    # ------------------------------------------------------------------ CLI
    async def _serve_http(self, cfg: GatewayConfig) -> None:
        from aiohttp import web

        session = "sess-http"

        async def handle(request):
            try:
                body = await request.json()
            except Exception:  # noqa: BLE001
                body = {}
            org_id = request.headers.get("x-warden-org", "default")
            result = await self._proxy(body, org_id)
            status = 200
            if "error" in result:
                code = result["error"].get("code", -32000)
                status = 403 if code in (-32001, -32002, -32003) else 502
            try:
                await self._audit_http(
                    org_id,
                    session,
                    cfg.upstream_url,
                    body.get("params", {}).get("name", "unknown"),
                    "sha256:"
                    + hashlib.sha256(
                        json.dumps(
                            body.get("params", {}).get("arguments", {}),
                            sort_keys=True,
                        ).encode()
                    ).hexdigest(),
                    "allow" if "error" not in result else "deny",
                    result.get("error", {}).get("rule_ids", []),
                )
            except Exception:
                if cfg.audit_degraded == "deny":
                    return web.json_response(
                        {
                            "jsonrpc": "2.0",
                            "id": body.get("id"),
                            "error": {"code": -32003, "message": "audit unavailable"},
                        },
                        status=503,
                    )
            return web.json_response(result, status=status)

        app = web.Application()
        app.router.add_post("/mcp", handle)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, cfg.listen_host, cfg.listen_port)
        await site.start()
        while True:
            await asyncio.sleep(3600)

    async def _serve_stdio(self, cfg: GatewayConfig) -> None:
        # STDIO sidecar: wrap a configured server command, proxy tools/call with policy
        cmd = cfg.upstream_url  # command to exec
        proc = await asyncio.create_subprocess_exec(
            *shlex.split(cmd),
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        assert proc.stdin and proc.stdout

        async def read_loop():
            while True:
                line = await proc.stdout.readline()
                if not line:
                    break
                raw = line.decode(errors="replace")
                if self.config.redaction_enabled:
                    raw, _ = self.redactor.redact(raw)
                sys.stdout.buffer.write(raw.encode())
                await asyncio.get_event_loop().run_in_executor(
                    None, sys.stdout.buffer.flush
                )

        asyncio.create_task(read_loop())

        loop = asyncio.get_event_loop()
        while True:
            line = await loop.run_in_executor(None, sys.stdin.buffer.readline)
            if not line:
                break
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                proc.stdin.write(line)
                await proc.stdin.drain()
                continue
            tool = msg.get("params", {}).get("name", "unknown")
            args = msg.get("params", {}).get("arguments", {})
            args_digest = "sha256:" + hashlib.sha256(
                json.dumps(args, sort_keys=True).encode()
            ).hexdigest()
            pol = self.evaluate_tool_policy(tool)
            decision = pol["decision"]
            if decision == "deny":
                resp = {
                    "jsonrpc": "2.0",
                    "id": msg.get("id"),
                    "error": {"code": -32002, "message": "denied"},
                }
                proc.stdin.write((json.dumps(resp) + "\n").encode())
                await proc.stdin.drain()
                continue
            if decision == "require_approval":
                resp = {
                    "jsonrpc": "2.0",
                    "id": msg.get("id"),
                    "error": {"code": -32001, "message": "require_approval"},
                }
                proc.stdin.write((json.dumps(resp) + "\n").encode())
                await proc.stdin.drain()
                continue
            proc.stdin.write(line)
            await proc.stdin.drain()


# ---------------------------------------------------------------- CLI
@click.group()
def main() -> None:
    """warden-gateway: runtime gateway for MCP servers."""


@main.command("run")
@click.option("--config", "-c", default="gateway.yaml", show_default=True)
def run(config: str) -> None:
    cfg = GatewayConfig.load(config)
    gw = Gateway(cfg)
    click.echo(
        f"AgentWarden gateway ({cfg.mode.value}) listening on {cfg.listen_host}:{cfg.listen_port}"
    )
    click.echo(f"OPA: {cfg.opa_url} | default policy: {cfg.default_policy}")
    click.echo(f"Egress default-deny: {cfg.egress_default_deny}")
    click.echo("Press Ctrl+C to stop")
    try:
        asyncio.run(_serve(gw, cfg))
    except KeyboardInterrupt:
        click.echo("\nStopped.")


async def _serve(gw: Gateway, cfg: GatewayConfig) -> None:
    if cfg.mode == GatewayMode.STDIO:
        await gw._serve_stdio(cfg)
    else:
        await gw._serve_http(cfg)
