"""AgentWarden API: FastAPI service for scans, inventory, policies, approvals, audit, intel."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(title="AgentWarden API", version="0.1.0.dev0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/readyz")
async def readyz() -> dict[str, str]:
    return {"status": "ready"}


@app.post("/webhooks/github")
async def github_webhook() -> dict[str, str]:
    """GitHub webhook receiver stub (scan triggers, merge pinning).

    MVP stub: verifies nothing yet (HMAC verification to be wired in M4),
    acknowledges receipt so GitHub doesn't redeliver.
    """
    return {"status": "accepted", "note": "webhook stub; HMAC verification in M4"}


@app.get("/api/v1/intel/feed")
async def intel_feed(since: str | None = None) -> dict[str, object]:
    """Threat-intel feed stub (consumed by scanner via --intel-update)."""
    return {"since": since, "entries": [], "etag": "0"}
