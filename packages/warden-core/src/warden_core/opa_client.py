"""OPA client for policy evaluation (local binary + HTTP sidecar).

Supports both `opa eval` (subprocess, offline) and a running OPA server
(http://addr/v1/data/...). Used by the CLI (`warden policy evaluate`) and
the gateway/API. Interface designed so a later Go/Rust gateway can swap
the backend without changing the policy API contract.
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from enum import Enum
from typing import Any


class Decision(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


@dataclass
class PolicyResult:
    decision: Decision
    reasons: list[str]
    rule_ids: list[str]
    latency_ms: float


class OPAClient:
    """Minimal OPA client.

    `opa_path` points to the local `opa` binary (offline `opa eval` mode).
    `server_url` points to a running OPA server (HTTP). Exactly one should be
    configured; offline mode uses the binary.
    """

    def __init__(
        self,
        opa_path: str | None = None,
        server_url: str | None = None,
        bundle_path: str | None = None,
    ) -> None:
        self.opa_path = opa_path
        self.server_url = server_url
        self.bundle_path = bundle_path

    def evaluate(
        self,
        input_doc: dict[str, Any],
        policy_path: str = "data.warden.owasp",
    ) -> PolicyResult:
        import time

        start = time.perf_counter()
        if self.server_url:
            result = self._eval_http(input_doc, policy_path)
        else:
            result = self._eval_binary(input_doc, policy_path)
        elapsed_ms = (time.perf_counter() - start) * 1000
        return PolicyResult(
            decision=result["decision"],
            reasons=result["reasons"],
            rule_ids=result["rule_ids"],
            latency_ms=elapsed_ms,
        )

    def _eval_binary(
        self, input_doc: dict[str, Any], policy_path: str
    ) -> dict[str, Any]:
        if not self.opa_path:
            raise RuntimeError("no opa_path or server_url configured")
        # Write input to a temp file for opa eval
        import tempfile

        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(input_doc, f)
            input_file = f.name

        data_ref = f"{policy_path}"
        cmd = [
            self.opa_path,
            "eval",
            "--v0-compatible",
            "--format",
            "json",
            "--input",
            input_file,
            data_ref,
        ]
        if self.bundle_path:
            cmd += ["--bundle", self.bundle_path]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
        except FileNotFoundError:
            raise RuntimeError(f"opa binary not found at {self.opa_path}")
        finally:
            import os

            os.unlink(input_file)

        if proc.returncode != 0:
            raise RuntimeError(f"opa eval failed: {proc.stderr}")
        return self._parse_opa_output(json.loads(proc.stdout))

    def _eval_http(
        self, input_doc: dict[str, Any], policy_path: str
    ) -> dict[str, Any]:
        import urllib.request

        # policy_path may arrive as a dotted data ref (data.warden.owasp) or a
        # slash path (warden/owasp). Normalise to a /v1/data/<path> URL.
        path = policy_path.removeprefix("data.")
        path = path.strip("/").replace(".", "/")
        url = f"{self.server_url.rstrip('/') if self.server_url else ''}/v1/data/{path}"
        req = urllib.request.Request(
            url,
            data=json.dumps({"input": input_doc}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = json.loads(resp.read())
        return self._parse_opa_output(body)

    @staticmethod
    def _parse_opa_output(body: dict[str, Any]) -> dict[str, Any]:
        """Extract decision/reasons/rule_ids from an OPA response.

        Handles two shapes:
        - `opa eval`: result is a LIST of {expressions:[{value:...}]}
        - OPA HTTP `/v1/data`: result is the value DICT directly
        """
        result = body.get("result")
        if isinstance(result, dict):
            value = result
        elif isinstance(result, list):
            if not result:
                return {"decision": Decision.DENY, "reasons": [], "rule_ids": []}
            value = result[0].get("expressions", [{}])[0].get("value", {})
        else:
            return {"decision": Decision.DENY, "reasons": [], "rule_ids": []}
        decision_str = str(value.get("decision", "deny")).lower()
        try:
            decision = Decision(decision_str)
        except ValueError:
            decision = Decision.DENY
        return {
            "decision": decision,
            "reasons": list(value.get("reasons", [])),
            "rule_ids": list(value.get("rule_ids", [])),
        }
