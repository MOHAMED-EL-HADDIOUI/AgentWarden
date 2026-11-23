"""Token accounting, spend ceiling, and circuit breaker for the LLM layer (B5)."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class BudgetLimits:
    max_calls: int = 20
    max_total_tokens: int = 50_000
    failure_threshold: int = 3


class TokenBudget:
    """Shared, thread-safe budget. Once exhausted or tripped, the caller must
    degrade to static-only analysis (fail closed, never silent)."""

    def __init__(self, limits: BudgetLimits | None = None) -> None:
        self.limits = limits or BudgetLimits()
        self._lock = threading.Lock()
        self.calls = 0
        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.failures = 0
        self.consecutive_failures = 0
        self.degraded_reason: str | None = None

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens

    @property
    def degraded(self) -> bool:
        return self.degraded_reason is not None

    def acquire(self) -> bool:
        """Reserve a call slot. False means: do not call the provider."""
        with self._lock:
            if self.degraded:
                return False
            if self.calls >= self.limits.max_calls:
                self.degraded_reason = f"max_calls ({self.limits.max_calls}) reached"
                return False
            if self.total_tokens >= self.limits.max_total_tokens:
                self.degraded_reason = (
                    f"max_total_tokens ({self.limits.max_total_tokens}) reached"
                )
                return False
            self.calls += 1
            return True

    def record_success(self, prompt_tokens: int, completion_tokens: int) -> None:
        with self._lock:
            self.prompt_tokens += max(prompt_tokens, 0)
            self.completion_tokens += max(completion_tokens, 0)
            self.consecutive_failures = 0
            if self.total_tokens >= self.limits.max_total_tokens and not self.degraded:
                self.degraded_reason = (
                    f"max_total_tokens ({self.limits.max_total_tokens}) reached"
                )

    def record_failure(self) -> None:
        with self._lock:
            self.failures += 1
            self.consecutive_failures += 1
            if (
                self.consecutive_failures >= self.limits.failure_threshold
                and not self.degraded
            ):
                self.degraded_reason = (
                    f"circuit breaker: {self.consecutive_failures} consecutive failures"
                )

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "calls": self.calls,
                "prompt_tokens": self.prompt_tokens,
                "completion_tokens": self.completion_tokens,
                "total_tokens": self.total_tokens,
                "failures": self.failures,
                "degraded": self.degraded,
                "degraded_reason": self.degraded_reason,
                "max_calls": self.limits.max_calls,
                "max_total_tokens": self.limits.max_total_tokens,
            }
