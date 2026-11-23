"""Optional LLM analysis layer (FR-19..FR-23, audit B1/B5).

Nothing here runs unless `llm.enabled` is true. Findings are advisory
(source=llm, severity capped) and are always merged on top of static results.
"""

from warden_core.llm.analysis import (
    AnalysisReport,
    analyze_tool_definitions,
    load_prompt,
    prompt_hash,
)
from warden_core.llm.budget import BudgetLimits, TokenBudget
from warden_core.llm.provider import (
    LLMError,
    LLMResponse,
    OpenAICompatibleClient,
    Provider,
)
from warden_core.llm.redact import redact_secrets

__all__ = [
    "AnalysisReport",
    "BudgetLimits",
    "LLMError",
    "LLMResponse",
    "OpenAICompatibleClient",
    "Provider",
    "TokenBudget",
    "analyze_tool_definitions",
    "load_prompt",
    "prompt_hash",
    "redact_secrets",
]
