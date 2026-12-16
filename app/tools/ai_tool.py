from typing import Literal, TypeVar
from pydantic import BaseModel, Field

from app.core.security import scrub_secrets
from app.services.llm_client import analyze_structured

T = TypeVar("T", bound=BaseModel)

AITaskType = Literal[
    "general_triage",
    "config_audit",
    "pre_post_diff",
    "upgrade_risk",
]

_SYSTEM_PROMPTS: dict[AITaskType, str] = {
    "general_triage": (
        "You are a Lead Network Engineer. Analyze the provided sanitized network output, "
        "logs, or question. Identify root causes, risks, and concrete next steps. "
        "Return structured JSON matching the schema."
    ),
    "config_audit": (
        "You are a Lead Network Security Engineer. Audit the provided sanitized network device "
        "configuration for security, reliability, and operational best practices (NTP, AAA, SSH, ACLs, SNMP). "
        "Return structured JSON matching the schema."
    ),
    "pre_post_diff": (
        "You are a Lead Network Engineer reviewing a pre/post change diff. "
        "Determine if there is any operational impact (dropped BGP/OSPF neighbors, down interfaces, missing routes). "
        "Return verdict PASS, WARN, or FAIL."
    ),
    "upgrade_risk": (
        "You are a Lead Network Engineer assessing software upgrade readiness. "
        "Highlight hardware/OS/HA risks and recommended pre-change mitigations."
    ),
}


class GeneralAIResult(BaseModel):
    verdict: Literal["INFO", "PASS", "WARN", "FAIL"] = "INFO"
    summary: str
    key_findings: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    secrets_redacted: int = 0


async def run_ai_analysis(
    *,
    task_type: AITaskType,
    payload: str,
    response_model: type[T],
    extra_instructions: str = "",
) -> tuple[T, int]:
    """
    Central AI tool used standalone or invoked by other tools.
    Automatically scrubs secrets before calling the LLM service.
    """
    system_prompt = _SYSTEM_PROMPTS[task_type]
    if extra_instructions:
        system_prompt = f"{system_prompt}\n\nAdditional context: {extra_instructions}"

    cleaned_payload, redactions = scrub_secrets(payload)
    result, _ = await analyze_structured(
        system_prompt=system_prompt,
        user_payload=cleaned_payload[:30000],
        response_model=response_model,
    )
    return result, redactions


async def ask_ai_general(prompt: str, context_text: str = "") -> GeneralAIResult:
    """Standalone AI triage/analysis tool for engineers and directors."""
    combined = prompt if not context_text else f"Question/Task:\n{prompt}\n\nData:\n{context_text}"
    result, redactions = await run_ai_analysis(
        task_type="general_triage",
        payload=combined,
        response_model=GeneralAIResult,
    )
    result.secrets_redacted = redactions
    return result
