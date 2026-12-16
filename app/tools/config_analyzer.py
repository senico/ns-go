from typing import Literal
from pydantic import BaseModel, Field

from app.tools.ai_tool import run_ai_analysis


class ConfigFinding(BaseModel):
    severity: Literal["HIGH", "MEDIUM", "LOW"]
    title: str
    detail: str
    remediation: str


class ConfigAnalysisResult(BaseModel):
    source: str = "ai_tool"
    secrets_redacted: int = 0
    risk_score: int = Field(ge=0, le=100)
    findings: list[ConfigFinding] = Field(default_factory=list)


async def analyze_config(config_text: str) -> ConfigAnalysisResult:
    result, redactions = await run_ai_analysis(
        task_type="config_audit",
        payload=config_text,
        response_model=ConfigAnalysisResult,
    )
    result.secrets_redacted = redactions
    result.source = "ai_tool"
    return result
