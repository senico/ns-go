import difflib
from typing import Literal
from pydantic import BaseModel, Field

from app.core.security import scrub_secrets
from app.tools.ai_tool import run_ai_analysis


class PrePostResult(BaseModel):
    verdict: Literal["PASS", "WARN", "FAIL"]
    summary: str
    secrets_redacted: int = 0
    changed_lines: int = 0
    impact_items: list[str] = Field(default_factory=list)
    diff_preview: str = ""
    source: str = "ai_tool"


async def validate_pre_post(pre_text: str, post_text: str) -> PrePostResult:
    pre_clean, red_pre = scrub_secrets(pre_text)
    post_clean, red_post = scrub_secrets(post_text)
    total_redactions = red_pre + red_post

    diff_lines = list(
        difflib.unified_diff(
            pre_clean.splitlines(),
            post_clean.splitlines(),
            fromfile="pre.txt",
            tofile="post.txt",
            lineterm="",
        )
    )
    diff_text = "\n".join(diff_lines[:200])
    changed = sum(
        1
        for ln in diff_lines
        if (ln.startswith("+") or ln.startswith("-")) and not ln.startswith(("+++", "---"))
    )

    payload = f"UNIFIED DIFF (sanitized):\n{diff_text}" if diff_text else "NO DIFFERENCES DETECTED."
    result, _ = await run_ai_analysis(
        task_type="pre_post_diff",
        payload=payload,
        response_model=PrePostResult,
    )
    result.secrets_redacted = total_redactions
    result.changed_lines = changed
    result.diff_preview = diff_text
    result.source = "ai_tool"
    return result
