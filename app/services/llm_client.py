import json
from typing import Any, TypeVar

import httpx
from pydantic import BaseModel

from app.core.config import get_settings
from app.core.logging import get_logger
from app.core.security import scrub_secrets

log = get_logger("nsgo.llm")
T = TypeVar("T", bound=BaseModel)


class LLMNotConfiguredError(RuntimeError):
    """Raised when LLM_BASE_URL is not set."""


class LLMServiceError(RuntimeError):
    """Raised when the upstream LLM service fails or returns invalid output."""


async def analyze_structured(
    *,
    system_prompt: str,
    user_payload: str,
    response_model: type[T],
) -> tuple[T, int]:
    """
    Scrub secrets from user_payload and call an OpenAI-compatible endpoint
    requesting structured JSON matching response_model.
    Returns (parsed_model, redaction_count).
    """
    settings = get_settings()
    if not settings.LLM_BASE_URL:
        raise LLMNotConfiguredError("LLM_BASE_URL is not configured.")

    cleaned_payload, redactions = scrub_secrets(user_payload)
    url = settings.LLM_BASE_URL.rstrip("/") + "/chat/completions"
    headers = {"Content-Type": "application/json"}
    if settings.LLM_API_KEY:
        headers["Authorization"] = f"Bearer {settings.LLM_API_KEY}"

    schema = response_model.model_json_schema()
    body: dict[str, Any] = {
        "model": settings.LLM_MODEL,
        "temperature": 0.1,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": cleaned_payload},
        ],
        "response_format": {
            "type": "json_schema",
            "json_schema": {
                "name": response_model.__name__,
                "strict": True,
                "schema": schema,
            },
        },
    }

    try:
        verify: bool | str = settings.CA_CERT_PATH if settings.CA_CERT_PATH else True
        async with httpx.AsyncClient(timeout=settings.LLM_TIMEOUT_SECONDS, verify=verify) as client:
            resp = await client.post(url, headers=headers, json=body)
            resp.raise_for_status()
            data = resp.json()
            content = data["choices"][0]["message"]["content"]
            return response_model.model_validate(json.loads(content)), redactions
    except Exception as exc:
        log.error("llm_request_failed", error=str(exc))
        raise LLMServiceError(f"LLM service error: {exc}") from exc
