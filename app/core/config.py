from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_SECRETS_DIR = "/run/secrets" if Path("/run/secrets").is_dir() else None


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        secrets_dir=_SECRETS_DIR,
        extra="ignore",
    )

    APP_NAME: str = "NS Go"
    APP_ENV: Literal["development", "staging", "production"] = "development"
    LOG_LEVEL: str = "INFO"

    # Security & Auth
    AUTH_MODE: Literal["dev", "proxy_headers"] = "dev"
    DEV_USER_EMAIL: str = "lead.neteng@company.local"
    DEV_USER_ROLE: Literal["viewer", "engineer", "admin"] = "admin"
    TRUSTED_PROXY_EMAIL_HEADER: str = "X-Auth-Request-Email"
    TRUSTED_PROXY_GROUPS_HEADER: str = "X-Auth-Request-Groups"
    ADMIN_GROUPS: str = "netops-admins,neteng-leads"
    ENGINEER_GROUPS: str = "netops-engineers"
    VIEWER_GROUPS: str = "netops-viewers,directors"

    # PostgreSQL DB (Read-Only) — loaded from /run/secrets/DB_URL in Docker
    DB_URL: str = ""
    DB_TIMEOUT_MS: int = 5000

    # Internal LLM Service (OpenAI-compatible)
    LLM_BASE_URL: str = ""
    LLM_API_KEY: str = ""
    LLM_MODEL: str = "gpt-4o-mini"
    LLM_TIMEOUT_SECONDS: float = 30.0

    # Network Controllers
    DNAC_BASE_URL: str = ""
    DNAC_USERNAME: str = ""
    DNAC_PASSWORD: str = ""
    ACI_BASE_URL: str = ""
    ACI_USERNAME: str = ""
    ACI_PASSWORD: str = ""

    # Read-Only Device SSH (for Gateway Traceroute)
    SSH_USERNAME: str = ""
    SSH_PASSWORD: str = ""

    @field_validator("*", mode="before")
    @classmethod
    def _strip_secret_newlines(cls, v):
        if isinstance(v, str):
            return v.strip()
        return v


@lru_cache
def get_settings() -> Settings:
    return Settings()
