import re
from dataclasses import dataclass
from enum import IntEnum
from typing import Callable

from fastapi import Depends, HTTPException, Request, status

from app.core.config import Settings, get_settings


class Role(IntEnum):
    VIEWER = 10
    ENGINEER = 20
    ADMIN = 30

    @classmethod
    def from_str(cls, value: str) -> "Role":
        mapping = {
            "viewer": cls.VIEWER,
            "engineer": cls.ENGINEER,
            "admin": cls.ADMIN,
        }
        return mapping.get(value.lower(), cls.VIEWER)

    @property
    def label(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class UserContext:
    email: str
    role: Role
    source_ip: str


def _parse_group_set(csv: str) -> set[str]:
    return {g.strip().lower() for g in csv.split(",") if g.strip()}


def _resolve_role_from_groups(groups_header: str, settings: Settings) -> Role | None:
    user_groups = {g.strip().lower() for g in groups_header.split(",") if g.strip()}
    if user_groups & _parse_group_set(settings.ADMIN_GROUPS):
        return Role.ADMIN
    if user_groups & _parse_group_set(settings.ENGINEER_GROUPS):
        return Role.ENGINEER
    if user_groups & _parse_group_set(settings.VIEWER_GROUPS):
        return Role.VIEWER
    return None


async def get_current_user(request: Request) -> UserContext:
    """Resolve authenticated user; fails closed when AUTH_MODE=proxy_headers."""
    settings = get_settings()
    client_ip = request.client.host if request.client else "unknown"

    if settings.AUTH_MODE == "dev":
        if settings.APP_ENV == "production":
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Misconfiguration: AUTH_MODE=dev is forbidden in production.",
            )
        return UserContext(
            email=settings.DEV_USER_EMAIL,
            role=Role.from_str(settings.DEV_USER_ROLE),
            source_ip=client_ip,
        )

    email = request.headers.get(settings.TRUSTED_PROXY_EMAIL_HEADER, "").strip()
    groups = request.headers.get(settings.TRUSTED_PROXY_GROUPS_HEADER, "").strip()

    if not email:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing authenticated identity from trusted proxy.",
        )

    role = _resolve_role_from_groups(groups, settings)
    if role is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User is not a member of an authorized NS Go group.",
        )

    return UserContext(email=email, role=role, source_ip=client_ip)


def require_role(minimum_role: Role) -> Callable[..., UserContext]:
    async def _guard(user: UserContext = Depends(get_current_user)) -> UserContext:
        if user.role < minimum_role:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Requires {minimum_role.label} role or higher.",
            )
        return user

    return _guard


# --- Secret Scrubber for LLM Payloads ---
_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(enable\s+(?:secret|password)\s+(?:\d+\s+)?)\S+", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"(username\s+\S+.*?(?:secret|password)\s+(?:\d+\s+)?)\S+", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"(snmp-server\s+community\s+)\S+", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"(tacacs-server\s+(?:host\s+\S+\s+)?key\s+(?:\d+\s+)?)\S+", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"(radius-server\s+(?:host\s+\S+\s+)?key\s+(?:\d+\s+)?)\S+", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"((?:key|pre-shared-key|psk|password|secret)\s*(?:7|8|9|0)?\s+)\S+", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"(-----BEGIN [A-Z ]+PRIVATE KEY-----)[\s\S]*?(-----END [A-Z ]+PRIVATE KEY-----)"), r"\1\n[REDACTED]\n\2"),
]


def scrub_secrets(raw_text: str) -> tuple[str, int]:
    """Redact sensitive credentials from network configs before sending to an LLM."""
    cleaned = raw_text
    redactions = 0
    for pattern, replacement in _SECRET_PATTERNS:
        cleaned, count = pattern.subn(replacement, cleaned)
        redactions += count
    return cleaned, redactions
