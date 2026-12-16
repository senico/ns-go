import logging
import sys
import structlog

from app.core.config import get_settings


def configure_logging() -> None:
    settings = get_settings()
    level = getattr(logging, settings.LOG_LEVEL.upper(), logging.INFO)

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            structlog.processors.add_log_level,
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(level),
        logger_factory=structlog.PrintLoggerFactory(file=sys.stdout),
        cache_logger_on_first_use=True,
    )


def get_logger(name: str = "nsgo"):
    return structlog.get_logger(name)


def audit_event(
    *,
    user_email: str,
    role: str,
    tool: str,
    target: str,
    status: str,
    source_ip: str = "unknown",
    duration_ms: float | None = None,
) -> None:
    """Emit structured JSON audit log suitable for SIEM ingestion."""
    log = get_logger("nsgo.audit")
    log.info(
        "audit_event",
        user_email=user_email,
        role=role,
        tool=tool,
        target=target,
        status=status,
        source_ip=source_ip,
        duration_ms=round(duration_ms, 2) if duration_ms is not None else None,
    )
