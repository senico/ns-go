from collections.abc import AsyncGenerator
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import get_settings
from app.core.logging import get_logger

log = get_logger("nsgo.db")

_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None


class DatabaseNotConfiguredError(RuntimeError):
    """Raised when DB_URL is not set."""


def _get_engine() -> AsyncEngine:
    global _engine, _session_factory
    settings = get_settings()
    if not settings.DB_URL:
        raise DatabaseNotConfiguredError("DB_URL is not configured.")
    if _engine is None:
        _engine = create_async_engine(
            settings.DB_URL,
            pool_size=5,
            max_overflow=5,
            pool_pre_ping=True,
            connect_args={
                "server_settings": {
                    "default_transaction_read_only": "on",
                    "statement_timeout": str(settings.DB_TIMEOUT_MS),
                }
            },
        )
        _session_factory = async_sessionmaker(_engine, expire_on_commit=False)
    return _engine


async def get_db_session() -> AsyncGenerator[AsyncSession, None]:
    _get_engine()
    assert _session_factory is not None
    async with _session_factory() as session:
        yield session


async def check_db_health() -> dict[str, Any]:
    try:
        engine = _get_engine()
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        return {"status": "connected", "detail": "PostgreSQL read-only pool healthy"}
    except DatabaseNotConfiguredError as exc:
        return {"status": "unconfigured", "detail": str(exc)}
    except Exception as exc:
        log.warning("db_health_failed", error=str(exc))
        return {"status": "error", "detail": str(exc)}


async def fetch_device(hostname: str) -> dict[str, Any] | None:
    """Query PostgreSQL DB (read-only) for device records."""
    engine = _get_engine()
    query = text(
        """
        SELECT hostname, datacenter, role, vendor, model, mgmt_ip,
               current_os, target_os, flash_free_mb, required_mb
        FROM devices
        WHERE LOWER(hostname) = LOWER(:hostname)
        LIMIT 1
        """
    )
    async with engine.connect() as conn:
        result = await conn.execute(query, {"hostname": hostname})
        row = result.mappings().first()
        return dict(row) if row else None


async def list_datacenters() -> list[str]:
    engine = _get_engine()
    async with engine.connect() as conn:
        result = await conn.execute(
            text("SELECT DISTINCT datacenter FROM devices ORDER BY datacenter")
        )
        return [r[0] for r in result.all() if r[0]]


async def fetch_dc_devices(datacenter: str) -> list[dict[str, Any]]:
    engine = _get_engine()
    query = text(
        """
        SELECT hostname, datacenter, role, vendor, model, mgmt_ip
        FROM devices
        WHERE LOWER(datacenter) = LOWER(:dc)
        ORDER BY hostname
        """
    )
    async with engine.connect() as conn:
        result = await conn.execute(query, {"dc": datacenter})
        return [dict(r) for r in result.mappings().all()]


async def fetch_gateway_for_ip(ip_addr: str) -> dict[str, Any] | None:
    """Resolve the gateway device & VRF for a source IP using PostgreSQL DB."""
    engine = _get_engine()
    query = text(
        """
        SELECT s.gateway_ip,
               s.vrf,
               d.hostname AS gateway_device,
               d.mgmt_ip AS gateway_mgmt_ip,
               d.datacenter
        FROM ip_subnets s
        JOIN devices d ON LOWER(d.hostname) = LOWER(s.gateway_device)
        WHERE CAST(:ip AS inet) << CAST(s.cidr AS cidr)
        ORDER BY masklen(CAST(s.cidr AS cidr)) DESC
        LIMIT 1
        """
    )
    async with engine.connect() as conn:
        result = await conn.execute(query, {"ip": ip_addr})
        row = result.mappings().first()
        return dict(row) if row else None


async def lookup_device_by_ip(ip_addr: str) -> dict[str, Any] | None:
    """Reverse-lookup a hop IP against DB devices/interfaces."""
    engine = _get_engine()
    query = text(
        """
        SELECT d.hostname, d.role, d.datacenter, d.vendor, d.model
        FROM devices d
        LEFT JOIN device_interfaces i ON LOWER(i.device_hostname) = LOWER(d.hostname)
        WHERE d.mgmt_ip = :ip OR i.ip_address = :ip
        LIMIT 1
        """
    )
    async with engine.connect() as conn:
        result = await conn.execute(query, {"ip": ip_addr})
        row = result.mappings().first()
        return dict(row) if row else None


async def fetch_dc_neighbors(datacenter: str) -> list[dict[str, Any]]:
    """Query LLDP/CDP neighbor links for a datacenter from DB."""
    engine = _get_engine()
    query = text(
        """
        SELECT n.local_device AS src,
               n.remote_device AS dst,
               n.local_port AS lp,
               n.remote_port AS rp,
               LOWER(n.protocol) AS via,
               COALESCE(n.status, 'up') AS status
        FROM device_neighbors n
        JOIN devices d ON LOWER(d.hostname) = LOWER(n.local_device)
        WHERE LOWER(d.datacenter) = LOWER(:dc)
        """
    )
    async with engine.connect() as conn:
        result = await conn.execute(query, {"dc": datacenter})
        return [dict(r) for r in result.mappings().all()]


async def fetch_dc_interface_descriptions(datacenter: str) -> list[dict[str, Any]]:
    """Query interface descriptions for a datacenter from DB."""
    engine = _get_engine()
    query = text(
        """
        SELECT i.device_hostname AS device,
               i.interface_name AS port,
               i.description AS description,
               COALESCE(i.oper_status, 'up') AS status
        FROM device_interfaces i
        JOIN devices d ON LOWER(d.hostname) = LOWER(i.device_hostname)
        WHERE LOWER(d.datacenter) = LOWER(:dc)
          AND i.description IS NOT NULL
          AND i.description <> ''
        """
    )
    async with engine.connect() as conn:
        result = await conn.execute(query, {"dc": datacenter})
        return [dict(r) for r in result.mappings().all()]
