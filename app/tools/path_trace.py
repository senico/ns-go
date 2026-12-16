import ipaddress
import re
from typing import Any, Literal

import asyncssh
from pydantic import BaseModel, Field

from app.connectors.base import ConnectorNotConfiguredError
from app.core.config import get_settings
from app.services.db import (
    DatabaseNotConfiguredError,
    fetch_gateway_for_ip,
    lookup_device_by_ip,
)

_HOP_LINE_RE = re.compile(r"^\s*(\d+)\s+(.*)$")
_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_RTT_RE = re.compile(r"(\d+(?:\.\d+)?)\s*(?:msec|ms)\b", re.IGNORECASE)
_VRF_RE = re.compile(r"^[a-zA-Z0-9._-]+$")


class PathHop(BaseModel):
    hop: int
    ip: str | None = None
    hostname: str = "-"
    role: str = "unknown"
    datacenter: str = "-"
    rtt_min_ms: float | None = None
    rtt_avg_ms: float | None = None
    rtt_max_ms: float | None = None
    loss_pct: int = 0
    status: Literal["ok", "slow", "timeout"] = "ok"


class PathTraceResult(BaseModel):
    src_ip: str
    dst_ip: str
    gateway_device: str
    vrf: str = "default"
    reached_destination: bool = False
    total_rtt_ms: float | None = None
    bottleneck_hop: int | None = None
    hops: list[PathHop] = Field(default_factory=list)
    elements: dict[str, list[dict[str, Any]]] = Field(default_factory=lambda: {"nodes": [], "edges": []})


def parse_traceroute_output(raw_text: str) -> list[PathHop]:
    """Parse Cisco IOS/NX-OS/Linux numeric traceroute output into structured hops."""
    hops: list[PathHop] = []
    for line in raw_text.splitlines():
        m = _HOP_LINE_RE.match(line)
        if not m:
            continue
        hop_num = int(m.group(1))
        rest = m.group(2)

        ip_match = _IP_RE.search(rest)
        hop_ip = ip_match.group(1) if ip_match else None
        rtts = [float(x) for x in _RTT_RE.findall(rest)]
        stars = rest.count("*")

        if not hop_ip and stars >= 3:
            hops.append(PathHop(hop=hop_num, ip=None, loss_pct=100, status="timeout"))
            continue

        avg_rtt = round(sum(rtts) / len(rtts), 2) if rtts else None
        min_rtt = round(min(rtts), 2) if rtts else None
        max_rtt = round(max(rtts), 2) if rtts else None
        loss_pct = min(100, stars * 33) if stars else 0

        if avg_rtt is None:
            status: Literal["ok", "slow", "timeout"] = "timeout"
        elif avg_rtt > 30.0:
            status = "slow"
        else:
            status = "ok"

        hops.append(
            PathHop(
                hop=hop_num,
                ip=hop_ip,
                rtt_min_ms=min_rtt,
                rtt_avg_ms=avg_rtt,
                rtt_max_ms=max_rtt,
                loss_pct=loss_pct,
                status=status,
            )
        )
    return hops


async def run_gateway_traceroute(gateway_host: str, dst_ip: str, vrf: str = "") -> str:
    """Execute read-only traceroute on the gateway device over SSH."""
    settings = get_settings()
    if not settings.SSH_USERNAME or not settings.SSH_PASSWORD:
        raise ConnectorNotConfiguredError("SSH_USERNAME / SSH_PASSWORD are not configured for gateway traceroute.")

    # Strict validation to prevent CLI injection
    validated_dst = str(ipaddress.ip_address(dst_ip))
    if vrf and vrf != "default":
        if not _VRF_RE.match(vrf):
            raise ValueError(f"Invalid VRF name: {vrf}")
        cmd = f"traceroute vrf {vrf} {validated_dst} numeric"
    else:
        cmd = f"traceroute {validated_dst} numeric"

    async with asyncssh.connect(
        gateway_host,
        username=settings.SSH_USERNAME,
        password=settings.SSH_PASSWORD,
        known_hosts=None,
        connect_timeout=10,
    ) as conn:
        result = await conn.run(cmd, timeout=20)
        return result.stdout or ""


def _build_cytoscape_path(src_ip: str, dst_ip: str, gateway_device: str, hops: list[PathHop]) -> dict[str, list[dict[str, Any]]]:
    nodes: list[dict[str, Any]] = [
        {"data": {"id": "src", "label": f"Source\n{src_ip}", "role": "endpoint", "status": "ok"}},
        {"data": {"id": "gw", "label": f"GW: {gateway_device}", "role": "gateway", "status": "ok"}},
    ]
    edges: list[dict[str, Any]] = [
        {"data": {"id": "e-src-gw", "source": "src", "target": "gw", "label": "gateway", "status": "ok"}}
    ]

    prev_id = "gw"
    for h in hops:
        node_id = f"hop-{h.hop}"
        title = h.hostname if h.hostname != "-" else (h.ip or f"Hop {h.hop} (*)")
        sub = h.ip or "timeout"
        nodes.append({
            "data": {
                "id": node_id,
                "label": f"{h.hop}. {title}\n{sub}",
                "role": h.role,
                "status": h.status,
                "rtt_avg_ms": h.rtt_avg_ms,
                "datacenter": h.datacenter,
            }
        })
        rtt_label = f"{h.rtt_avg_ms} ms" if h.rtt_avg_ms is not None else "* * *"
        edges.append({
            "data": {
                "id": f"e-{prev_id}-{node_id}",
                "source": prev_id,
                "target": node_id,
                "label": rtt_label,
                "status": h.status,
            }
        })
        prev_id = node_id

    nodes.append({"data": {"id": "dst", "label": f"Destination\n{dst_ip}", "role": "endpoint", "status": "ok"}})
    edges.append({"data": {"id": f"e-{prev_id}-dst", "source": prev_id, "target": "dst", "label": "", "status": "ok"}})
    return {"nodes": nodes, "edges": edges}


async def trace_ip_path(src_ip: str, dst_ip: str, gateway_override: str = "", vrf_override: str = "") -> PathTraceResult:
    """Resolve source gateway, run traceroute, enrich hops from DB, and build visual graph."""
    clean_src = str(ipaddress.ip_address(src_ip.strip()))
    clean_dst = str(ipaddress.ip_address(dst_ip.strip()))

    gateway_device = gateway_override.strip()
    gateway_host = gateway_device
    vrf = vrf_override.strip() or "default"

    if not gateway_device:
        gw_info = await fetch_gateway_for_ip(clean_src)
        if not gw_info:
            raise ValueError(f"Could not resolve gateway for source IP {clean_src} in DB.")
        gateway_device = gw_info["gateway_device"]
        gateway_host = gw_info.get("gateway_mgmt_ip") or gateway_device
        vrf = gw_info.get("vrf") or "default"

    raw_output = await run_gateway_traceroute(gateway_host, clean_dst, vrf)
    hops = parse_traceroute_output(raw_output)

    for hop in hops:
        if not hop.ip:
            continue
        try:
            dev = await lookup_device_by_ip(hop.ip)
            if dev:
                hop.hostname = dev.get("hostname", "-")
                hop.role = dev.get("role", "unknown")
                hop.datacenter = dev.get("datacenter", "-")
        except DatabaseNotConfiguredError:
            pass

    valid_rtts = [(h.hop, h.rtt_avg_ms) for h in hops if h.rtt_avg_ms is not None]
    bottleneck = max(valid_rtts, key=lambda x: x[1])[0] if valid_rtts else None
    total_rtt = valid_rtts[-1][1] if valid_rtts else None
    reached = any(h.ip == clean_dst for h in hops)

    return PathTraceResult(
        src_ip=clean_src,
        dst_ip=clean_dst,
        gateway_device=gateway_device,
        vrf=vrf,
        reached_destination=reached,
        total_rtt_ms=total_rtt,
        bottleneck_hop=bottleneck,
        hops=hops,
        elements=_build_cytoscape_path(clean_src, clean_dst, gateway_device, hops),
    )
