import re
from typing import Literal
from pydantic import BaseModel

from app.services.db import (
    fetch_dc_devices,
    fetch_dc_interface_descriptions,
    fetch_dc_neighbors,
)

LinkSource = Literal["lldp", "cdp", "description"]

# Matches interface descriptions like "TO:core-sw01:Hu1/0/5" or "-> fw-edge01 eth1/1"
_DESC_LINK_RE = re.compile(
    r"(?:TO:|->\s*)([a-zA-Z0-9._-]+)(?::([a-zA-Z0-9/._-]+))?",
    re.IGNORECASE,
)


class TopologyEdge(BaseModel):
    source: str
    target: str
    local_port: str
    remote_port: str
    link_source: LinkSource
    status: Literal["up", "down"] = "up"


def parse_description_link(device: str, port: str, description: str, status: str = "up") -> TopologyEdge | None:
    match = _DESC_LINK_RE.search(description or "")
    if not match:
        return None
    remote_dev = match.group(1)
    remote_port = match.group(2) or "unknown"
    return TopologyEdge(
        source=device,
        target=remote_dev,
        local_port=port,
        remote_port=remote_port,
        link_source="description",
        status="down" if status == "down" else "up",
    )


async def build_dc_topology(
    datacenter: str,
    include_sources: set[LinkSource] | None = None,
) -> dict:
    allowed = include_sources or {"lldp", "cdp", "description"}
    devices = await fetch_dc_devices(datacenter)

    nodes = [
        {
            "data": {
                "id": d["hostname"],
                "label": d["hostname"],
                "role": d.get("role", "switch"),
                "vendor": d.get("vendor", ""),
                "model": d.get("model", ""),
                "mgmt_ip": d.get("mgmt_ip", ""),
            }
        }
        for d in devices
    ]
    known_ids = {d["hostname"] for d in devices}

    edges: list[dict] = []
    seen_pairs: set[tuple[str, str, str]] = set()

    if allowed & {"lldp", "cdp"}:
        neighbors = await fetch_dc_neighbors(datacenter)
        for link in neighbors:
            via = link.get("via", "")
            if via not in allowed:
                continue
            if link["src"] in known_ids and link["dst"] in known_ids:
                key = (link["src"], link["dst"], link["lp"])
                if key not in seen_pairs:
                    seen_pairs.add(key)
                    edges.append({
                        "data": {
                            "id": f"{link['src']}-{link['lp']}-{link['dst']}",
                            "source": link["src"],
                            "target": link["dst"],
                            "local_port": link["lp"],
                            "remote_port": link["rp"],
                            "link_source": via,
                            "status": link.get("status", "up"),
                            "label": f"{link['lp']} ↔ {link['rp']} ({via.upper()})",
                        }
                    })

    if "description" in allowed:
        descriptions = await fetch_dc_interface_descriptions(datacenter)
        for iface in descriptions:
            parsed = parse_description_link(
                iface["device"], iface["port"], iface["description"], iface.get("status", "up")
            )
            if parsed and parsed.source in known_ids and parsed.target in known_ids:
                key = (parsed.source, parsed.target, parsed.local_port)
                if key not in seen_pairs:
                    seen_pairs.add(key)
                    edges.append({
                        "data": {
                            "id": f"{parsed.source}-{parsed.local_port}-{parsed.target}",
                            "source": parsed.source,
                            "target": parsed.target,
                            "local_port": parsed.local_port,
                            "remote_port": parsed.remote_port,
                            "link_source": "description",
                            "status": parsed.status,
                            "label": f"{parsed.local_port} ↔ {parsed.remote_port} (DESC)",
                        }
                    })

    return {
        "datacenter": datacenter,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "elements": {"nodes": nodes, "edges": edges},
    }
