import re
from collections import defaultdict
from typing import Literal

from pydantic import BaseModel, Field

from app.connectors.aci import AciConnector

PortStatus = Literal["FREE", "USED", "RESERVED"]

_NODE_PORT_RE = re.compile(r"node-(\d+).*?\[?(eth\d+/\d+)\]?")
_SPARE_DESC_RE = re.compile(r"^(?:spare|free|unused|available|unassigned)$", re.IGNORECASE)


class AciPortRecord(BaseModel):
    leaf: str
    port: str
    status: PortStatus
    admin_state: str
    oper_state: str
    sfp_state: str
    speed: str
    epg_count: int = 0
    in_port_channel: bool = False
    description: str = ""


class LeafUtilizationSummary(BaseModel):
    leaf: str
    total: int
    free: int
    used: int
    reserved: int
    free_pct: float


class AciUtilizationResult(BaseModel):
    total_ports: int
    free_ports: int
    used_ports: int
    reserved_ports: int
    free_pct: float
    leaves: list[LeafUtilizationSummary] = Field(default_factory=list)
    ports: list[AciPortRecord] = Field(default_factory=list)


def _extract_leaf_port(dn: str) -> tuple[str, str] | None:
    match = _NODE_PORT_RE.search(dn or "")
    if not match:
        return None
    return f"node-{match.group(1)}", match.group(2)


async def audit_aci_port_utilization(
    leaf_filter: str = "",
    status_filter: Literal["ALL", "FREE", "USED", "RESERVED"] = "ALL",
) -> AciUtilizationResult:
    """Audit ACI leaf ports and classify each as FREE, USED, or RESERVED."""
    raw = await AciConnector().fetch_port_utilization_data(leaf_filter.strip())

    oper_map: dict[tuple[str, str], dict[str, str]] = {}
    for item in raw.get("ethpmPhysIf", []):
        key = _extract_leaf_port(item.get("dn", ""))
        if key:
            oper_map[key] = item

    epg_counts: dict[tuple[str, str], int] = defaultdict(int)
    for item in raw.get("fvRsPathAtt", []):
        target_dn = item.get("tDn", "")
        key = _extract_leaf_port(target_dn)
        if key:
            epg_counts[key] += 1

    pc_members: set[tuple[str, str]] = set()
    for item in raw.get("pcRsMbrIfs", []):
        target_dn = item.get("tDn", "")
        key = _extract_leaf_port(target_dn)
        if key:
            pc_members.add(key)

    all_ports: list[AciPortRecord] = []
    leaf_buckets: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "free": 0, "used": 0, "reserved": 0})

    for phys in raw.get("l1PhysIf", []):
        key = _extract_leaf_port(phys.get("dn", ""))
        if not key:
            continue
        leaf, port = key
        admin_st = phys.get("adminSt", "unknown")
        speed = phys.get("speed", "-")
        descr = (phys.get("descr") or "").strip()

        ethpm = oper_map.get(key, {})
        oper_st = ethpm.get("operSt", "down")
        oper_qual = ethpm.get("operStQual", "-")

        epg_cnt = epg_counts.get(key, 0)
        in_pc = key in pc_members

        if oper_st == "up":
            status: PortStatus = "USED"
        elif epg_cnt == 0 and not in_pc and (descr == "" or bool(_SPARE_DESC_RE.match(descr))):
            status = "FREE"
        else:
            status = "RESERVED"

        leaf_buckets[leaf]["total"] += 1
        leaf_buckets[leaf][status.lower()] += 1

        all_ports.append(
            AciPortRecord(
                leaf=leaf,
                port=port,
                status=status,
                admin_state=admin_st,
                oper_state=oper_st,
                sfp_state=oper_qual,
                speed=speed,
                epg_count=epg_cnt,
                in_port_channel=in_pc,
                description=descr,
            )
        )

    total = len(all_ports)
    free_cnt = sum(1 for p in all_ports if p.status == "FREE")
    used_cnt = sum(1 for p in all_ports if p.status == "USED")
    reserved_cnt = sum(1 for p in all_ports if p.status == "RESERVED")

    leaves = [
        LeafUtilizationSummary(
            leaf=lf,
            total=c["total"],
            free=c["free"],
            used=c["used"],
            reserved=c["reserved"],
            free_pct=round((c["free"] / c["total"]) * 100, 1) if c["total"] else 0.0,
        )
        for lf, c in sorted(leaf_buckets.items())
    ]

    filtered_ports = (
        all_ports if status_filter == "ALL" else [p for p in all_ports if p.status == status_filter]
    )

    return AciUtilizationResult(
        total_ports=total,
        free_ports=free_cnt,
        used_ports=used_cnt,
        reserved_ports=reserved_cnt,
        free_pct=round((free_cnt / total) * 100, 1) if total else 0.0,
        leaves=leaves,
        ports=filtered_ports,
    )
