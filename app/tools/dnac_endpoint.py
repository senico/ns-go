from typing import Any
from pydantic import BaseModel

from app.connectors.dnac import DnacConnector
from app.services.db import DatabaseNotConfiguredError, fetch_device


class DnacEndpointResult(BaseModel):
    query: str
    found: bool
    mac_address: str = "-"
    ip_address: str = "-"
    hostname: str = "-"
    os_type: str = "-"
    connection_status: str = "UNKNOWN"
    health_score: int | None = None
    connected_device: str = "-"
    connected_port: str = "-"
    vlan_id: str = "-"
    site_hierarchy: str = "-"
    db_datacenter: str = "-"
    db_model: str = "-"


async def check_dnac_endpoint(query: str) -> DnacEndpointResult:
    """Lookup an endpoint in Cisco Catalyst Center and enrich switch info from DB."""
    clean_query = query.strip()
    raw: dict[str, Any] = await DnacConnector().lookup_endpoint(clean_query)

    user_details = raw.get("userDetails") or raw.get("detail") or raw
    if not user_details or (isinstance(user_details, dict) and not user_details.get("hostMac") and not user_details.get("macAddress")):
        return DnacEndpointResult(query=clean_query, found=False)

    mac = user_details.get("hostMac") or user_details.get("macAddress") or "-"
    ip = user_details.get("hostIpV4") or user_details.get("hostIp") or "-"
    hostname = user_details.get("hostName") or user_details.get("userId") or "-"
    os_type = user_details.get("hostOs") or user_details.get("hostType") or "-"
    status = user_details.get("connectionStatus") or "UNKNOWN"
    vlan = str(user_details.get("vlanId") or "-")
    port = user_details.get("port") or user_details.get("clientConnection") or "-"
    site = user_details.get("location") or "-"

    health_raw = user_details.get("healthScore")
    health_score: int | None = None
    if isinstance(health_raw, list) and health_raw:
        health_score = health_raw[0].get("score")
    elif isinstance(health_raw, int):
        health_score = health_raw

    connected_device = "-"
    conn_devs = raw.get("connectedDevice") or []
    if isinstance(conn_devs, list) and conn_devs:
        dev_details = conn_devs[0].get("deviceDetails") or conn_devs[0]
        connected_device = dev_details.get("hostname") or dev_details.get("managementIpAddress") or "-"

    nav_dc = "-"
    nav_model = "-"
    if connected_device != "-":
        try:
            nav_dev = await fetch_device(connected_device)
            if nav_dev:
                nav_dc = nav_dev.get("datacenter", "-")
                nav_model = nav_dev.get("model", "-")
        except DatabaseNotConfiguredError:
            pass

    return DnacEndpointResult(
        query=clean_query,
        found=True,
        mac_address=mac,
        ip_address=ip,
        hostname=hostname,
        os_type=os_type,
        connection_status=status,
        health_score=health_score,
        connected_device=connected_device,
        connected_port=port,
        vlan_id=vlan,
        site_hierarchy=site,
        db_datacenter=nav_dc,
        db_model=nav_model,
    )
