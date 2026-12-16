import ipaddress
import re
from typing import Any

from app.connectors.base import BaseConnector
from app.core.config import get_settings

_MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$|^[0-9A-Fa-f]{4}(\.[0-9A-Fa-f]{4}){2}$")


def _detect_entity_type(query: str) -> str:
    if _MAC_RE.match(query):
        return "mac_address"
    try:
        ipaddress.ip_address(query)
        return "ip_address"
    except ValueError:
        return "network_user_id"


class DnacConnector(BaseConnector):
    """Cisco Catalyst Center (DNAC) connector."""

    def __init__(self) -> None:
        settings = get_settings()
        super().__init__(settings.DNAC_BASE_URL)
        self.username = settings.DNAC_USERNAME
        self.password = settings.DNAC_PASSWORD

    async def _get_token(self) -> str:
        async with self.client() as client:
            resp = await client.post(
                "/dna/system/api/v1/auth/token",
                auth=(self.username, self.password),
            )
            resp.raise_for_status()
            return resp.json()["Token"]

    async def lookup_endpoint(self, query: str) -> dict[str, Any]:
        """Query Catalyst Center client-enrichment-details by MAC, IP, or User/Hostname."""
        clean_query = query.strip()
        entity_type = _detect_entity_type(clean_query)
        token = await self._get_token()

        async with self.client() as client:
            resp = await client.get(
                "/dna/intent/api/v1/client-enrichment-details",
                headers={
                    "X-Auth-Token": token,
                    "entity_type": entity_type,
                    "entity_value": clean_query,
                },
            )
            resp.raise_for_status()
            data = resp.json()
            if isinstance(data, list):
                return data[0] if data else {}
            return data
