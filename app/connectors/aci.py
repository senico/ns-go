from typing import Any

from app.connectors.base import BaseConnector
from app.core.config import get_settings


class AciConnector(BaseConnector):
    """Cisco ACI (APIC) connector."""

    def __init__(self) -> None:
        settings = get_settings()
        super().__init__(settings.ACI_BASE_URL)
        self.username = settings.ACI_USERNAME
        self.password = settings.ACI_PASSWORD

    async def _login(self, client) -> None:
        login_resp = await client.post(
            "/api/aaaLogin.json",
            json={
                "aaaUser": {
                    "attributes": {
                        "name": self.username,
                        "pwd": self.password,
                    }
                }
            },
        )
        login_resp.raise_for_status()

    async def fetch_ports(self, leaf_filter: str = "") -> list[dict[str, Any]]:
        async with self.client() as client:
            await self._login(client)
            query_filter = f'wcard(l1PhysIf.dn,"{leaf_filter}")' if leaf_filter else None
            params = {"query-target-filter": query_filter} if query_filter else None
            resp = await client.get("/api/node/class/l1PhysIf.json", params=params)
            resp.raise_for_status()
            return [item["l1PhysIf"]["attributes"] for item in resp.json().get("imdata", [])]

    async def fetch_port_utilization_data(self, leaf_filter: str = "") -> dict[str, list[dict[str, Any]]]:
        """Fetch physical ports, operational state, EPG bindings, and PC/vPC members from APIC."""
        async with self.client() as client:
            await self._login(client)
            dn_filter = f'wcard(l1PhysIf.dn,"{leaf_filter}")' if leaf_filter else None

            phys_resp = await client.get(
                "/api/node/class/l1PhysIf.json",
                params={"query-target-filter": dn_filter} if dn_filter else None,
            )
            phys_resp.raise_for_status()

            ethpm_filter = f'wcard(ethpmPhysIf.dn,"{leaf_filter}")' if leaf_filter else None
            ethpm_resp = await client.get(
                "/api/node/class/ethpmPhysIf.json",
                params={"query-target-filter": ethpm_filter} if ethpm_filter else None,
            )
            ethpm_resp.raise_for_status()

            epg_resp = await client.get("/api/node/class/fvRsPathAtt.json")
            epg_resp.raise_for_status()

            pc_resp = await client.get("/api/node/class/pcRsMbrIfs.json")
            pc_resp.raise_for_status()

            return {
                "l1PhysIf": [i["l1PhysIf"]["attributes"] for i in phys_resp.json().get("imdata", [])],
                "ethpmPhysIf": [i["ethpmPhysIf"]["attributes"] for i in ethpm_resp.json().get("imdata", [])],
                "fvRsPathAtt": [i["fvRsPathAtt"]["attributes"] for i in epg_resp.json().get("imdata", [])],
                "pcRsMbrIfs": [i["pcRsMbrIfs"]["attributes"] for i in pc_resp.json().get("imdata", [])],
            }
