import asyncio
import time
from typing import Any

from app.connectors.base import BaseConnector
from app.core.config import get_settings

_SESSION_TTL_SECONDS = 480  # 8 minutes (APIC default session timeout is 10m)

_cached_cookie: str | None = None
_cookie_expires_at: float = 0.0
_cookie_lock = asyncio.Lock()


class AciConnector(BaseConnector):
    """Cisco ACI (APIC) connector with TTL session cookie caching."""

    def __init__(self) -> None:
        settings = get_settings()
        super().__init__(settings.ACI_BASE_URL)
        self.username = settings.ACI_USERNAME
        self.password = settings.ACI_PASSWORD

    async def _get_cookie(self) -> str:
        global _cached_cookie, _cookie_expires_at
        now = time.monotonic()
        if _cached_cookie and now < _cookie_expires_at:
            return _cached_cookie

        async with _cookie_lock:
            now = time.monotonic()
            if _cached_cookie and now < _cookie_expires_at:
                return _cached_cookie

            async with self.client() as client:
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
                attrs = login_resp.json()["imdata"][0]["aaaLogin"]["attributes"]
                _cached_cookie = attrs["token"]
                _cookie_expires_at = time.monotonic() + _SESSION_TTL_SECONDS
                return _cached_cookie

    async def fetch_ports(self, leaf_filter: str = "") -> list[dict[str, Any]]:
        token = await self._get_cookie()
        async with self.client(cookies={"APIC-cookie": token}) as client:
            query_filter = f'wcard(l1PhysIf.dn,"{leaf_filter}")' if leaf_filter else None
            params = {"query-target-filter": query_filter} if query_filter else None
            resp = await client.get("/api/node/class/l1PhysIf.json", params=params)
            resp.raise_for_status()
            return [item["l1PhysIf"]["attributes"] for item in resp.json().get("imdata", [])]

    async def fetch_port_utilization_data(self, leaf_filter: str = "") -> dict[str, list[dict[str, Any]]]:
        """Fetch physical ports, operational state, EPG bindings, and PC/vPC members from APIC."""
        token = await self._get_cookie()
        async with self.client(cookies={"APIC-cookie": token}) as client:
            dn_filter = f'wcard(l1PhysIf.dn,"{leaf_filter}")' if leaf_filter else None
            ethpm_filter = f'wcard(ethpmPhysIf.dn,"{leaf_filter}")' if leaf_filter else None

            phys_resp, ethpm_resp, epg_resp, pc_resp = await asyncio.gather(
                client.get("/api/node/class/l1PhysIf.json", params={"query-target-filter": dn_filter} if dn_filter else None),
                client.get("/api/node/class/ethpmPhysIf.json", params={"query-target-filter": ethpm_filter} if ethpm_filter else None),
                client.get("/api/node/class/fvRsPathAtt.json"),
                client.get("/api/node/class/pcRsMbrIfs.json"),
            )
            for r in (phys_resp, ethpm_resp, epg_resp, pc_resp):
                r.raise_for_status()

            return {
                "l1PhysIf": [i["l1PhysIf"]["attributes"] for i in phys_resp.json().get("imdata", [])],
                "ethpmPhysIf": [i["ethpmPhysIf"]["attributes"] for i in ethpm_resp.json().get("imdata", [])],
                "fvRsPathAtt": [i["fvRsPathAtt"]["attributes"] for i in epg_resp.json().get("imdata", [])],
                "pcRsMbrIfs": [i["pcRsMbrIfs"]["attributes"] for i in pc_resp.json().get("imdata", [])],
            }
