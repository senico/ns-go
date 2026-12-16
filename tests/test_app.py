from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.security import scrub_secrets
from app.main import app


client = TestClient(app)


def test_settings_loads_docker_secrets_and_strips_newlines(tmp_path):
    (tmp_path / "DB_URL").write_text("postgresql+asyncpg://ro:pw@db:5432/net\n")
    (tmp_path / "LLM_API_KEY").write_text("sk-test-123\n")
    s = Settings(_secrets_dir=str(tmp_path))
    assert s.DB_URL == "postgresql+asyncpg://ro:pw@db:5432/net"
    assert s.LLM_API_KEY == "sk-test-123"


def test_settings_loads_local_secrets_txt_fallback(tmp_path, monkeypatch):
    secrets_dir = tmp_path / "secrets"
    secrets_dir.mkdir()
    (secrets_dir / "db_url.txt").write_text("postgresql+asyncpg://ro:pw@local:5432/net\n")
    monkeypatch.chdir(tmp_path)
    s = Settings()
    assert s.DB_URL == "postgresql+asyncpg://ro:pw@local:5432/net"


def test_healthz_and_readyz():
    r = client.get("/healthz")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}

    r2 = client.get("/readyz")
    assert r2.status_code == 200
    assert r2.json()["status"] == "ready"


def test_secret_scrubber():
    raw = """
    hostname sw01
    enable secret 5 $1$abc$12345
    username admin secret 9 $9$xyz
    snmp-server community SuperSecretRO RO
    tacacs-server key 7 0123456789
    """
    cleaned, count = scrub_secrets(raw)
    assert count >= 4
    assert "$1$abc$12345" not in cleaned
    assert "SuperSecretRO" not in cleaned
    assert "0123456789" not in cleaned


def test_upgrade_readiness_with_mocked_db(monkeypatch):
    async def fake_fetch_device(hostname: str):
        if hostname == "switch01":
            return {
                "hostname": "switch01",
                "datacenter": "dc-fra-01",
                "role": "access",
                "vendor": "Cisco",
                "model": "C9300-48P",
                "mgmt_ip": "10.10.1.11",
                "current_os": "17.6.5",
                "target_os": "17.9.5",
                "flash_free_mb": 2450,
                "required_mb": 1200,
            }
        return None

    monkeypatch.setattr("app.tools.upgrade_readiness.fetch_device", fake_fetch_device)

    r = client.get("/api/tools/upgrade-readiness/switch01")
    assert r.status_code == 200
    assert r.json()["overall_status"] == "READY"

    r_missing = client.get("/api/tools/upgrade-readiness/unknown01")
    assert r_missing.status_code == 200
    assert r_missing.json()["overall_status"] == "BLOCKED"


def test_dc_topology_graph_with_mocked_db(monkeypatch):
    async def fake_devices(_dc: str):
        return [
            {"hostname": "core-sw01", "role": "core", "vendor": "Cisco", "model": "C9500", "mgmt_ip": "10.0.0.1"},
            {"hostname": "fw-edge01", "role": "firewall", "vendor": "Palo Alto", "model": "PA-3420", "mgmt_ip": "10.0.0.2"},
        ]

    async def fake_neighbors(_dc: str):
        return [{"src": "core-sw01", "dst": "fw-edge01", "lp": "Te1/0/1", "rp": "eth1/1", "via": "lldp", "status": "up"}]

    async def fake_descriptions(_dc: str):
        return [{"device": "core-sw01", "port": "Te1/0/2", "description": "TO:fw-edge01:eth1/2", "status": "up"}]

    monkeypatch.setattr("app.tools.dc_topology.fetch_dc_devices", fake_devices)
    monkeypatch.setattr("app.tools.dc_topology.fetch_dc_neighbors", fake_neighbors)
    monkeypatch.setattr("app.tools.dc_topology.fetch_dc_interface_descriptions", fake_descriptions)

    r = client.get("/api/tools/topology", params={"datacenter": "dc-fra-01", "sources": "lldp,description"})
    assert r.status_code == 200
    data = r.json()
    assert data["node_count"] == 2
    assert data["edge_count"] == 2


def test_dnac_endpoint_tool(monkeypatch):
    async def fake_lookup(_self, _query: str):
        return {
            "userDetails": {
                "hostMac": "00:50:56:8a:1b:2c",
                "hostIpV4": "10.10.24.55",
                "hostName": "srv-app-01",
                "connectionStatus": "CONNECTED",
                "vlanId": 124,
                "port": "GigabitEthernet1/0/24",
                "healthScore": [{"score": 10}],
            },
            "connectedDevice": [{"deviceDetails": {"hostname": "switch01"}}],
        }

    monkeypatch.setattr("app.connectors.dnac.DnacConnector.lookup_endpoint", fake_lookup)

    r = client.get("/api/tools/dnac-endpoint", params={"query": "10.10.24.55"})
    assert r.status_code == 200
    data = r.json()
    assert data["found"] is True
    assert data["connected_device"] == "switch01"
    assert data["vlan_id"] == "124"


def test_aci_port_utilization_audit(monkeypatch):
    async def fake_aci_data(_self, _leaf: str = ""):
        return {
            "l1PhysIf": [
                {"dn": "topology/pod-1/node-101/sys/phys-[eth1/1]", "adminSt": "up", "speed": "25G", "descr": "srv01"},
                {"dn": "topology/pod-1/node-101/sys/phys-[eth1/2]", "adminSt": "up", "speed": "25G", "descr": ""},
                {"dn": "topology/pod-1/node-101/sys/phys-[eth1/3]", "adminSt": "up", "speed": "10G", "descr": "old-host"},
            ],
            "ethpmPhysIf": [
                {"dn": "topology/pod-1/node-101/sys/phys-[eth1/1]/phys", "operSt": "up", "operStQual": "none"},
                {"dn": "topology/pod-1/node-101/sys/phys-[eth1/2]/phys", "operSt": "down", "operStQual": "sfp-missing"},
                {"dn": "topology/pod-1/node-101/sys/phys-[eth1/3]/phys", "operSt": "down", "operStQual": "link-down"},
            ],
            "fvRsPathAtt": [
                {"tDn": "topology/pod-1/paths-101/pathep-[eth1/3]"},
            ],
            "pcRsMbrIfs": [],
        }

    monkeypatch.setattr("app.connectors.aci.AciConnector.fetch_port_utilization_data", fake_aci_data)

    r = client.get("/api/tools/aci-utilization")
    assert r.status_code == 200
    data = r.json()
    assert data["total_ports"] == 3
    assert data["used_ports"] == 1
    assert data["free_ports"] == 1
    assert data["reserved_ports"] == 1


def test_path_trace_tool(monkeypatch):
    async def fake_gw(_ip: str):
        return {"gateway_device": "core-sw01", "gateway_mgmt_ip": "10.10.0.1", "vrf": "PROD"}

    async def fake_traceroute(_gw: str, _dst: str, _vrf: str = ""):
        return """
        1  10.10.0.254  1.1 msec  1.3 msec  1.2 msec
        2  10.20.0.1    42.5 msec 41.0 msec 43.0 msec
        3  * * *
        """

    async def fake_lookup(ip: str):
        if ip == "10.10.0.254":
            return {"hostname": "fw-edge01", "role": "firewall", "datacenter": "dc-fra-01"}
        return None

    monkeypatch.setattr("app.tools.path_trace.fetch_gateway_for_ip", fake_gw)
    monkeypatch.setattr("app.tools.path_trace.run_gateway_traceroute", fake_traceroute)
    monkeypatch.setattr("app.tools.path_trace.lookup_device_by_ip", fake_lookup)

    r = client.get("/api/tools/path-trace", params={"src_ip": "10.10.24.55", "dst_ip": "10.20.5.10"})
    assert r.status_code == 200
    data = r.json()
    assert data["gateway_device"] == "core-sw01"
    assert data["vrf"] == "PROD"
    assert data["bottleneck_hop"] == 2
    assert len(data["hops"]) == 3
    assert data["hops"][0]["hostname"] == "fw-edge01"
    assert data["hops"][1]["status"] == "slow"
    assert data["hops"][2]["status"] == "timeout"


def test_base_connector_uses_ca_cert_path(monkeypatch):
    from app.connectors.base import BaseConnector

    monkeypatch.setenv("CA_CERT_PATH", "/etc/ssl/certs/corp-ca.crt")
    from app.core.config import get_settings

    get_settings.cache_clear()
    try:
        conn = BaseConnector("https://dnac.corp.internal")
        assert conn.verify == "/etc/ssl/certs/corp-ca.crt"
    finally:
        get_settings.cache_clear()
