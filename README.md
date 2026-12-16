# NS Go (`nsgo`)

Lightweight, modern internal network automation portal & REST API built with **FastAPI**, **HTMX + Alpine.js + Tailwind CSS**, **Cytoscape.js**, **Async SQLAlchemy (PostgreSQL Read-Only)**, and **Docker + Caddy**.

## Features
- **Upgrade Readiness**: Device lookup enriched from PostgreSQL DB (model, OS target, flash space, HA risks).
- **Cisco ACI Port Utilization Audit**: Classifies every leaf port as `FREE`, `USED`, or `RESERVED` (oper state, EPGs, PC/vPC, SFP status).
- **Catalyst Center (DNAC) Endpoint Lookup**: Traces MAC, IP, or hostname to switch/WLC, port, VLAN, health score, and site.
- **IP-to-IP Path Trace**: Resolves source gateway & VRF from DB, runs read-only traceroute over async SSH, enriches hops, and visualizes RTT delays in Cytoscape.js.
- **Datacenter Topology Graph**: Interactive Cytoscape.js graph combining DB + LLDP + CDP + interface-description link inference.
- **Secret-Scrubbed AI Tools**: Standalone AI Assistant, `show run` Config Analyzer, and `pre.txt`/`post.txt` change validation with automatic credential redaction before calling an OpenAI-compatible LLM.

## Quick Start (Docker)
```bash
cp .env.example .env
# Fill in DB_URL, LLM_BASE_URL, DNAC/ACI/SSH credentials in .env
docker compose up -d --build
```
- Web UI: `http://localhost`
- OpenAPI / Swagger Docs: `http://localhost/docs`

## Local Development
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env
uvicorn app.main:app --reload
```
