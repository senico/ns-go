import time
from typing import Literal
from pathlib import Path

from fastapi import Depends, FastAPI, File, Form, Query, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates

from app.core.config import get_settings
from app.core.logging import audit_event, configure_logging
from app.core.security import Role, UserContext, get_current_user, require_role
from app.connectors import AciConnector, ConnectorNotConfiguredError
from app.services.llm_client import LLMNotConfiguredError, LLMServiceError
from app.services.db import (
    DatabaseNotConfiguredError,
    check_db_health,
    list_datacenters,
)
from app.tools.aci_port_utilization import AciUtilizationResult, audit_aci_port_utilization
from app.tools.ai_tool import GeneralAIResult, ask_ai_general
from app.tools.config_analyzer import ConfigAnalysisResult, analyze_config
from app.tools.dc_topology import LinkSource, build_dc_topology
from app.tools.dnac_endpoint import DnacEndpointResult, check_dnac_endpoint
from app.tools.path_trace import PathTraceResult, trace_ip_path
from app.tools.pre_post import PrePostResult, validate_pre_post
from app.tools.upgrade_readiness import UpgradeReadinessResult, check_upgrade_readiness

configure_logging()
settings = get_settings()

app = FastAPI(title=settings.APP_NAME, version="0.1.0")
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))


@app.exception_handler(DatabaseNotConfiguredError)
@app.exception_handler(ConnectorNotConfiguredError)
@app.exception_handler(LLMNotConfiguredError)
async def unconfigured_service_handler(_request: Request, exc: Exception):
    return JSONResponse(status_code=503, content={"detail": str(exc)})


@app.exception_handler(ValueError)
async def value_error_handler(_request: Request, exc: ValueError):
    return JSONResponse(status_code=400, content={"detail": str(exc)})


@app.exception_handler(LLMServiceError)
async def llm_error_handler(_request: Request, exc: LLMServiceError):
    return JSONResponse(status_code=502, content={"detail": str(exc)})


@app.get("/healthz")
async def healthz():
    return {"status": "ok"}


@app.get("/readyz")
async def readyz():
    db = await check_db_health()
    return {"status": "ready", "db": db}


@app.get("/", response_class=HTMLResponse)
async def home(request: Request, user: UserContext = Depends(get_current_user)):
    db_status = await check_db_health()
    dcs: list[str] = []
    if db_status.get("status") == "connected":
        dcs = await list_datacenters()
    return templates.TemplateResponse(
        request,
        "index.html",
        {
            "app_name": settings.APP_NAME,
            "user": user,
            "datacenters": dcs,
            "db_status": db_status,
        },
    )


# --- JSON API Endpoints ---
@app.get("/api/tools/upgrade-readiness/{hostname}", response_model=UpgradeReadinessResult)
async def api_upgrade_readiness(
    hostname: str,
    user: UserContext = Depends(require_role(Role.VIEWER)),
):
    t0 = time.perf_counter()
    res = await check_upgrade_readiness(hostname)
    audit_event(
        user_email=user.email, role=user.role.label, tool="upgrade_readiness",
        target=hostname, status=res.overall_status, source_ip=user.source_ip,
        duration_ms=(time.perf_counter() - t0) * 1000,
    )
    return res


@app.post("/api/tools/ai", response_model=GeneralAIResult)
async def api_ai_general(
    prompt: str = Form(...),
    context_text: str = Form(""),
    user: UserContext = Depends(require_role(Role.VIEWER)),
):
    t0 = time.perf_counter()
    res = await ask_ai_general(prompt, context_text)
    audit_event(
        user_email=user.email, role=user.role.label, tool="ai_tool",
        target=f"len={len(prompt) + len(context_text)}", status=res.verdict,
        source_ip=user.source_ip, duration_ms=(time.perf_counter() - t0) * 1000,
    )
    return res


@app.post("/api/tools/config-analyzer", response_model=ConfigAnalysisResult)
async def api_config_analyzer(
    config_text: str = Form(...),
    user: UserContext = Depends(require_role(Role.ENGINEER)),
):
    t0 = time.perf_counter()
    res = await analyze_config(config_text)
    audit_event(
        user_email=user.email, role=user.role.label, tool="config_analyzer",
        target=f"len={len(config_text)}", status="ok", source_ip=user.source_ip,
        duration_ms=(time.perf_counter() - t0) * 1000,
    )
    return res


@app.post("/api/tools/pre-post", response_model=PrePostResult)
async def api_pre_post(
    pre_file: UploadFile = File(...),
    post_file: UploadFile = File(...),
    user: UserContext = Depends(require_role(Role.VIEWER)),
):
    t0 = time.perf_counter()
    pre_text = (await pre_file.read(2_000_000)).decode("utf-8", errors="replace")
    post_text = (await post_file.read(2_000_000)).decode("utf-8", errors="replace")
    res = await validate_pre_post(pre_text, post_text)
    audit_event(
        user_email=user.email, role=user.role.label, tool="pre_post_ai",
        target=f"{pre_file.filename}->{post_file.filename}", status=res.verdict,
        source_ip=user.source_ip, duration_ms=(time.perf_counter() - t0) * 1000,
    )
    return res


@app.get("/api/tools/dnac-endpoint", response_model=DnacEndpointResult)
async def api_dnac_endpoint(
    query: str = Query(..., description="Endpoint IP, MAC, or user/hostname"),
    user: UserContext = Depends(require_role(Role.VIEWER)),
):
    t0 = time.perf_counter()
    res = await check_dnac_endpoint(query)
    audit_event(
        user_email=user.email, role=user.role.label, tool="dnac_endpoint",
        target=query, status=res.connection_status if res.found else "NOT_FOUND",
        source_ip=user.source_ip, duration_ms=(time.perf_counter() - t0) * 1000,
    )
    return res


@app.get("/api/tools/aci-utilization", response_model=AciUtilizationResult)
async def api_aci_utilization(
    leaf: str = Query("", description="Optional leaf filter (e.g. node-101)"),
    status: Literal["ALL", "FREE", "USED", "RESERVED"] = Query("ALL"),
    user: UserContext = Depends(require_role(Role.VIEWER)),
):
    t0 = time.perf_counter()
    res = await audit_aci_port_utilization(leaf, status)
    audit_event(
        user_email=user.email, role=user.role.label, tool="aci_port_utilization",
        target=leaf or "all", status=f"free={res.free_ports}/{res.total_ports}",
        source_ip=user.source_ip, duration_ms=(time.perf_counter() - t0) * 1000,
    )
    return res


@app.get("/api/tools/path-trace", response_model=PathTraceResult)
async def api_path_trace(
    src_ip: str = Query(..., description="Source IP address"),
    dst_ip: str = Query(..., description="Destination IP address"),
    gateway: str = Query("", description="Optional gateway device override"),
    vrf: str = Query("", description="Optional VRF override"),
    user: UserContext = Depends(require_role(Role.VIEWER)),
):
    t0 = time.perf_counter()
    res = await trace_ip_path(src_ip, dst_ip, gateway, vrf)
    audit_event(
        user_email=user.email, role=user.role.label, tool="path_trace",
        target=f"{src_ip}->{dst_ip}", status="reached" if res.reached_destination else "incomplete",
        source_ip=user.source_ip, duration_ms=(time.perf_counter() - t0) * 1000,
    )
    return res


@app.get("/api/tools/topology")
async def api_topology(
    datacenter: str = Query(...),
    sources: str = Query("lldp,cdp,description"),
    user: UserContext = Depends(require_role(Role.VIEWER)),
):
    t0 = time.perf_counter()
    parsed_sources: set[LinkSource] = {
        s.strip().lower() for s in sources.split(",") if s.strip().lower() in {"lldp", "cdp", "description"}
    }  # type: ignore[assignment]
    res = await build_dc_topology(datacenter, parsed_sources or {"lldp", "cdp", "description"})
    audit_event(
        user_email=user.email, role=user.role.label, tool="dc_topology",
        target=datacenter, status="ok", source_ip=user.source_ip,
        duration_ms=(time.perf_counter() - t0) * 1000,
    )
    return res


# --- HTMX Partial Endpoints ---
@app.post("/ui/tools/upgrade-readiness", response_class=HTMLResponse)
async def ui_upgrade_readiness(
    request: Request,
    hostname: str = Form(...),
    user: UserContext = Depends(require_role(Role.VIEWER)),
):
    res = await api_upgrade_readiness(hostname, user)
    return templates.TemplateResponse(request, "partials/results.html", {"kind": "upgrade", "r": res})


@app.post("/ui/tools/ai", response_class=HTMLResponse)
async def ui_ai_general(
    request: Request,
    prompt: str = Form(...),
    context_text: str = Form(""),
    user: UserContext = Depends(require_role(Role.VIEWER)),
):
    res = await api_ai_general(prompt, context_text, user)
    return templates.TemplateResponse(request, "partials/results.html", {"kind": "ai", "r": res})


@app.post("/ui/tools/config-analyzer", response_class=HTMLResponse)
async def ui_config_analyzer(
    request: Request,
    config_text: str = Form(...),
    user: UserContext = Depends(require_role(Role.ENGINEER)),
):
    res = await api_config_analyzer(config_text, user)
    return templates.TemplateResponse(request, "partials/results.html", {"kind": "config", "r": res})


@app.post("/ui/tools/pre-post", response_class=HTMLResponse)
async def ui_pre_post(
    request: Request,
    pre_file: UploadFile = File(...),
    post_file: UploadFile = File(...),
    user: UserContext = Depends(require_role(Role.VIEWER)),
):
    res = await api_pre_post(pre_file, post_file, user)
    return templates.TemplateResponse(request, "partials/results.html", {"kind": "prepost", "r": res})


@app.post("/ui/tools/dnac-endpoint", response_class=HTMLResponse)
async def ui_dnac_endpoint(
    request: Request,
    query: str = Form(...),
    user: UserContext = Depends(require_role(Role.VIEWER)),
):
    res = await api_dnac_endpoint(query, user)
    return templates.TemplateResponse(request, "partials/results.html", {"kind": "dnac", "r": res})


@app.post("/ui/tools/path-trace", response_class=HTMLResponse)
async def ui_path_trace(
    request: Request,
    src_ip: str = Form(...),
    dst_ip: str = Form(...),
    gateway: str = Form(""),
    vrf: str = Form(""),
    user: UserContext = Depends(require_role(Role.VIEWER)),
):
    res = await api_path_trace(src_ip, dst_ip, gateway, vrf, user)
    return templates.TemplateResponse(request, "partials/results.html", {"kind": "pathtrace", "r": res})


@app.get("/ui/tools/aci-ports", response_class=HTMLResponse)
async def ui_aci_ports(
    request: Request,
    leaf: str = Query(""),
    status: Literal["ALL", "FREE", "USED", "RESERVED"] = Query("ALL"),
    user: UserContext = Depends(require_role(Role.VIEWER)),
):
    res = await api_aci_utilization(leaf, status, user)
    return templates.TemplateResponse(request, "partials/results.html", {"kind": "aci_util", "r": res})
