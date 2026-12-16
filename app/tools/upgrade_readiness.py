from typing import Literal
from pydantic import BaseModel, Field

from app.services.db import fetch_device


class UpgradeReadinessResult(BaseModel):
    hostname: str
    found: bool
    datacenter: str = "-"
    model: str = "-"
    vendor: str = "-"
    mgmt_ip: str = "-"
    current_os: str = "-"
    target_os: str = "-"
    flash_free_mb: int = 0
    required_mb: int = 0
    risks: list[str] = Field(default_factory=list)
    pre_checks: dict[str, Literal["PASS", "WARN", "FAIL"]] = Field(default_factory=dict)
    overall_status: Literal["READY", "WARNING", "BLOCKED"] = "BLOCKED"


async def check_upgrade_readiness(hostname: str) -> UpgradeReadinessResult:
    clean_host = hostname.strip()
    dev = await fetch_device(clean_host)
    if not dev:
        return UpgradeReadinessResult(
            hostname=clean_host,
            found=False,
            risks=[f"Device '{clean_host}' not found in DB."],
            overall_status="BLOCKED",
        )

    free_mb = int(dev.get("flash_free_mb", 0))
    req_mb = int(dev.get("required_mb", 1200))
    risks: list[str] = []
    pre_checks: dict[str, Literal["PASS", "WARN", "FAIL"]] = {}

    if free_mb >= req_mb:
        pre_checks["Flash Space"] = "PASS"
    else:
        pre_checks["Flash Space"] = "FAIL"
        risks.append(f"Insufficient flash: {free_mb} MB free, requires {req_mb} MB.")

    if dev.get("current_os") == dev.get("target_os"):
        pre_checks["Target Version"] = "WARN"
        risks.append("Device is already running target OS version.")
    else:
        pre_checks["Target Version"] = "PASS"

    pre_checks["DB Sync"] = "PASS"
    pre_checks["HA / Redundancy"] = "WARN" if dev.get("role") == "core" else "PASS"
    if dev.get("role") == "core":
        risks.append("Core device: schedule maintenance window & verify dual-sup/HSRP failover.")

    if "FAIL" in pre_checks.values():
        overall: Literal["READY", "WARNING", "BLOCKED"] = "BLOCKED"
    elif "WARN" in pre_checks.values():
        overall = "WARNING"
    else:
        overall = "READY"

    return UpgradeReadinessResult(
        hostname=dev["hostname"],
        found=True,
        datacenter=dev.get("datacenter", "-"),
        model=dev.get("model", "-"),
        vendor=dev.get("vendor", "-"),
        mgmt_ip=dev.get("mgmt_ip", "-"),
        current_os=dev.get("current_os", "-"),
        target_os=dev.get("target_os", "-"),
        flash_free_mb=free_mb,
        required_mb=req_mb,
        risks=risks,
        pre_checks=pre_checks,
        overall_status=overall,
    )
