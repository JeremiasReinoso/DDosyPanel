"""
Hyperglass Shield — Panel de defensa DDoS y auditoría de seguridad web.
Servidor FastAPI: sirve la interfaz y expone la API del panel.

Uso:
    pip install -r requirements.txt
    python3 main.py            # http://127.0.0.1:8787

Variables de entorno:
    SHIELD_PORT        Puerto del panel (defecto 8787)
    MITIGATION_MODE    "sim" (defecto, simulación) | "iptables" (aplica bloqueos reales)
"""

import asyncio
import os
import time
import uuid
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from core.traffic import TrafficEngine
from core.mitigation import MitigationEngine
from core.auditor import SecurityAuditor
from core.load_test import (
    MAX_REQUESTS,
    REQUEST_INTERVAL,
    LoadTestManager,
    configured_hosts,
    validate_target,
)

BASE_DIR = Path(__file__).parent
STATIC_DIR = BASE_DIR / "static"

app = FastAPI(title="Hyperglass Shield", version="1.0.0")

traffic = TrafficEngine()
mitigation = MitigationEngine(mode=os.getenv("MITIGATION_MODE", "sim"))
auditor = SecurityAuditor()
load_tests = LoadTestManager(configured_hosts())


# ---------------------------------------------------------------- modelos API

class RuleIn(BaseModel):
    type: str = Field(..., pattern="^(block_ip|block_cidr|rate_limit|challenge|geo_block)$")
    target: str = Field(..., min_length=1, max_length=120)
    reason: str = Field(default="Regla manual", max_length=240)
    rate: int | None = Field(default=None, ge=1, le=10_000_000)  # req/s para rate_limit


class AuditIn(BaseModel):
    url: str = Field(..., min_length=4, max_length=300)
    ports: bool = Field(default=True)


class LoadTestIn(BaseModel):
    url: str = Field(..., min_length=8, max_length=500)
    requests: int = Field(..., ge=1, le=MAX_REQUESTS)
    authorized: bool


# ---------------------------------------------------------------- rutas web

@app.get("/")
def index():
    return FileResponse(STATIC_DIR / "index.html")


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


# ---------------------------------------------------------------- API: panel

@app.get("/api/overview")
def overview():
    return {
        "ts": time.time(),
        "traffic": traffic.snapshot(),
        "attacks": mitigation.active_attacks(),
        "rules": mitigation.list_rules(),
        "stats": {
            "mitigated_today": mitigation.mitigated_today,
            "active_attacks": len(mitigation.active_attacks()),
            "active_rules": len([r for r in mitigation.list_rules() if r["active"]]),
            "blocked_ips": mitigation.blocked_ip_count(),
        },
    }


@app.get("/api/traffic")
def get_traffic(points: int = 90):
    return {"series": traffic.series(points), "live": traffic.snapshot()}


@app.get("/api/attacks")
def attacks():
    return {"active": mitigation.active_attacks(), "history": mitigation.history()}


@app.get("/api/load-test/config")
def load_test_config():
    return {
        "allowed_hosts": sorted(load_tests.allowed_hosts),
        "max_requests": MAX_REQUESTS,
        "requests_per_second": 1 / REQUEST_INTERVAL,
    }


@app.post("/api/load-test")
async def start_load_test(payload: LoadTestIn):
    if not payload.authorized:
        raise HTTPException(400, "Confirma que tienes autorización para probar este host.")
    try:
        target = validate_target(payload.url, load_tests.allowed_hosts)
        return {"ok": True, "job": load_tests.start(target, payload.requests)}
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    except RuntimeError as exc:
        raise HTTPException(409, str(exc))


@app.get("/api/load-test/{job_id}")
def load_test_status(job_id: str):
    job = load_tests.get(job_id)
    if not job:
        raise HTTPException(404, "Prueba de carga no encontrada.")
    return {"job": job}


@app.post("/api/load-test/{job_id}/stop")
async def stop_load_test(job_id: str):
    job = await load_tests.stop(job_id)
    if not job:
        raise HTTPException(404, "Prueba de carga no encontrada.")
    return {"job": job}


@app.post("/api/attacks/simulate")
def simulate_attack():
    """Genera un ataque sintético (solo útil en modo simulación)."""
    import random
    from core.traffic import ATTACK_TYPES, TARGETS, SOURCES
    kind, layer, mult = random.choice(ATTACK_TYPES)
    a = mitigation.spawn_attack(
        kind=kind, layer=layer,
        target=random.choice(TARGETS), source=random.choice(SOURCES),
        gbps=round(random.uniform(4, 35) * mult, 2),
        mpps=round(random.uniform(0.5, 7) * mult, 2), intensity=mult,
    )
    return {"ok": True, "attack": a}


@app.post("/api/attacks/{attack_id}/mitigate")
def mitigate_attack(attack_id: str):
    ok = mitigation.mitigate(attack_id)
    if not ok:
        raise HTTPException(404, "Ataque no encontrado")
    return {"ok": True, "attack_id": attack_id, "status": "mitigando"}


# ---------------------------------------------------------------- API: reglas

@app.get("/api/rules")
def rules():
    return {"rules": mitigation.list_rules()}


@app.post("/api/rules")
def create_rule(rule: RuleIn):
    r = mitigation.add_rule(rule.type, rule.target, rule.reason, rate=rule.rate)
    return {"ok": True, "rule": r}


@app.delete("/api/rules/{rule_id}")
def delete_rule(rule_id: str):
    if not mitigation.remove_rule(rule_id):
        raise HTTPException(404, "Regla no encontrada")
    return {"ok": True}


# ---------------------------------------------------------------- API: auditoría

@app.post("/api/audit")
async def run_audit(payload: AuditIn):
    job_id = uuid.uuid4().hex[:12]
    try:
        result = await auditor.run(payload.url, scan_ports=payload.ports)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    result["id"] = job_id
    auditor.history[job_id] = result
    if len(auditor.history) > 20:
        auditor.history.pop(next(iter(auditor.history)))
    return result


@app.get("/api/audit/history")
def audit_history():
    return {"history": list(auditor.history.values())[::-1]}


# ---------------------------------------------------------------- arranque

@app.on_event("startup")
async def startup():
    asyncio.create_task(traffic.run(mitigation))
    # Sembrar un ataque de ejemplo para que el panel no arranque vacío
    mitigation.spawn_attack(
        kind="UDP Flood", layer="L3/L4", target="203.0.113.10",
        source="185.220.101.4", gbps=12.4, mpps=1.8, intensity=1.15,
    )


@app.on_event("shutdown")
async def shutdown():
    await load_tests.shutdown()


if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("SHIELD_PORT", "8787"))
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")
