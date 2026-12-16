"""
CyberShield AI - FastAPI Application Entrypoint
---------------------------------------------------
Run with:
    uvicorn main:app --reload --port 8000
"""
import os

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

import config  # noqa: F401  (loads backend/.env)
from database.db import init_db
from routes import analyze, dashboard, investigations, intel, reports, system
from services import intel_feeds

app = FastAPI(
    title="CyberShield AI API",
    description="Cybersecurity Intelligence Platform: ML + LLM scam analysis, URL/website intelligence, "
                "QR security, multi-evidence investigation, live threat intelligence and PDF reports.",
    version="2.0.0",
)

_origins = [o.strip() for o in os.environ.get("CORS_ORIGINS", "*").split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_origins,  # "*" for local dev; set CORS_ORIGINS to your frontend URL in production
    allow_credentials=_origins != ["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

for r in (analyze.router, dashboard.router, investigations.router, intel.router, reports.router, system.router):
    app.include_router(r)


@app.on_event("startup")
def on_startup():
    init_db()
    intel_feeds.start_background_refresh()


# --- v3: six new modules (additive; everything above is unchanged) ---
from database.modules_db import init_modules_db
from routes import (chatbot, extension, incident, login_monitor, network_audit, overview, reports_hub, site_audit)

for r in (incident.router, network_audit.router, site_audit.router, login_monitor.router,
          chatbot.router, extension.router, overview.router, reports_hub.router):
    app.include_router(r)


@app.on_event("startup")
def on_startup_modules():
    init_modules_db()


@app.get("/")
def root():
    return {"status": "ok", "service": "CyberShield AI API", "version": "2.0.0", "docs": "/docs"}


@app.get("/api/health")
def health():
    return {"status": "healthy"}
