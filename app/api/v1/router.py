from fastapi import APIRouter

from app.modules.assets.router import router as assets_router
from app.modules.audit.router import router as audit_router
from app.modules.discovery.router import router as discovery_router
from app.modules.findings.router import router as findings_router
from app.modules.scopes.router import router as scopes_router

api_router = APIRouter()
api_router.include_router(scopes_router)
api_router.include_router(discovery_router)
api_router.include_router(assets_router)
api_router.include_router(findings_router)
api_router.include_router(audit_router)
