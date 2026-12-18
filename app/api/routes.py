"""Public API router for events, incident analysis, and operator controls."""

from fastapi import APIRouter

from app.api.auth_routes import router as auth_router
from app.api.catalog_routes import router as catalog_router
from app.api.ingest_routes import router as ingest_router
from app.api.incident_routes import router as incident_router
from app.api.response_routes import router as response_router
from app.api.system_routes import router as system_router
from app.api.triage_report_routes import router as triage_report_router
router = APIRouter(prefix="/api/v1", tags=["SIEM"])

# теги вешаются при включении: include_router НЕ наследует теги родительского
# роутера (FastAPI), поэтому каждый под-роутер получает тег явно — как у
# монолита, где все маршруты жили на одном роутере с tags=["SIEM"]
router.include_router(auth_router, tags=["SIEM"])
router.include_router(ingest_router, tags=["SIEM"])
router.include_router(incident_router, tags=["SIEM"])
router.include_router(response_router, tags=["SIEM"])
router.include_router(catalog_router, tags=["SIEM"])
router.include_router(system_router, tags=["SIEM"])
router.include_router(triage_report_router)

__all__ = ["router"]
