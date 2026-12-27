"""Top-level API v1 router composition."""

from fastapi import APIRouter

from app.api.v1.administration import router as administration_router
from app.api.v1.audit import router as audit_router
from app.api.v1.communications import router as communications_router
from app.api.v1.crypto_engine import router as crypto_engine_router
from app.api.v1.discovery import router as discovery_router
from app.api.v1.health import router as health_router
from app.api.v1.migration_engine import router as migration_engine_router
from app.api.v1.observability import router as observability_router
from app.api.v1.reporting import router as reporting_router
from app.api.v1.risk_engine import router as risk_engine_router
from app.api.v1.vault import router as vault_router

api_v1_router = APIRouter()
api_v1_router.include_router(health_router)
api_v1_router.include_router(observability_router)
api_v1_router.include_router(audit_router)
api_v1_router.include_router(crypto_engine_router)
api_v1_router.include_router(discovery_router)
api_v1_router.include_router(risk_engine_router)
api_v1_router.include_router(migration_engine_router)
api_v1_router.include_router(reporting_router)
api_v1_router.include_router(vault_router)
api_v1_router.include_router(communications_router)
api_v1_router.include_router(administration_router)
