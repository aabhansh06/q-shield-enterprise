"""FastAPI application factory with secure middleware, lifespan, and routing."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import Engine
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.api.v1.router import api_v1_router
from app.core.auth import create_token_verifier
from app.core.config import Settings, get_settings, validate_production_startup
from app.core.errors import register_exception_handlers
from app.core.logging import configure_logging
from app.core.middleware import (
    RateLimitMiddleware,
    RequestBodyLimitMiddleware,
    RequestSecurityMiddleware,
)
from app.core.observability import ObservabilityRegistry, get_observability_registry
from app.db.session import create_db_engine, create_session_factory
from app.modules.administration import DatabaseTokenRevocationChecker
from app.schemas.common import HealthResponse


def create_app(
    settings: Settings | None = None,
    *,
    db_engine: Engine | None = None,
) -> FastAPI:
    """Build and configure the FastAPI modular monolith application."""
    active_settings = settings if settings is not None else get_settings()
    configure_logging(level=active_settings.log_level, log_format=active_settings.log_format)
    validate_production_startup(active_settings)

    owns_engine = db_engine is None
    managed_engine = db_engine if db_engine is not None else create_db_engine(active_settings)
    token_verifier = create_token_verifier(active_settings)
    observability = (
        ObservabilityRegistry() if settings is not None else get_observability_registry()
    )

    use_revocation_checker = (db_engine is not None) or (active_settings.environment != "test")

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        application.state.settings = active_settings
        application.state.db_engine = managed_engine
        session_factory = create_session_factory(managed_engine)
        application.state.session_factory = session_factory
        application.state.token_verifier = token_verifier
        application.state.observability = observability
        application.state.token_revocation_checker = (
            DatabaseTokenRevocationChecker(session_factory) if use_revocation_checker else None
        )
        try:
            yield
        finally:
            if owns_engine:
                managed_engine.dispose()

    docs_url = "/docs" if active_settings.environment == "development" else None
    redoc_url = "/redoc" if active_settings.environment == "development" else None
    openapi_url = "/openapi.json" if active_settings.environment == "development" else None

    app = FastAPI(
        title=active_settings.app_name,
        version=active_settings.app_version,
        debug=active_settings.debug,
        docs_url=docs_url,
        redoc_url=redoc_url,
        openapi_url=openapi_url,
        lifespan=lifespan,
    )

    # Pre-seed state so direct tests without lifespan context work cleanly,
    # while lifespan handles engine disposal on shutdown.
    app.state.settings = active_settings
    app.state.db_engine = managed_engine
    pre_session_factory = create_session_factory(managed_engine)
    app.state.session_factory = pre_session_factory
    app.state.token_verifier = token_verifier
    app.state.observability = observability
    app.state.token_revocation_checker = (
        DatabaseTokenRevocationChecker(pre_session_factory) if use_revocation_checker else None
    )

    hsts_age = (
        active_settings.hsts_max_age_seconds
        if active_settings.environment in {"staging", "production"}
        else 0
    )
    app.add_middleware(
        RequestSecurityMiddleware,
        hsts_max_age_seconds=hsts_age,
        observability=observability,
    )
    if active_settings.rate_limit_enabled:
        app.add_middleware(
            RateLimitMiddleware,
            requests_per_minute=active_settings.rate_limit_requests_per_minute,
            proxy_headers_enabled=active_settings.proxy_headers_enabled,
            trusted_proxy_ips=active_settings.trusted_proxy_ips,
            hsts_max_age_seconds=hsts_age,
            observability=observability,
        )
    app.add_middleware(
        RequestBodyLimitMiddleware,
        max_body_bytes=active_settings.max_request_body_bytes,
        hsts_max_age_seconds=hsts_age,
    )
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=active_settings.trusted_hosts)
    if active_settings.cors_allowed_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=active_settings.cors_allowed_origins,
            allow_credentials=active_settings.cors_allow_credentials,
            allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
            allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
            expose_headers=[
                "X-Report-SHA256",
                "X-Vault-Plaintext-SHA256",
                "X-Vault-Protection-Mode",
                "Content-Disposition",
            ],
        )

    register_exception_handlers(app)

    @app.get("/health", response_model=HealthResponse, tags=["health"], summary="Root liveness")
    def health() -> HealthResponse:
        return HealthResponse(status="ok", version=active_settings.app_version)

    app.include_router(api_v1_router, prefix=active_settings.api_v1_prefix)
    return app
