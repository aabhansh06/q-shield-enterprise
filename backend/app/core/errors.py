"""Domain/application error hierarchy and safe HTTP exception handlers."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.logging import request_id_var
from app.core.security import apply_security_headers, normalize_request_id
from app.schemas.common import ErrorDetail, ErrorResponse

logger = logging.getLogger(__name__)


class AppError(Exception):
    """Base application exception with safe client-facing error metadata."""

    status_code: int = status.HTTP_500_INTERNAL_SERVER_ERROR
    code: str = "INTERNAL_ERROR"

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        status_code: int | None = None,
        details: list[dict[str, Any]] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        if code is not None:
            self.code = code
        if status_code is not None:
            self.status_code = status_code
        self.details = details


class ConfigurationError(AppError):
    status_code = status.HTTP_500_INTERNAL_SERVER_ERROR
    code = "CONFIGURATION_ERROR"


class ValidationDomainError(AppError):
    status_code = status.HTTP_422_UNPROCESSABLE_CONTENT
    code = "VALIDATION_ERROR"


class PayloadTooLargeError(AppError):
    status_code = status.HTTP_413_CONTENT_TOO_LARGE
    code = "PAYLOAD_TOO_LARGE"


class NotFoundError(AppError):
    status_code = status.HTTP_404_NOT_FOUND
    code = "NOT_FOUND"


class ConflictError(AppError):
    status_code = status.HTTP_409_CONFLICT
    code = "CONFLICT"


class AuthenticationError(AppError):
    status_code = status.HTTP_401_UNAUTHORIZED
    code = "AUTHENTICATION_REQUIRED"


class AuthorizationError(AppError):
    status_code = status.HTTP_403_FORBIDDEN
    code = "FORBIDDEN"


class ExternalServiceError(AppError):
    status_code = status.HTTP_502_BAD_GATEWAY
    code = "EXTERNAL_SERVICE_ERROR"


def _resolve_request_id(request: Request | None = None) -> str:
    ctx_req = request_id_var.get("-")
    if ctx_req != "-":
        return ctx_req
    if request is not None:
        state_req = getattr(request.state, "request_id", None)
        if isinstance(state_req, str) and state_req:
            return state_req
        header_req = request.headers.get("X-Request-ID")
        if header_req:
            return normalize_request_id(header_req)
    return "-"


def _build_error_response(
    *,
    status_code: int,
    code: str,
    message: str,
    details: list[dict[str, Any]] | None = None,
    request: Request | None = None,
) -> JSONResponse:
    req_id = _resolve_request_id(request)
    body = ErrorResponse(
        error=ErrorDetail(
            code=code,
            message=message,
            request_id=req_id,
            details=details,
        )
    )
    return JSONResponse(status_code=status_code, content=body.model_dump())


def register_exception_handlers(app: FastAPI) -> None:
    """Register centralized exception handlers that never leak stack traces."""

    @app.exception_handler(AppError)
    async def handle_app_error(request: Request, exc: AppError) -> JSONResponse:
        log_level = logging.ERROR if exc.status_code >= 500 else logging.WARNING
        logger.log(
            log_level,
            "Application error %s (status=%s): %s",
            exc.code,
            exc.status_code,
            exc.message,
        )
        client_message = "An internal error occurred." if exc.status_code >= 500 else exc.message
        return _build_error_response(
            status_code=exc.status_code,
            code=exc.code,
            message=client_message,
            details=None if exc.status_code >= 500 else exc.details,
            request=request,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        # Omit raw user input values to avoid reflecting sensitive fields.
        sanitized_details = [
            {
                "loc": [str(part) for part in err.get("loc", ())],
                "message": str(err.get("msg", "Invalid value")),
                "type": str(err.get("type", "value_error")),
            }
            for err in exc.errors()
        ]
        return _build_error_response(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            code="REQUEST_VALIDATION_ERROR",
            message="Request validation failed.",
            details=sanitized_details,
            request=request,
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_exception(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        safe_message = (
            "An internal error occurred."
            if exc.status_code >= 500
            else str(exc.detail or "HTTP error")
        )
        return _build_error_response(
            status_code=exc.status_code,
            code=f"HTTP_{exc.status_code}",
            message=safe_message,
            request=request,
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        req_id = _resolve_request_id(request)
        token = request_id_var.set(req_id)
        try:
            logger.exception("Unhandled exception: %s", type(exc).__name__)
            response = _build_error_response(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                code="INTERNAL_ERROR",
                message="An internal error occurred.",
                request=request,
            )
            if req_id != "-":
                app_obj = request.scope.get("app")
                app_state = getattr(app_obj, "state", None)
                settings = getattr(app_state, "settings", None)
                hsts_age = (
                    int(getattr(settings, "hsts_max_age_seconds", 0))
                    if getattr(settings, "environment", None) in {"staging", "production"}
                    else 0
                )
                apply_security_headers(
                    response.headers,
                    req_id,
                    hsts_max_age_seconds=hsts_age,
                )
            return response
        finally:
            request_id_var.reset(token)
