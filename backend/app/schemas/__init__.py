"""Shared API schema envelopes."""

from app.schemas.common import ErrorDetail, ErrorResponse, HealthResponse, ReadinessResponse

__all__ = [
    "ErrorDetail",
    "ErrorResponse",
    "HealthResponse",
    "ReadinessResponse",
]
