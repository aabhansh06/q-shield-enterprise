"""Structured, injection-safe, secret-redacting logging utilities."""

from __future__ import annotations

import contextvars
import json
import logging
import re
import sys
from datetime import UTC, datetime
from typing import Any

request_id_var: contextvars.ContextVar[str] = contextvars.ContextVar("request_id", default="-")

REDACTED = "[REDACTED]"

SENSITIVE_KEY_PATTERN = re.compile(
    r"(password|passwd|secret|token|authorization|api[_-]?key|private[_-]?key|"
    r"decapsulation[_-]?key|signing[_-]?key|credential|cookie|set-cookie|dsn|"
    r"database_url|session[_-]?id)",
    re.IGNORECASE,
)
_SENSITIVE_KEY_PATTERN = SENSITIVE_KEY_PATTERN

URL_CREDENTIALS_PATTERN = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:\s/@]+:)([^@\s]+)(@)")
_URL_CREDENTIALS_PATTERN = URL_CREDENTIALS_PATTERN
URL_SENSITIVE_QUERY_PATTERN = re.compile(
    r"(?i)([?&][a-z0-9._-]*?(?:token|password|passwd|secret|api[_-]?key|"
    r"credential|auth|signature)\s*=)([^&#\s]+)"
)
_URL_SENSITIVE_QUERY_PATTERN = URL_SENSITIVE_QUERY_PATTERN
BEARER_PATTERN = re.compile(r"(Bearer\s+)([A-Za-z0-9._~+/=-]+)", re.IGNORECASE)
_BEARER_PATTERN = BEARER_PATTERN
PEM_PRIVATE_KEY_PATTERN = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_PEM_PRIVATE_KEY_PATTERN = PEM_PRIVATE_KEY_PATTERN
PEM_PRIVATE_KEY_MARKER_PATTERN = re.compile(
    r"-----BEGIN\s+[A-Z0-9 ]*PRIVATE KEY(?:\s+BLOCK)?-----",
    re.IGNORECASE,
)
PEM_PRIVATE_KEY_END_MARKER_PATTERN = re.compile(
    r"-----END\s+[A-Z0-9 ]*PRIVATE KEY(?:\s+BLOCK)?-----",
    re.IGNORECASE,
)
KV_SECRET_PATTERN = re.compile(
    r"(?i)\b(password|passwd|secret|secret_key|token|api_key|authorization)\s*([=:])\s*([^\s,;]+)"
)
_KV_SECRET_PATTERN = KV_SECRET_PATTERN


def sanitize_log_text(text: str) -> str:
    """Redact common secret patterns and escape CRLF/NUL log-injection characters."""
    # Redact secrets before escaping newlines so word boundaries (\b) after \n/\r still match.
    cleaned = _PEM_PRIVATE_KEY_PATTERN.sub(REDACTED, text)
    cleaned = PEM_PRIVATE_KEY_MARKER_PATTERN.sub(REDACTED, cleaned)
    cleaned = PEM_PRIVATE_KEY_END_MARKER_PATTERN.sub(REDACTED, cleaned)
    cleaned = _URL_CREDENTIALS_PATTERN.sub(rf"\1{REDACTED}\3", cleaned)
    cleaned = _URL_SENSITIVE_QUERY_PATTERN.sub(rf"\1{REDACTED}", cleaned)
    cleaned = _BEARER_PATTERN.sub(rf"\1{REDACTED}", cleaned)
    cleaned = _KV_SECRET_PATTERN.sub(rf"\1\2{REDACTED}", cleaned)
    return cleaned.replace("\r", "\\r").replace("\n", "\\n").replace("\x00", "")


def redact_value(value: Any, *, key: str | None = None) -> Any:
    """Recursively redact sensitive fields in structured log payloads."""
    if key is not None and _SENSITIVE_KEY_PATTERN.search(key):
        return REDACTED
    if isinstance(value, dict):
        return {str(k): redact_value(v, key=str(k)) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [redact_value(item) for item in value]
    if isinstance(value, str):
        return sanitize_log_text(value)
    return value


class SensitiveDataFilter(logging.Filter):
    """Logging filter that scrubs secrets and control characters from log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        rendered = record.getMessage()
        record.msg = sanitize_log_text(rendered)
        record.args = ()
        record.request_id = request_id_var.get("-")

        extra_fields = getattr(record, "extra_fields", None)
        if isinstance(extra_fields, dict):
            record.extra_fields = redact_value(extra_fields)
        return True


class JsonLogFormatter(logging.Formatter):
    """Single-line JSON log formatter safe against log forging."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "request_id": getattr(record, "request_id", request_id_var.get("-")),
            "message": sanitize_log_text(record.getMessage()),
        }
        extra_fields = getattr(record, "extra_fields", None)
        if isinstance(extra_fields, dict) and extra_fields:
            payload["context"] = redact_value(extra_fields)
        if record.exc_info:
            exc_text = self.formatException(record.exc_info)
            payload["exception"] = sanitize_log_text(exc_text)
        return json.dumps(payload, default=str, ensure_ascii=True)


class ConsoleLogFormatter(logging.Formatter):
    """Human-readable development formatter with request correlation and redaction."""

    def format(self, record: logging.LogRecord) -> str:
        ts = datetime.fromtimestamp(record.created, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        req_id = getattr(record, "request_id", request_id_var.get("-"))
        msg = sanitize_log_text(record.getMessage())
        base = f"{ts} {record.levelname:<8} [{req_id}] {record.name}: {msg}"
        if record.exc_info:
            base = f"{base}\n{sanitize_log_text(self.formatException(record.exc_info))}"
        return base


def configure_logging(level: str = "INFO", log_format: str = "json") -> None:
    """Configure root application logging without duplicating handlers."""
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    handler = logging.StreamHandler(stream=sys.stdout)
    handler.addFilter(SensitiveDataFilter())
    if log_format == "console":
        handler.setFormatter(ConsoleLogFormatter())
    else:
        handler.setFormatter(JsonLogFormatter())

    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    root_logger.setLevel(numeric_level)
    root_logger.addHandler(handler)

    # Prevent duplicate uvicorn access/error propagation surprises while keeping warnings.
    for logger_name in ("uvicorn.error", "uvicorn.access", "sqlalchemy.engine"):
        logging.getLogger(logger_name).setLevel(logging.WARNING)
