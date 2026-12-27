"""Unit tests for secure logging, secret redaction, and error sanitization."""

import inspect
import json
import logging
from typing import cast

import pytest
from fastapi.responses import JSONResponse
from starlette.requests import Request

from app.core.errors import _resolve_request_id, register_exception_handlers
from app.core.logging import (
    REDACTED,
    JsonLogFormatter,
    SensitiveDataFilter,
    redact_value,
    request_id_var,
    sanitize_log_text,
)

pytestmark = pytest.mark.unit


def test_sanitize_log_text_redacts_credentials_and_crlf() -> None:
    raw = (
        "connect postgresql+psycopg://admin:SuperSecret99@db.internal:5432/qshield\r\n"
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig\n"
        "password=my-secret-pw"
    )
    cleaned = sanitize_log_text(raw)

    assert "SuperSecret99" not in cleaned
    assert "eyJhbGciOiJIUzI1NiJ9.payload.sig" not in cleaned
    assert "my-secret-pw" not in cleaned
    assert "\r" not in cleaned
    assert "\n" not in cleaned
    assert REDACTED in cleaned


def test_redact_value_handles_nested_dicts_and_lists() -> None:
    payload = {
        "user": "analyst",
        "password": "top-secret-password",
        "nested": {
            "api_key": "ak_live_12345",
            "safe": "visible",
        },
        "items": [{"token": "tok_abc"}, {"ok": 1}],
    }
    redacted = redact_value(payload)

    assert redacted["user"] == "analyst"
    assert redacted["password"] == REDACTED
    assert redacted["nested"]["api_key"] == REDACTED
    assert redacted["nested"]["safe"] == "visible"
    assert redacted["items"][0]["token"] == REDACTED
    assert redacted["items"][1]["ok"] == 1


def test_json_log_formatter_produces_single_line_with_request_id() -> None:
    token = request_id_var.set("req-12345")
    try:
        record = logging.LogRecord(
            name="app.test",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg="token=%s\nforged=true",
            args=("abc123secret",),
            exc_info=None,
        )
        SensitiveDataFilter().filter(record)
        formatted = JsonLogFormatter().format(record)
    finally:
        request_id_var.reset(token)

    assert "\n" not in formatted
    parsed = json.loads(formatted)
    assert parsed["request_id"] == "req-12345"
    assert "abc123secret" not in parsed["message"]
    assert REDACTED in parsed["message"]


def test_sanitize_log_text_redacts_unclosed_pem_markers_and_sensitive_query_params() -> None:
    raw = (
        "url=https://pypi.internal/pkg.whl?token=tok_secret_1&api_key=ak_live_2 "
        "truncated=-----BEGIN EC PRIVATE KEY----- MHcCAQEE SecretData"
    )
    cleaned = sanitize_log_text(raw)

    assert "tok_secret_1" not in cleaned
    assert "ak_live_2" not in cleaned
    assert "BEGIN EC PRIVATE KEY" not in cleaned
    assert REDACTED in cleaned


def test_resolve_request_id_and_unhandled_error_preserve_state_and_reset_context() -> None:
    from fastapi import FastAPI

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/boom",
        "headers": [(b"x-request-id", b"header-fallback-id")],
        "state": {"request_id": "state-req-500"},
    }
    req = Request(scope)
    assert _resolve_request_id(req) == "state-req-500"

    scope_no_state = {
        "type": "http",
        "method": "GET",
        "path": "/boom",
        "headers": [(b"x-request-id", b"header-only-123")],
        "state": {},
    }
    assert _resolve_request_id(Request(scope_no_state)) == "header-only-123"

    app = FastAPI()
    register_exception_handlers(app)
    handler = app.exception_handlers[Exception]
    coro = handler(req, RuntimeError("internal-secret-detail"))
    assert inspect.iscoroutine(coro)
    try:
        coro.send(None)
        raise AssertionError("Expected exception handler coroutine to return immediately")
    except StopIteration as stop:
        resp = cast(JSONResponse, stop.value)
    assert resp.status_code == 500
    parsed = json.loads(bytes(resp.body))
    assert parsed["error"]["code"] == "INTERNAL_ERROR"
    assert parsed["error"]["request_id"] == "state-req-500"
    assert "internal-secret-detail" not in parsed["error"]["message"]
    assert resp.headers["X-Request-ID"] == "state-req-500"
    assert request_id_var.get("-") == "-"
