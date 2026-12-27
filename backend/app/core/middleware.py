"""HTTP security, request-correlation, and ingress body-size middleware."""

from __future__ import annotations

import json
import threading
import time
from collections import deque
from collections.abc import Awaitable, Callable

from fastapi import Request, Response, status
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.errors import PayloadTooLargeError
from app.core.logging import request_id_var
from app.core.observability import ObservabilityRegistry, get_observability_registry
from app.core.security import apply_security_headers, normalize_request_id
from app.schemas.common import ErrorDetail, ErrorResponse

_MAX_CONTENT_LENGTH_HEADER_CHARS = 32
_MAX_RATE_LIMIT_TRACKED_KEYS = 10_000
_RATE_LIMIT_EXEMPT_PATHS = frozenset({"/health", "/api/v1/health/live"})


class RequestSecurityMiddleware(BaseHTTPMiddleware):
    """Attach validated X-Request-ID correlation, security headers, and metrics."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        hsts_max_age_seconds: int = 0,
        observability: ObservabilityRegistry | None = None,
    ) -> None:
        super().__init__(app)
        self._hsts_max_age_seconds = hsts_max_age_seconds
        self._observability = (
            observability if observability is not None else get_observability_registry()
        )

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        req_id = normalize_request_id(request.headers.get("X-Request-ID"))
        # Persist per-request ID on ASGI state so outer ServerErrorMiddleware keeps it after reset.
        request.state.request_id = req_id
        token = request_id_var.set(req_id)
        started = time.monotonic()
        status_code = 500
        try:
            response = await call_next(request)
            status_code = response.status_code
        finally:
            self._observability.record_http_request(
                method=request.method,
                status_code=status_code,
                duration_seconds=time.monotonic() - started,
            )
            request_id_var.reset(token)

        apply_security_headers(
            response.headers,
            req_id,
            hsts_max_age_seconds=self._hsts_max_age_seconds,
        )
        return response


class _MalformedContentLengthError(ValueError):
    """Raised when an HTTP request declares invalid or conflicting Content-Length headers."""


def _extract_header_value(scope: Scope, target_name: bytes) -> str | None:
    for name, value in scope.get("headers", ()):
        if name.lower() == target_name:
            return bytes(value).decode("latin-1")
    return None


def _parse_content_length(scope: Scope) -> int | None:
    """Safely parse Content-Length header(s) without unbounded integer conversion."""
    raw_values = [
        value.decode("latin-1").strip()
        for name, value in scope.get("headers", ())
        if name.lower() == b"content-length"
    ]
    if not raw_values:
        return None

    parsed_values: set[int] = set()
    for raw in raw_values:
        if (
            not raw
            or len(raw) > _MAX_CONTENT_LENGTH_HEADER_CHARS
            or not raw.isascii()
            or not raw.isdigit()
        ):
            raise _MalformedContentLengthError("Invalid Content-Length header.")
        parsed_values.add(int(raw))

    if len(parsed_values) != 1:
        raise _MalformedContentLengthError("Conflicting Content-Length headers.")
    return next(iter(parsed_values))


async def _send_json_error(
    send: Send,
    *,
    status_code: int,
    code: str,
    message: str,
    request_id: str,
    hsts_max_age_seconds: int = 0,
) -> None:
    payload = ErrorResponse(
        error=ErrorDetail(
            code=code,
            message=message,
            request_id=request_id,
            details=None,
        )
    )
    body = json.dumps(payload.model_dump()).encode("utf-8")
    sec_headers: dict[str, str] = {}
    apply_security_headers(
        sec_headers,
        request_id,
        hsts_max_age_seconds=hsts_max_age_seconds,
    )
    headers: list[tuple[bytes, bytes]] = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
        *[(name.lower().encode("ascii"), val.encode("ascii")) for name, val in sec_headers.items()],
    ]
    await send(
        {
            "type": "http.response.start",
            "status": status_code,
            "headers": headers,
        }
    )
    await send(
        {
            "type": "http.response.body",
            "body": body,
            "more_body": False,
        }
    )


class RequestBodyLimitMiddleware:
    """Pure ASGI middleware enforcing a streaming maximum HTTP request body size.

    Checks ``Content-Length`` upfront for immediate rejection without reading body
    chunks, and also counts cumulative bytes across streamed ``http.request`` chunks
    without buffering, protecting against missing, chunked, or misleading headers.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        max_body_bytes: int,
        hsts_max_age_seconds: int = 0,
    ) -> None:
        if max_body_bytes < 1:
            raise ValueError("max_body_bytes must be >= 1.")
        self.app = app
        self._max_body_bytes = max_body_bytes
        self._hsts_max_age_seconds = hsts_max_age_seconds

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        req_id = normalize_request_id(_extract_header_value(scope, b"x-request-id"))

        try:
            declared_length = _parse_content_length(scope)
        except _MalformedContentLengthError:
            await _send_json_error(
                send,
                status_code=status.HTTP_400_BAD_REQUEST,
                code="INVALID_CONTENT_LENGTH",
                message="Invalid Content-Length header.",
                request_id=req_id,
                hsts_max_age_seconds=self._hsts_max_age_seconds,
            )
            return

        too_large_msg = f"Request body exceeds maximum allowed size ({self._max_body_bytes} bytes)."
        if declared_length is not None and declared_length > self._max_body_bytes:
            await _send_json_error(
                send,
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                code="PAYLOAD_TOO_LARGE",
                message=too_large_msg,
                request_id=req_id,
                hsts_max_age_seconds=self._hsts_max_age_seconds,
            )
            return

        bytes_received = 0
        response_started = False

        async def _limited_receive() -> Message:
            nonlocal bytes_received
            message = await receive()
            if message.get("type") == "http.request":
                chunk = message.get("body", b"")
                bytes_received += len(chunk)
                if bytes_received > self._max_body_bytes:
                    raise PayloadTooLargeError(too_large_msg)
            return message

        async def _tracked_send(message: Message) -> None:
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, _limited_receive, _tracked_send)
        except PayloadTooLargeError:
            if not response_started:
                await _send_json_error(
                    send,
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    code="PAYLOAD_TOO_LARGE",
                    message=too_large_msg,
                    request_id=req_id,
                    hsts_max_age_seconds=self._hsts_max_age_seconds,
                )
                return
            raise


class RateLimitMiddleware:
    """Bounded sliding-window per-client ASGI rate limiter with trusted-proxy support."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        requests_per_minute: int = 240,
        window_seconds: int = 60,
        proxy_headers_enabled: bool = False,
        trusted_proxy_ips: list[str] | None = None,
        hsts_max_age_seconds: int = 0,
        observability: ObservabilityRegistry | None = None,
    ) -> None:
        self.app = app
        self._limit = max(1, requests_per_minute)
        self._window = max(1, window_seconds)
        self._proxy_headers_enabled = proxy_headers_enabled
        self._trusted_proxies = frozenset(trusted_proxy_ips or ())
        self._hsts_max_age_seconds = hsts_max_age_seconds
        self._observability = (
            observability if observability is not None else get_observability_registry()
        )
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def _client_key(self, scope: Scope) -> str:
        client = scope.get("client")
        peer_ip = str(client[0]) if client and len(client) >= 1 else "unknown"
        if self._proxy_headers_enabled and peer_ip in self._trusted_proxies:
            xff = _extract_header_value(scope, b"x-forwarded-for")
            if xff:
                # Inspect right-to-left so client-supplied leftmost XFF hops cannot spoof identity
                # behind appending reverse proxies (e.g. Nginx $proxy_add_x_forwarded_for).
                hops = [hop.strip()[:64] for hop in xff.split(",") if hop.strip()]
                for hop in reversed(hops):
                    if hop not in self._trusted_proxies:
                        return hop
                if hops:
                    return hops[-1]
        return peer_ip

    def _allow_request(self, client_key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self._window
        with self._lock:
            if (
                client_key not in self._buckets
                and len(self._buckets) >= _MAX_RATE_LIMIT_TRACKED_KEYS
            ):
                # Evict oldest bucket cleanly to keep memory strictly bounded under IP-flooding
                oldest_key = next(iter(self._buckets))
                del self._buckets[oldest_key]
            q = self._buckets.setdefault(client_key, deque())
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self._limit:
                return False
            q.append(now)
            return True

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        path = str(scope.get("path", ""))
        if path in _RATE_LIMIT_EXEMPT_PATHS:
            await self.app(scope, receive, send)
            return
        req_id = normalize_request_id(_extract_header_value(scope, b"x-request-id"))
        if not self._allow_request(self._client_key(scope)):
            self._observability.record_rate_limited()
            await _send_json_error(
                send,
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                code="RATE_LIMIT_EXCEEDED",
                message="Rate limit exceeded; retry after cooldown window.",
                request_id=req_id,
                hsts_max_age_seconds=self._hsts_max_age_seconds,
            )
            return
        await self.app(scope, receive, send)
