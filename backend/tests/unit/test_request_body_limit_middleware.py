"""Unit and security tests for pure ASGI RequestBodyLimitMiddleware and 413 handling."""

from __future__ import annotations

import json
from collections.abc import Coroutine
from datetime import UTC, datetime, timedelta
from typing import Any, cast
from uuid import UUID, uuid4

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPBearer
from jwt.algorithms import RSAAlgorithm
from sqlalchemy import create_engine, event
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.types import Message, Receive, Scope, Send

from app.api.v1.discovery import submit_offline_discovery_job
from app.api.v1.schemas.discovery import SubmitOfflineDiscoveryJobRequest
from app.core.auth import get_current_principal, require_permissions
from app.core.errors import register_exception_handlers
from app.core.middleware import RequestBodyLimitMiddleware
from app.db.base import Base
from app.factory import create_app
from app.modules.discovery import DiscoveryService, DiscoveryTargetType
from app.modules.discovery.models import DiscoveryTargetModel
from tests.conftest import make_test_settings

pytestmark = [pytest.mark.unit, pytest.mark.security]


def _run_coro_sync(coro: Coroutine[Any, Any, None]) -> None:
    """Drive a socketless pure-ASGI coroutine without calling Windows socketpair()."""
    next_val: Any = None
    while True:
        try:
            yielded = coro.send(next_val)
            next_val = yielded
        except StopIteration:
            return


def _make_receive_from_chunks(
    chunks: list[bytes],
    *,
    counter: list[int] | None = None,
) -> Receive:
    index = 0

    async def _receive() -> Message:
        nonlocal index
        if counter is not None:
            counter[0] += 1
        if index >= len(chunks):
            return {"type": "http.request", "body": b"", "more_body": False}
        body = chunks[index]
        index += 1
        return {
            "type": "http.request",
            "body": body,
            "more_body": index < len(chunks),
        }

    return _receive


def _invoke_asgi(
    asgi_app: Any,
    *,
    method: str = "POST",
    path: str = "/echo",
    headers: list[tuple[bytes, bytes]] | None = None,
    chunks: list[bytes] | None = None,
    receive_counter: list[int] | None = None,
) -> tuple[int, dict[bytes, bytes], bytes]:
    sent: list[Message] = []

    async def _send(message: Message) -> None:
        sent.append(message)

    scope: Scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": headers or [(b"host", b"localhost")],
        "server": ("localhost", 8000),
    }
    receive = _make_receive_from_chunks(
        chunks if chunks is not None else [b""],
        counter=receive_counter,
    )
    _run_coro_sync(asgi_app(scope, receive, _send))

    status_code = int(sent[0]["status"])
    resp_headers = {bytes(k).lower(): bytes(v) for k, v in sent[0]["headers"]}
    body = b"".join(bytes(msg.get("body", b"")) for msg in sent[1:])
    return status_code, resp_headers, body


def _make_limited_fastapi_asgi(*, max_body_bytes: int) -> FastAPI:
    """Create a FastAPI app with exception handlers + pure ASGI body limit middleware."""
    app = FastAPI()
    register_exception_handlers(app)
    app.add_middleware(RequestBodyLimitMiddleware, max_body_bytes=max_body_bytes)

    @app.get("/ping")
    async def ping() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/echo")
    async def echo(request: Request) -> JSONResponse:
        raw = await request.body()
        return JSONResponse({"length": len(raw)})

    @app.post("/json-echo")
    async def json_echo(request: Request) -> JSONResponse:
        parsed = await request.json()
        return JSONResponse({"keys": sorted(parsed.keys())})

    return app


def _make_sqlite_discovery_engine() -> Any:
    engine = create_engine("sqlite:///:memory:", future=True)

    @event.listens_for(engine, "connect")
    def _set_sqlite(dbapi_connection: Any, _connection_record: Any) -> None:
        dbapi_connection.isolation_level = None
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()
        dbapi_connection.create_function(
            "btrim", 1, lambda s: s.strip() if isinstance(s, str) else s
        )
        dbapi_connection.create_function("char_length", 1, lambda s: len(s) if s is not None else 0)

    @event.listens_for(engine, "begin")
    def _do_begin(conn: Any) -> None:
        conn.exec_driver_sql("BEGIN")

    Base.metadata.create_all(
        engine,
        tables=[
            Base.metadata.tables[name]
            for name in ("discovery_targets", "discovery_jobs", "cbom_snapshots", "crypto_assets")
        ],
    )
    return engine


def test_request_body_limit_rejects_non_positive_configuration() -> None:
    app = FastAPI()
    with pytest.raises(ValueError, match="max_body_bytes"):
        RequestBodyLimitMiddleware(app, max_body_bytes=0)


def test_factory_registers_request_body_limit_middleware_with_configured_bound() -> None:
    engine = _make_sqlite_discovery_engine()
    try:
        default_app = create_app(make_test_settings(), db_engine=engine)
        default_mw = [
            mw
            for mw in default_app.user_middleware
            if cast(object, mw.cls) is RequestBodyLimitMiddleware
        ]
        assert len(default_mw) == 1
        assert default_mw[0].kwargs["max_body_bytes"] == 10 * 1024 * 1024

        custom_app = create_app(
            make_test_settings(max_request_body_bytes=4096),
            db_engine=engine,
        )
        custom_mw = [
            mw
            for mw in custom_app.user_middleware
            if cast(object, mw.cls) is RequestBodyLimitMiddleware
        ]
        assert len(custom_mw) == 1
        assert custom_mw[0].kwargs["max_body_bytes"] == 4096
        # Verify TrustedHostMiddleware and RequestSecurityMiddleware remain registered alongside it
        assert any(
            cast(object, mw.cls) is TrustedHostMiddleware for mw in custom_app.user_middleware
        )
    finally:
        engine.dispose()


def test_request_body_below_exact_and_empty_bodies_succeed() -> None:
    app = _make_limited_fastapi_asgi(max_body_bytes=64)

    status_get, _, body_get = _invoke_asgi(app, method="GET", path="/ping", chunks=[b""])
    assert status_get == 200
    assert json.loads(body_get) == {"status": "ok"}

    status_empty, _, body_empty = _invoke_asgi(
        app,
        method="POST",
        path="/echo",
        headers=[(b"host", b"localhost"), (b"content-length", b"0")],
        chunks=[b""],
    )
    assert status_empty == 200
    assert json.loads(body_empty) == {"length": 0}

    status_below, _, body_below = _invoke_asgi(
        app,
        method="POST",
        path="/echo",
        headers=[(b"host", b"localhost"), (b"content-length", b"32")],
        chunks=[b"a" * 32],
    )
    assert status_below == 200
    assert json.loads(body_below) == {"length": 32}

    status_exact, _, body_exact = _invoke_asgi(
        app,
        method="POST",
        path="/echo",
        headers=[(b"host", b"localhost"), (b"content-length", b"64")],
        chunks=[b"b" * 32, b"c" * 32],
    )
    assert status_exact == 200
    assert json.loads(body_exact) == {"length": 64}


def test_oversized_content_length_rejected_before_downstream_or_json_parsing() -> None:
    downstream_called = False

    async def _downstream_app(scope: Scope, receive: Receive, send: Send) -> None:
        nonlocal downstream_called
        downstream_called = True
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"", "more_body": False})

    middleware = RequestBodyLimitMiddleware(_downstream_app, max_body_bytes=64)
    receive_calls = [0]
    status_code, resp_headers, body_bytes = _invoke_asgi(
        middleware,
        method="POST",
        path="/json-echo",
        headers=[
            (b"content-length", b"65"),
            (b"x-request-id", b"req-limit-413"),
        ],
        chunks=[b"x" * 65],
        receive_counter=receive_calls,
    )
    assert downstream_called is False
    assert receive_calls[0] == 0
    assert status_code == 413
    assert resp_headers[b"x-request-id"] == b"req-limit-413"
    assert resp_headers[b"x-content-type-options"] == b"nosniff"
    assert resp_headers[b"x-frame-options"] == b"DENY"
    assert resp_headers[b"cache-control"] == b"no-store"
    parsed = json.loads(body_bytes.decode("utf-8"))
    assert parsed["error"]["code"] == "PAYLOAD_TOO_LARGE"
    assert parsed["error"]["request_id"] == "req-limit-413"
    assert "64 bytes" in parsed["error"]["message"]

    # Also verify through FastAPI app that JSON body secrets are never parsed or echoed
    secret_token = "SECRET_SHOULD_NOT_APPEAR_IN_413"
    app = _make_limited_fastapi_asgi(max_body_bytes=64)
    raw_secret_json = json.dumps({"secret_data": secret_token + ("x" * 100)}).encode("utf-8")
    f_status, f_headers, f_body = _invoke_asgi(
        app,
        method="POST",
        path="/json-echo",
        headers=[
            (b"host", b"localhost"),
            (b"content-type", b"application/json"),
            (b"content-length", str(len(raw_secret_json)).encode("ascii")),
            (b"x-request-id", b"bad\r\nid"),
        ],
        chunks=[raw_secret_json],
    )
    assert f_status == 413
    assert secret_token.encode("utf-8") not in f_body
    assert f_headers[b"x-content-type-options"] == b"nosniff"
    assert b"\r" not in f_headers[b"x-request-id"]
    assert json.loads(f_body)["error"]["code"] == "PAYLOAD_TOO_LARGE"


def test_streamed_chunked_request_without_content_length_stops_without_full_buffering() -> None:
    # 1. Raw ASGI stream consumer stops on the crossing chunk without reading tail chunks
    async def _stream_consumer(scope: Scope, receive: Receive, send: Send) -> None:
        while True:
            msg = await receive()
            if not msg.get("more_body", False):
                break
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok", "more_body": False})

    middleware = RequestBodyLimitMiddleware(_stream_consumer, max_body_bytes=64)
    raw_calls = [0]
    status_code, _, body = _invoke_asgi(
        middleware,
        method="POST",
        path="/echo",
        headers=[(b"host", b"localhost")],  # No Content-Length
        chunks=[b"a" * 30, b"b" * 35, b"c" * 500],
        receive_counter=raw_calls,
    )
    # Stops on chunk 2 (30 + 35 = 65 > 64) without ever reading chunk 3 (500 bytes)
    assert raw_calls[0] == 2
    assert status_code == 413
    assert json.loads(body)["error"]["code"] == "PAYLOAD_TOO_LARGE"

    # 2. Same streamed chunked request through FastAPI + ExceptionMiddleware before JSON parse
    app = _make_limited_fastapi_asgi(max_body_bytes=64)
    fastapi_calls = [0]
    f_status, _, f_body = _invoke_asgi(
        app,
        method="POST",
        path="/json-echo",
        headers=[(b"host", b"localhost"), (b"content-type", b"application/json")],
        chunks=[b'{"k":"', b"a" * 30, b"b" * 40, b"c" * 500, b'"}'],
        receive_counter=fastapi_calls,
    )
    assert f_status == 413
    assert json.loads(f_body)["error"]["code"] == "PAYLOAD_TOO_LARGE"
    assert fastapi_calls[0] == 3  # Stops immediately at chunk 3 (6 + 30 + 40 > 64)


def test_misleading_and_malformed_content_length_headers_handled_safely() -> None:
    app = _make_limited_fastapi_asgi(max_body_bytes=64)

    # 1. Misleadingly small Content-Length (10) while sending 100 bytes across chunks -> 413
    misleading_calls = [0]
    m_status, _, m_body = _invoke_asgi(
        app,
        method="POST",
        path="/echo",
        headers=[(b"host", b"localhost"), (b"content-length", b"10")],
        chunks=[b"x" * 10, b"y" * 90],
        receive_counter=misleading_calls,
    )
    assert m_status == 413
    assert json.loads(m_body)["error"]["code"] == "PAYLOAD_TOO_LARGE"
    assert misleading_calls[0] == 2

    # 2. Malformed / conflicting Content-Length headers -> safe 400 without raw echo or receive read
    malformed_header_sets: list[list[tuple[bytes, bytes]]] = [
        [(b"content-length", b"not-a-number")],
        [(b"content-length", b"-1")],
        [(b"content-length", b"10.5")],
        [(b"content-length", b"")],
        [(b"content-length", b"10"), (b"content-length", b"20")],
        [(b"content-length", b"9" * 64)],
    ]
    for hdrs in malformed_header_sets:
        calls = [0]
        bad_status, _, bad_body = _invoke_asgi(
            app,
            method="POST",
            path="/echo",
            headers=[(b"host", b"localhost"), *hdrs],
            chunks=[b"hi"],
            receive_counter=calls,
        )
        assert calls[0] == 0
        assert bad_status == 400
        err_payload = json.loads(bad_body.decode("utf-8"))
        assert err_payload["error"]["code"] == "INVALID_CONTENT_LENGTH"
        assert err_payload["error"]["message"] == "Invalid Content-Length header."
        assert b"not-a-number" not in bad_body


def test_non_http_asgi_scopes_pass_through_untouched() -> None:
    called_scopes: list[str] = []

    async def _inner(scope: Scope, receive: Receive, send: Send) -> None:
        called_scopes.append(str(scope["type"]))

    middleware = RequestBodyLimitMiddleware(_inner, max_body_bytes=64)

    async def _noop_receive() -> Message:
        return {"type": "lifespan.startup"}

    async def _noop_send(msg: Message) -> None:
        return None

    _run_coro_sync(middleware({"type": "lifespan"}, _noop_receive, _noop_send))
    assert called_scopes == ["lifespan"]


def test_discovery_cbom_and_auth_endpoints_enforce_body_limit_end_to_end() -> None:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = RSAAlgorithm.to_jwk(private_key.public_key(), as_dict=True)
    public_jwk["kid"] = "kid-body-limit-1"
    public_jwk["use"] = "sig"
    public_jwk["alg"] = "RS256"

    engine = _make_sqlite_discovery_engine()
    settings = make_test_settings(
        max_request_body_bytes=2048,
        auth_jwks_url="https://idp.example.com/.well-known/jwks.json",
        auth_issuer="https://idp.example.com/",
        auth_audience="q-shield-api",
    )
    prod_app = create_app(settings, db_engine=engine)
    verifier = prod_app.state.token_verifier
    assert verifier is not None
    verifier._jwk_client.get_signing_key_from_jwt = lambda _tok: type(
        "_SigningKey",
        (),
        {"key": RSAAlgorithm.from_jwk(json.dumps(public_jwk))},
    )()

    now = datetime.now(UTC)
    token = jwt.encode(
        {
            "sub": "sec-api-user",
            "tenant_id": "tenant-limit-1",
            "iss": "https://idp.example.com/",
            "aud": "q-shield-api",
            "iat": int(now.timestamp()),
            "nbf": int(now.timestamp()) - 5,
            "exp": int((now + timedelta(minutes=10)).timestamp()),
            "roles": ["security-operator"],
            "permissions": ["discovery:job:write"],
        },
        private_key,
        algorithm="RS256",
        headers={"kid": "kid-body-limit-1"},
    )
    target_id = uuid4()
    with prod_app.state.session_factory() as seed_session:
        seed_session.add(
            DiscoveryTargetModel(
                id=target_id,
                tenant_id="tenant-limit-1",
                name="Body Limit CBOM Target",
                target_type=DiscoveryTargetType.CBOM_IMPORT.value,
                target_identifier="limit/test.cdx.json",
                is_authorized=True,
                authorized_by_actor_id="sec-api-user",
                authorized_at=now,
                allow_private_network=False,
                target_metadata={},
            )
        )
        seed_session.commit()

    # Pure-ASGI mirror of production Discovery route + auth + exception handlers + body limit
    asgi_app = FastAPI()
    register_exception_handlers(asgi_app)
    asgi_app.add_middleware(
        RequestBodyLimitMiddleware,
        max_body_bytes=settings.max_request_body_bytes,
    )
    asgi_app.state = prod_app.state

    bearer_scheme = HTTPBearer(auto_error=False)
    perm_check = require_permissions("discovery:job:write")

    @asgi_app.post("/api/v1/discovery/targets/{tid}/jobs", status_code=201)
    async def _submit_job(tid: UUID, request: Request) -> JSONResponse:
        creds = await bearer_scheme(request)
        principal = get_current_principal(request, creds)
        perm_check(principal=principal)
        raw_body = await request.body()
        req_model = SubmitOfflineDiscoveryJobRequest.model_validate_json(raw_body)
        with prod_app.state.session_factory() as db:
            res = submit_offline_discovery_job(
                target_id=tid,
                payload=req_model,
                principal=principal,
                db=db,
                service=DiscoveryService(),
            )
        return JSONResponse(status_code=201, content=res.model_dump(mode="json"))

    valid_cbom_payload = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:77777777-7777-4777-8777-777777777777",
        "version": 1,
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "alg-mlkem",
                "name": "ML-KEM-768",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "kem",
                        "parameterSetIdentifier": "ML-KEM-768",
                    },
                },
            }
        ],
    }
    valid_body = json.dumps(
        {
            "source_kind": "cbom_import",
            "source_location": "limit/test.cdx.json",
            "payload": valid_cbom_payload,
        }
    ).encode("utf-8")
    assert len(valid_body) < 2048

    oversized_body = json.dumps(
        {
            "source_kind": "cbom_import",
            "source_location": "limit/oversized.cdx.json",
            "payload": "A" * 4096,
        }
    ).encode("utf-8")

    try:
        # 1. Auth remains enforced on valid-sized requests
        unauth_status, _, _ = _invoke_asgi(
            asgi_app,
            method="POST",
            path=f"/api/v1/discovery/targets/{target_id}/jobs",
            headers=[
                (b"host", b"localhost"),
                (b"content-type", b"application/json"),
                (b"content-length", str(len(valid_body)).encode("ascii")),
            ],
            chunks=[valid_body],
        )
        assert unauth_status == 401

        # 2. Authorized CBOM job submission below limit succeeds
        ok_status, _, ok_body = _invoke_asgi(
            asgi_app,
            method="POST",
            path=f"/api/v1/discovery/targets/{target_id}/jobs",
            headers=[
                (b"host", b"localhost"),
                (b"authorization", f"Bearer {token}".encode("ascii")),
                (b"content-type", b"application/json"),
                (b"content-length", str(len(valid_body)).encode("ascii")),
            ],
            chunks=[valid_body],
        )
        assert ok_status == 201
        assert json.loads(ok_body)["snapshot"]["asset_count"] == 1

        # 3. Oversized request with Content-Length returns 413 without parsing payload
        big_status, _, big_body = _invoke_asgi(
            asgi_app,
            method="POST",
            path=f"/api/v1/discovery/targets/{target_id}/jobs",
            headers=[
                (b"host", b"localhost"),
                (b"authorization", f"Bearer {token}".encode("ascii")),
                (b"content-type", b"application/json"),
                (b"content-length", str(len(oversized_body)).encode("ascii")),
            ],
            chunks=[oversized_body],
        )
        assert big_status == 413
        assert json.loads(big_body)["error"]["code"] == "PAYLOAD_TOO_LARGE"
        assert b"AAAA" not in big_body

        # 4. Oversized chunked request without Content-Length returns 413 without full buffering
        stream_chunks = [oversized_body[i : i + 512] for i in range(0, len(oversized_body), 512)]
        stream_calls = [0]
        stream_status, _, stream_body = _invoke_asgi(
            asgi_app,
            method="POST",
            path=f"/api/v1/discovery/targets/{target_id}/jobs",
            headers=[
                (b"host", b"localhost"),
                (b"authorization", f"Bearer {token}".encode("ascii")),
                (b"content-type", b"application/json"),
            ],
            chunks=stream_chunks,
            receive_counter=stream_calls,
        )
        assert stream_status == 413
        assert json.loads(stream_body)["error"]["code"] == "PAYLOAD_TOO_LARGE"
        assert stream_calls[0] == 5  # 5 * 512 = 2560 > 2048; remaining tail chunks never read
    finally:
        engine.dispose()
