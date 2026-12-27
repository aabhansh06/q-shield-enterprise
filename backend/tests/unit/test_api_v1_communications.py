"""OpenAPI registration, RBAC, and schema isolation unit tests for Communications API v1."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.routing import APIRoute
from pydantic import ValidationError

from app.api.v1.communications import router as comm_router
from app.api.v1.router import api_v1_router
from app.core.auth import AuthenticatedPrincipal, get_current_principal
from app.core.errors import AuthorizationError
from app.modules.communications import (
    AddParticipantRequest,
    CreateConversationRequest,
    EstablishSessionRequest,
    SendEncryptedMessageRequest,
)


def _route_for(method: str, path: str) -> APIRoute:
    full_path = f"/communications{path}" if not path.startswith("/communications") else path
    for route in comm_router.routes:
        if (
            isinstance(route, APIRoute)
            and route.path == full_path
            and route.methods is not None
            and method in route.methods
        ):
            return route
    raise AssertionError(f"Route {method} {full_path} not found")


def _principal(tenant_id: str, permissions: tuple[str, ...]) -> AuthenticatedPrincipal:
    return AuthenticatedPrincipal(
        subject="comm-operator",
        tenant_id=tenant_id,
        roles=("comm_operator",),
        permissions=permissions,
        issuer="https://idp.qshield.internal/",
        token_id=str(uuid4()),
        issued_at=datetime.now(UTC),
        expires_at=datetime.now(UTC),
    )


def test_communications_routes_registered_with_openapi_security() -> None:
    app = FastAPI()
    app.include_router(api_v1_router, prefix="/api/v1")
    paths = app.openapi()["paths"]

    expected = [
        ("/api/v1/communications/capabilities", "get"),
        ("/api/v1/communications/conversations", "post"),
        ("/api/v1/communications/conversations", "get"),
        ("/api/v1/communications/conversations/{conversation_id}", "get"),
        ("/api/v1/communications/conversations/{conversation_id}/archive", "post"),
        ("/api/v1/communications/conversations/{conversation_id}/participants", "get"),
        ("/api/v1/communications/conversations/{conversation_id}/participants", "post"),
        (
            "/api/v1/communications/conversations/{conversation_id}/participants/{target_actor_id}",
            "delete",
        ),
        ("/api/v1/communications/conversations/{conversation_id}/sessions", "post"),
        ("/api/v1/communications/conversations/{conversation_id}/sessions/rotate", "post"),
        (
            "/api/v1/communications/conversations/{conversation_id}/sessions/{session_id}/revoke",
            "post",
        ),
        ("/api/v1/communications/conversations/{conversation_id}/sessions", "get"),
        ("/api/v1/communications/conversations/{conversation_id}/key-events", "get"),
        ("/api/v1/communications/conversations/{conversation_id}/messages", "post"),
        ("/api/v1/communications/conversations/{conversation_id}/messages", "get"),
        ("/api/v1/communications/conversations/{conversation_id}/messages/{message_id}", "get"),
        (
            "/api/v1/communications/conversations/{conversation_id}/messages/{message_id}/acknowledge",
            "post",
        ),
    ]
    for path, method in expected:
        assert path in paths, f"Missing OpenAPI path {path}"
        assert paths[path][method].get("security"), f"Missing security on {method.upper()} {path}"


@pytest.mark.parametrize(
    ("method", "path", "required_perm"),
    [
        ("GET", "/capabilities", "comm:conversation:read"),
        ("POST", "/conversations", "comm:conversation:write"),
        ("GET", "/conversations", "comm:conversation:read"),
        ("GET", "/conversations/{conversation_id}", "comm:conversation:read"),
        ("POST", "/conversations/{conversation_id}/archive", "comm:conversation:write"),
        ("GET", "/conversations/{conversation_id}/participants", "comm:conversation:read"),
        ("POST", "/conversations/{conversation_id}/participants", "comm:participant:write"),
        (
            "DELETE",
            "/conversations/{conversation_id}/participants/{target_actor_id}",
            "comm:participant:write",
        ),
        ("POST", "/conversations/{conversation_id}/sessions", "comm:session:write"),
        ("POST", "/conversations/{conversation_id}/sessions/rotate", "comm:session:write"),
        (
            "POST",
            "/conversations/{conversation_id}/sessions/{session_id}/revoke",
            "comm:session:write",
        ),
        ("GET", "/conversations/{conversation_id}/sessions", "comm:conversation:read"),
        ("GET", "/conversations/{conversation_id}/key-events", "comm:conversation:read"),
        ("POST", "/conversations/{conversation_id}/messages", "comm:message:write"),
        ("GET", "/conversations/{conversation_id}/messages", "comm:message:read"),
        ("GET", "/conversations/{conversation_id}/messages/{message_id}", "comm:message:read"),
        (
            "POST",
            "/conversations/{conversation_id}/messages/{message_id}/acknowledge",
            "comm:message:write",
        ),
    ],
)
def test_communications_rbac_rejects_insufficient_permissions(
    method: str, path: str, required_perm: str
) -> None:
    route = _route_for(method, path)
    allowed = _principal("tenant-a", (required_perm,))
    denied = _principal("tenant-a", ("unrelated:scope",))
    matched = False
    for dep in route.dependant.dependencies:
        if dep.call is not None and any(
            sub.call is get_current_principal for sub in dep.dependencies
        ):
            matched = True
            assert dep.call(allowed) == allowed
            with pytest.raises(AuthorizationError):
                dep.call(denied)
    assert matched, f"Missing permission checker on {method} {path}"


def test_communications_request_schemas_forbid_tenant_or_sender_spoofing() -> None:
    with pytest.raises(ValidationError):
        CreateConversationRequest.model_validate({"title": "test", "tenant_id": "tenant-victim"})
    with pytest.raises(ValidationError):
        AddParticipantRequest.model_validate({"actor_id": "bob", "tenant_id": "tenant-victim"})
    with pytest.raises(ValidationError):
        EstablishSessionRequest.model_validate(
            {"protection_mode": "classical", "tenant_id": "tenant-victim"}
        )
    with pytest.raises(ValidationError):
        SendEncryptedMessageRequest.model_validate(
            {"body": "hello", "sender_actor_id": "spoofed-alice"}
        )
