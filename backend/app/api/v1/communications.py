"""Versioned REST API endpoints for the Enterprise Secure Communications Engine."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.orm import Session

from app.api.v1.audit import build_audit_service
from app.api.v1.schemas.communications import (
    CommKeyEventListResponse,
    CommMessageListResponse,
    CommSessionListResponse,
    ConversationListResponse,
    ParticipantListResponse,
)
from app.core.auth import AuthenticatedPrincipal, require_permissions
from app.core.config import Settings, get_settings
from app.core.logging import request_id_var
from app.db.session import get_db
from app.modules.administration import DatabaseTenantGovernancePort
from app.modules.communications import (
    AcknowledgeMessageRequest,
    AddParticipantRequest,
    CommMessageSummary,
    CommSessionSummary,
    CommunicationCryptoCapabilities,
    CommunicationsService,
    ConversationStatus,
    ConversationSummary,
    CreateConversationRequest,
    DomainSeparatedKeyEstablishmentProvider,
    EstablishSessionRequest,
    ParticipantSummary,
    RevokeSessionRequest,
    SendEncryptedMessageRequest,
)
from app.schemas.common import ErrorResponse

router = APIRouter(
    prefix="/communications",
    tags=["secure-communications"],
    responses={
        401: {"model": ErrorResponse, "description": "Authentication required or invalid."},
        403: {"model": ErrorResponse, "description": "Insufficient permissions or not a member."},
    },
)


def _get_comm_service(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> CommunicationsService:
    """Build CommunicationsService wired to configured master secret, probes, and AuditPort."""
    provider = DomainSeparatedKeyEstablishmentProvider(master_secret=settings.vault_kek_secret)
    return CommunicationsService(
        key_provider=provider,
        governance_port=DatabaseTenantGovernancePort(),
        audit_port=build_audit_service(db, request),
    )


def _resolve_request_id(explicit: str | None) -> str:
    if explicit is not None:
        return explicit
    ctx_req = request_id_var.get("-")
    return ctx_req if ctx_req != "-" else str(uuid4())


@router.get(
    "/capabilities",
    response_model=CommunicationCryptoCapabilities,
    summary="Report actual probed runtime X25519, AES-256-GCM, and ML-KEM-768 capabilities",
)
def get_communications_capabilities(
    _principal: AuthenticatedPrincipal = Depends(require_permissions("comm:conversation:read")),
    service: CommunicationsService = Depends(_get_comm_service),
) -> CommunicationCryptoCapabilities:
    return service.get_capabilities()


@router.post(
    "/conversations",
    response_model=ConversationSummary,
    status_code=status.HTTP_201_CREATED,
    summary="Create a tenant-isolated conversation with anti-downgrade PQC policy",
    responses={409: {"model": ErrorResponse, "description": "Duplicate request_id."}},
)
def create_conversation(
    payload: CreateConversationRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("comm:conversation:write")),
    db: Session = Depends(get_db),
    service: CommunicationsService = Depends(_get_comm_service),
) -> ConversationSummary:
    return service.create_conversation(
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        request=payload,
        session=db,
    )


@router.get(
    "/conversations",
    response_model=ConversationListResponse,
    summary="List conversations in the authenticated tenant where the caller is an active member",
)
def list_conversations(
    conv_status: Annotated[ConversationStatus | None, Query(alias="status")] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    principal: AuthenticatedPrincipal = Depends(require_permissions("comm:conversation:read")),
    db: Session = Depends(get_db),
    service: CommunicationsService = Depends(_get_comm_service),
) -> ConversationListResponse:
    items, total = service.list_conversations(
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        status=conv_status,
        limit=limit,
        offset=offset,
        session=db,
    )
    return ConversationListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get(
    "/conversations/{conversation_id}",
    response_model=ConversationSummary,
    summary="Retrieve conversation details and active cryptographic session posture",
    responses={404: {"model": ErrorResponse, "description": "Conversation not found for tenant."}},
)
def get_conversation(
    conversation_id: UUID,
    principal: AuthenticatedPrincipal = Depends(require_permissions("comm:conversation:read")),
    db: Session = Depends(get_db),
    service: CommunicationsService = Depends(_get_comm_service),
) -> ConversationSummary:
    return service.get_conversation(
        conversation_id=conversation_id,
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        session=db,
    )


@router.post(
    "/conversations/{conversation_id}/archive",
    response_model=ConversationSummary,
    summary="Archive a conversation (owner-only; closes active session and rejects new messages)",
    responses={
        404: {"model": ErrorResponse, "description": "Conversation not found."},
        409: {"model": ErrorResponse, "description": "Already archived."},
    },
)
def archive_conversation(
    conversation_id: UUID,
    principal: AuthenticatedPrincipal = Depends(require_permissions("comm:conversation:write")),
    db: Session = Depends(get_db),
    service: CommunicationsService = Depends(_get_comm_service),
) -> ConversationSummary:
    return service.archive_conversation(
        conversation_id=conversation_id,
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        request_id=_resolve_request_id(None),
        session=db,
    )


@router.get(
    "/conversations/{conversation_id}/participants",
    response_model=ParticipantListResponse,
    summary="List conversation participants (active members only)",
    responses={404: {"model": ErrorResponse, "description": "Conversation not found."}},
)
def list_participants(
    conversation_id: UUID,
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
    principal: AuthenticatedPrincipal = Depends(require_permissions("comm:conversation:read")),
    db: Session = Depends(get_db),
    service: CommunicationsService = Depends(_get_comm_service),
) -> ParticipantListResponse:
    items = service.list_participants(
        conversation_id=conversation_id,
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        limit=limit,
        offset=offset,
        session=db,
    )
    return ParticipantListResponse(items=items, limit=limit, offset=offset)


@router.post(
    "/conversations/{conversation_id}/participants",
    response_model=ParticipantSummary,
    status_code=status.HTTP_201_CREATED,
    summary="Add or reactivate a tenant participant in a conversation (owner-only)",
    responses={
        404: {"model": ErrorResponse, "description": "Conversation not found."},
        409: {"model": ErrorResponse, "description": "Participant conflict or archived."},
    },
)
def add_participant(
    conversation_id: UUID,
    payload: AddParticipantRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("comm:participant:write")),
    db: Session = Depends(get_db),
    service: CommunicationsService = Depends(_get_comm_service),
) -> ParticipantSummary:
    return service.add_participant(
        conversation_id=conversation_id,
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        request=payload,
        session=db,
    )


@router.delete(
    "/conversations/{conversation_id}/participants/{target_actor_id}",
    response_model=ParticipantSummary,
    summary="Remove an active participant from a conversation (owner-only)",
    responses={
        404: {"model": ErrorResponse, "description": "Conversation or participant not found."},
        409: {"model": ErrorResponse, "description": "Cannot remove sole remaining owner."},
    },
)
def remove_participant(
    conversation_id: UUID,
    target_actor_id: str,
    principal: AuthenticatedPrincipal = Depends(require_permissions("comm:participant:write")),
    db: Session = Depends(get_db),
    service: CommunicationsService = Depends(_get_comm_service),
) -> ParticipantSummary:
    return service.remove_participant(
        conversation_id=conversation_id,
        target_actor_id=target_actor_id,
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        request_id=_resolve_request_id(None),
        session=db,
    )


@router.post(
    "/conversations/{conversation_id}/sessions",
    response_model=CommSessionSummary,
    status_code=status.HTTP_201_CREATED,
    summary="Establish an encrypted cryptographic session (fails closed if PQC unavailable)",
    responses={
        404: {"model": ErrorResponse, "description": "Conversation not found."},
        409: {"model": ErrorResponse, "description": "Active session exists or conflict."},
        422: {"model": ErrorResponse, "description": "Policy downgrade or missing PQC provider."},
        502: {"model": ErrorResponse, "description": "Master KEK secret unconfigured."},
    },
)
def establish_session(
    conversation_id: UUID,
    payload: EstablishSessionRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("comm:session:write")),
    db: Session = Depends(get_db),
    service: CommunicationsService = Depends(_get_comm_service),
) -> CommSessionSummary:
    return service.establish_session(
        conversation_id=conversation_id,
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        request=payload,
        session=db,
    )


@router.post(
    "/conversations/{conversation_id}/sessions/rotate",
    response_model=CommSessionSummary,
    summary="Rotate the active conversation session key (no silent cryptographic downgrade)",
    responses={
        404: {"model": ErrorResponse, "description": "Conversation or active session not found."},
        409: {"model": ErrorResponse, "description": "Conflict or archived conversation."},
        422: {"model": ErrorResponse, "description": "Downgrade or missing PQC provider."},
    },
)
def rotate_session(
    conversation_id: UUID,
    payload: EstablishSessionRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("comm:session:write")),
    db: Session = Depends(get_db),
    service: CommunicationsService = Depends(_get_comm_service),
) -> CommSessionSummary:
    return service.rotate_session(
        conversation_id=conversation_id,
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        request=payload,
        session=db,
    )


@router.post(
    "/conversations/{conversation_id}/sessions/{session_id}/revoke",
    response_model=CommSessionSummary,
    summary="Revoke a cryptographic session key (blocks future encryption and decryption)",
    responses={
        404: {"model": ErrorResponse, "description": "Conversation or session not found."},
        409: {"model": ErrorResponse, "description": "Session already revoked."},
    },
)
def revoke_session(
    conversation_id: UUID,
    session_id: UUID,
    payload: RevokeSessionRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("comm:session:write")),
    db: Session = Depends(get_db),
    service: CommunicationsService = Depends(_get_comm_service),
) -> CommSessionSummary:
    return service.revoke_session(
        conversation_id=conversation_id,
        session_id=session_id,
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        request=payload,
        session=db,
    )


@router.get(
    "/conversations/{conversation_id}/sessions",
    response_model=CommSessionListResponse,
    summary="List cryptographic session epochs for a conversation",
)
def list_sessions(
    conversation_id: UUID,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    principal: AuthenticatedPrincipal = Depends(require_permissions("comm:conversation:read")),
    db: Session = Depends(get_db),
    service: CommunicationsService = Depends(_get_comm_service),
) -> CommSessionListResponse:
    items, total = service.list_sessions(
        conversation_id=conversation_id,
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        limit=limit,
        offset=offset,
        session=db,
    )
    return CommSessionListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get(
    "/conversations/{conversation_id}/key-events",
    response_model=CommKeyEventListResponse,
    summary="List immutable session key establishment, rotation, and revocation events",
)
def list_key_events(
    conversation_id: UUID,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    principal: AuthenticatedPrincipal = Depends(require_permissions("comm:conversation:read")),
    db: Session = Depends(get_db),
    service: CommunicationsService = Depends(_get_comm_service),
) -> CommKeyEventListResponse:
    items = service.list_key_events(
        conversation_id=conversation_id,
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        limit=limit,
        offset=offset,
        session=db,
    )
    return CommKeyEventListResponse(items=items, limit=limit, offset=offset)


@router.post(
    "/conversations/{conversation_id}/messages",
    response_model=CommMessageSummary,
    status_code=status.HTTP_201_CREATED,
    summary="Encrypt and submit an authenticated message under the active conversation session",
    responses={
        404: {"model": ErrorResponse, "description": "Conversation not found."},
        409: {"model": ErrorResponse, "description": "Replay, expired/revoked/missing session."},
        422: {"model": ErrorResponse, "description": "Payload size, secret, or policy violation."},
    },
)
def send_message(
    conversation_id: UUID,
    payload: SendEncryptedMessageRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("comm:message:write")),
    db: Session = Depends(get_db),
    service: CommunicationsService = Depends(_get_comm_service),
) -> CommMessageSummary:
    return service.send_message(
        conversation_id=conversation_id,
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        request=payload,
        session=db,
    )


@router.get(
    "/conversations/{conversation_id}/messages",
    response_model=CommMessageListResponse,
    summary="Retrieve and AEAD-verify decrypted messages for a conversation",
    responses={
        404: {"model": ErrorResponse, "description": "Conversation not found."},
        422: {"model": ErrorResponse, "description": "Ciphertext or AAD verification failure."},
    },
)
def list_messages(
    conversation_id: UUID,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    principal: AuthenticatedPrincipal = Depends(require_permissions("comm:message:read")),
    db: Session = Depends(get_db),
    service: CommunicationsService = Depends(_get_comm_service),
) -> CommMessageListResponse:
    items, total = service.list_messages(
        conversation_id=conversation_id,
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        limit=limit,
        offset=offset,
        session=db,
    )
    return CommMessageListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get(
    "/conversations/{conversation_id}/messages/{message_id}",
    response_model=CommMessageSummary,
    summary="Retrieve and verify a single encrypted message (fails closed on revoked session)",
    responses={
        404: {"model": ErrorResponse, "description": "Conversation or message not found."},
        409: {"model": ErrorResponse, "description": "Session key revoked."},
        422: {"model": ErrorResponse, "description": "AEAD tag verification failure."},
    },
)
def get_message(
    conversation_id: UUID,
    message_id: UUID,
    principal: AuthenticatedPrincipal = Depends(require_permissions("comm:message:read")),
    db: Session = Depends(get_db),
    service: CommunicationsService = Depends(_get_comm_service),
) -> CommMessageSummary:
    return service.get_message(
        conversation_id=conversation_id,
        message_id=message_id,
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        session=db,
    )


@router.post(
    "/conversations/{conversation_id}/messages/{message_id}/acknowledge",
    response_model=CommMessageSummary,
    summary="Record authenticated participant delivery acknowledgement for a message",
    responses={
        404: {"model": ErrorResponse, "description": "Conversation or message not found."},
        409: {"model": ErrorResponse, "description": "Session key revoked."},
    },
)
def acknowledge_message(
    conversation_id: UUID,
    message_id: UUID,
    payload: AcknowledgeMessageRequest | None = None,
    principal: AuthenticatedPrincipal = Depends(require_permissions("comm:message:write")),
    db: Session = Depends(get_db),
    service: CommunicationsService = Depends(_get_comm_service),
) -> CommMessageSummary:
    return service.acknowledge_message(
        conversation_id=conversation_id,
        message_id=message_id,
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        request=payload,
        session=db,
    )
