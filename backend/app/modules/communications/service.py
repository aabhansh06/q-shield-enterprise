"""Orchestration service for tenant-isolated PQC-ready Secure Communications."""

from __future__ import annotations

import logging
import os
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy.orm import Session

from app.core.errors import (
    AuthorizationError,
    ConflictError,
    NotFoundError,
    ValidationDomainError,
)
from app.core.logging import request_id_var
from app.core.sanitization import (
    derive_bounded_request_id,
    sanitize_evidence_metadata,
    validate_identifier,
    validate_tenant_id,
)
from app.domain.ports import TenantGovernancePort, TenantGovernanceSnapshot
from app.domain.types import (
    CorrelationContext,
    CryptographicMode,
    ModuleName,
    QuantumReadinessStatus,
)
from app.modules.audit.contracts import AuditEventInput, AuditPort
from app.modules.communications.contracts import (
    AcknowledgeMessageRequest,
    AddParticipantRequest,
    CommKeyEventSummary,
    CommKeyEventType,
    CommMessageSummary,
    CommPolicyRequirement,
    CommSessionStatus,
    CommSessionSummary,
    CommunicationCryptoCapabilities,
    CommunicationsPostureSummary,
    ConversationStatus,
    ConversationSummary,
    CreateConversationRequest,
    EstablishSessionRequest,
    KeyEstablishmentProvider,
    MessageDecryptionStatus,
    MessageDeliveryStatus,
    ParticipantRole,
    ParticipantStatus,
    ParticipantSummary,
    RevokeSessionRequest,
    SendEncryptedMessageRequest,
)
from app.modules.communications.crypto import (
    NONCE_PREFIX_BYTES,
    build_message_aad,
    decrypt_message_payload,
    encrypt_message_payload,
    negotiate_and_classify,
    probe_communication_capabilities,
)
from app.modules.communications.models import (
    CommunicationConversationModel,
    CommunicationKeyEventModel,
    CommunicationMessageModel,
    CommunicationParticipantModel,
    CommunicationSessionModel,
)
from app.modules.communications.repository import CommunicationsRepository
from app.modules.crypto_engine import CryptoEnginePort, CryptoEngineService

logger = logging.getLogger(__name__)


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _mode_rank(mode: CryptographicMode) -> int:
    if mode == CryptographicMode.POST_QUANTUM:
        return 3
    if mode == CryptographicMode.HYBRID:
        return 2
    if mode == CryptographicMode.CLASSICAL:
        return 1
    return 0


def _comm_policy_rank(req: CommPolicyRequirement) -> int:
    if req == CommPolicyRequirement.PQC_REQUIRED:
        return 3
    if req == CommPolicyRequirement.HYBRID_REQUIRED:
        return 2
    return 1


class CommunicationsService:
    """Tenant-isolated, crypto-agile enterprise secure communications orchestration."""

    def __init__(
        self,
        *,
        key_provider: KeyEstablishmentProvider,
        session: Session | None = None,
        crypto_engine: CryptoEnginePort | None = None,
        audit_port: AuditPort | None = None,
        governance_port: TenantGovernancePort | None = None,
    ) -> None:
        self._provider = key_provider
        self._session = session
        self._crypto_engine = crypto_engine if crypto_engine is not None else CryptoEngineService()
        self._audit_port = audit_port
        self._governance_port = governance_port

    def _require_governance(
        self, *, db: Session, tenant_id: str
    ) -> TenantGovernanceSnapshot | None:
        if self._governance_port is None:
            return None
        gov = self._governance_port.get_tenant_governance(tenant_id=tenant_id, session=db)
        if gov is not None and gov.tenant_status != "active":
            raise ConflictError(
                f"Communications operation rejected because tenant status is '{gov.tenant_status}'."
            )
        return gov

    def _require_session(self, session: Session | None) -> Session:
        resolved = session if session is not None else self._session
        if resolved is None:
            raise ValidationDomainError(
                "CommunicationsService requires an active SQLAlchemy Session."
            )
        return resolved

    def _resolve_req_id(self, explicit: str | None) -> str:
        raw_ctx = request_id_var.get("-")
        candidate = explicit or (raw_ctx if raw_ctx != "-" else str(uuid.uuid4()))
        return validate_identifier(candidate, field_name="request_id", max_length=64)

    def _emit_audit_event(
        self,
        *,
        action: str,
        resource_type: str,
        resource_id: str,
        outcome: str,
        tenant_id: str,
        actor_id: str | None,
        request_id: str,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        safe_meta = sanitize_evidence_metadata(
            dict(metadata or {}, tenant_id=tenant_id),
            field_label="communications.audit_metadata",
        )
        logger.info(
            action,
            extra={
                "extra_fields": {
                    "event": action,
                    "source_module": ModuleName.COMMUNICATIONS.value,
                    "tenant_id": tenant_id,
                    "actor_id": actor_id,
                    "resource_type": resource_type,
                    "resource_id": resource_id,
                    "outcome": outcome,
                    "request_id": request_id,
                    **safe_meta,
                }
            },
        )
        if self._audit_port is not None:
            self._audit_port.record_event(
                AuditEventInput(
                    source_module=ModuleName.COMMUNICATIONS,
                    action=action,
                    resource_type=resource_type,
                    resource_id=resource_id[:128],
                    outcome=outcome,
                    metadata=safe_meta,
                ),
                context=CorrelationContext(request_id=request_id, actor_id=actor_id),
            )

    def get_capabilities(self) -> CommunicationCryptoCapabilities:
        """Probe runtime X25519, HKDF, AES-256-GCM, and ML-KEM-768 support."""
        return self._provider.get_capabilities()

    # ------------------------------------------------------------------
    # Authorization & Retention Guards
    # ------------------------------------------------------------------

    def _require_conversation_and_membership(
        self,
        *,
        repo: CommunicationsRepository,
        tenant_id: str,
        conversation_id: UUID,
        actor_id: str,
        for_update: bool = False,
        require_owner: bool = False,
        require_writer: bool = False,
        allow_archived: bool = True,
    ) -> tuple[CommunicationConversationModel, CommunicationParticipantModel]:
        conv = repo.get_conversation_by_id(
            conversation_id=conversation_id, tenant_id=tenant_id, for_update=for_update
        )
        if conv is None:
            # Uniform 404 hides cross-tenant existence.
            raise NotFoundError(f"Conversation '{conversation_id}' was not found.")
        if conv.retention_expires_at is not None and _ensure_utc(
            conv.retention_expires_at
        ) <= datetime.now(UTC):
            raise NotFoundError(f"Conversation '{conversation_id}' has passed retention expiry.")

        part = repo.get_participant(tenant_id=tenant_id, conversation_id=conv.id, actor_id=actor_id)
        if part is None or part.status != ParticipantStatus.ACTIVE.value:
            raise AuthorizationError("Caller is not an active participant of this conversation.")
        if require_owner and part.role != ParticipantRole.OWNER.value:
            raise AuthorizationError("Conversation owner role is required for this operation.")
        if require_writer and part.role == ParticipantRole.VIEWER.value:
            raise AuthorizationError("Viewer participants cannot send messages or rotate sessions.")
        if not allow_archived and conv.status != ConversationStatus.ACTIVE.value:
            raise ConflictError("Conversation is archived and no longer accepts modifications.")
        return conv, part

    # ------------------------------------------------------------------
    # Conversations & Participants
    # ------------------------------------------------------------------

    def create_conversation(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        request: CreateConversationRequest,
        session: Session | None = None,
    ) -> ConversationSummary:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        req_id = self._resolve_req_id(request.request_id)
        repo = CommunicationsRepository(db)

        if (
            request.request_id is not None
            and repo.get_conversation_by_request_id(tenant_id=scoped_tenant, request_id=req_id)
            is not None
        ):
            raise ConflictError(f"Conversation creation with request_id '{req_id}' already exists.")

        gov = self._require_governance(db=db, tenant_id=scoped_tenant)
        effective_policy = request.policy_requirement
        if gov is not None:
            active_count = repo.count_active_conversations_for_tenant(tenant_id=scoped_tenant)
            if active_count >= gov.max_active_conversations:
                raise ConflictError(
                    "Tenant active conversation quota reached; archive existing threads first."
                )
            if gov.communications_policy_requirement is not None:
                gov_req = CommPolicyRequirement(gov.communications_policy_requirement)
                if _comm_policy_rank(gov_req) > _comm_policy_rank(effective_policy):
                    effective_policy = gov_req

        now = datetime.now(UTC)
        ret_exp = (
            now + timedelta(days=request.retention_days)
            if request.retention_days is not None
            else None
        )
        conv = CommunicationConversationModel(
            id=uuid.uuid4(),
            tenant_id=scoped_tenant,
            title=request.title,
            status=ConversationStatus.ACTIVE.value,
            policy_requirement=effective_policy.value,
            retention_days=request.retention_days,
            retention_expires_at=ret_exp,
            request_id=req_id,
            created_by_actor_id=clean_actor,
        )
        try:
            repo.create_conversation(conv)
            repo.add_participant(
                CommunicationParticipantModel(
                    id=uuid.uuid4(),
                    tenant_id=scoped_tenant,
                    conversation_id=conv.id,
                    actor_id=clean_actor,
                    role=ParticipantRole.OWNER.value,
                    status=ParticipantStatus.ACTIVE.value,
                    added_by_actor_id=clean_actor,
                )
            )
            extra_count = 0
            for member_id in request.initial_participant_actor_ids:
                if member_id == clean_actor:
                    continue
                repo.add_participant(
                    CommunicationParticipantModel(
                        id=uuid.uuid4(),
                        tenant_id=scoped_tenant,
                        conversation_id=conv.id,
                        actor_id=member_id,
                        role=ParticipantRole.MEMBER.value,
                        status=ParticipantStatus.ACTIVE.value,
                        added_by_actor_id=clean_actor,
                    )
                )
                extra_count += 1

            self._emit_audit_event(
                action="comm_conversation_created",
                resource_type="communication_conversation",
                resource_id=str(conv.id),
                outcome="success",
                tenant_id=scoped_tenant,
                actor_id=clean_actor,
                request_id=req_id,
                metadata={
                    "policy_requirement": conv.policy_requirement,
                    "participant_count": 1 + extra_count,
                },
            )
            db.commit()
            db.refresh(conv)
        except Exception:
            db.rollback()
            raise

        return self._to_conversation_summary(
            conv, participant_count=1 + extra_count, active_session=None
        )

    def list_conversations(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        status: ConversationStatus | None = None,
        limit: int = 50,
        offset: int = 0,
        session: Session | None = None,
    ) -> tuple[list[ConversationSummary], int]:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        repo = CommunicationsRepository(db)

        rows = repo.list_conversations_for_actor(
            tenant_id=scoped_tenant,
            actor_id=clean_actor,
            status=status,
            limit=limit,
            offset=offset,
        )
        total = repo.count_conversations_for_actor(
            tenant_id=scoped_tenant, actor_id=clean_actor, status=status
        )
        conv_ids = [c.id for c in rows]
        part_counts = repo.count_active_participants_map(
            tenant_id=scoped_tenant, conversation_ids=conv_ids
        )
        sess_map = repo.get_active_sessions_map(tenant_id=scoped_tenant, conversation_ids=conv_ids)
        return [
            self._to_conversation_summary(
                c,
                participant_count=part_counts.get(c.id, 0),
                active_session=sess_map.get(c.id),
            )
            for c in rows
        ], total

    def get_conversation(
        self,
        *,
        conversation_id: UUID,
        tenant_id: str,
        actor_id: str,
        session: Session | None = None,
    ) -> ConversationSummary:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        repo = CommunicationsRepository(db)

        conv, _ = self._require_conversation_and_membership(
            repo=repo,
            tenant_id=scoped_tenant,
            conversation_id=conversation_id,
            actor_id=clean_actor,
        )
        counts = repo.count_active_participants_map(
            tenant_id=scoped_tenant, conversation_ids=[conv.id]
        )
        active_sess = repo.get_active_session(tenant_id=scoped_tenant, conversation_id=conv.id)
        return self._to_conversation_summary(
            conv, participant_count=counts.get(conv.id, 0), active_session=active_sess
        )

    def archive_conversation(
        self,
        *,
        conversation_id: UUID,
        tenant_id: str,
        actor_id: str,
        request_id: str | None = None,
        session: Session | None = None,
    ) -> ConversationSummary:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        req_id = self._resolve_req_id(request_id)
        repo = CommunicationsRepository(db)

        conv, _ = self._require_conversation_and_membership(
            repo=repo,
            tenant_id=scoped_tenant,
            conversation_id=conversation_id,
            actor_id=clean_actor,
            for_update=True,
            require_owner=True,
            allow_archived=False,
        )
        now = datetime.now(UTC)
        try:
            conv.status = ConversationStatus.ARCHIVED.value
            conv.archived_at = now
            active_sess = repo.get_active_session(
                tenant_id=scoped_tenant, conversation_id=conv.id, for_update=True
            )
            if active_sess is not None:
                active_sess.is_active = False
                active_sess.status = CommSessionStatus.ROTATED.value
                repo.create_key_event(
                    CommunicationKeyEventModel(
                        id=uuid.uuid4(),
                        tenant_id=scoped_tenant,
                        conversation_id=conv.id,
                        session_id=active_sess.id,
                        event_type=CommKeyEventType.EXPIRED.value,
                        protection_mode=active_sess.protection_mode,
                        key_exchange_algorithm=active_sess.key_exchange_algorithm,
                        aead_algorithm=active_sess.aead_algorithm,
                        kdf_algorithm=active_sess.kdf_algorithm,
                        provider_name=active_sess.provider_name,
                        provider_version=active_sess.provider_version,
                        actor_id=clean_actor,
                        request_id=derive_bounded_request_id(req_id, suffix="-arch"),
                        evidence_metadata={"reason": "conversation_archived"},
                    )
                )
            self._emit_audit_event(
                action="comm_conversation_archived",
                resource_type="communication_conversation",
                resource_id=str(conv.id),
                outcome="success",
                tenant_id=scoped_tenant,
                actor_id=clean_actor,
                request_id=req_id,
            )
            db.commit()
            db.refresh(conv)
        except Exception:
            db.rollback()
            raise

        counts = repo.count_active_participants_map(
            tenant_id=scoped_tenant, conversation_ids=[conv.id]
        )
        return self._to_conversation_summary(
            conv, participant_count=counts.get(conv.id, 0), active_session=None
        )

    def add_participant(
        self,
        *,
        conversation_id: UUID,
        tenant_id: str,
        actor_id: str,
        request: AddParticipantRequest,
        session: Session | None = None,
    ) -> ParticipantSummary:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_caller = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        req_id = self._resolve_req_id(request.request_id)
        repo = CommunicationsRepository(db)

        conv, _ = self._require_conversation_and_membership(
            repo=repo,
            tenant_id=scoped_tenant,
            conversation_id=conversation_id,
            actor_id=clean_caller,
            for_update=True,
            require_owner=True,
            allow_archived=False,
        )
        existing = repo.get_participant(
            tenant_id=scoped_tenant,
            conversation_id=conv.id,
            actor_id=request.actor_id,
            for_update=True,
        )
        try:
            if existing is None:
                row = CommunicationParticipantModel(
                    id=uuid.uuid4(),
                    tenant_id=scoped_tenant,
                    conversation_id=conv.id,
                    actor_id=request.actor_id,
                    role=request.role.value,
                    status=ParticipantStatus.ACTIVE.value,
                    added_by_actor_id=clean_caller,
                )
                repo.add_participant(row)
            else:
                if (
                    existing.status == ParticipantStatus.ACTIVE.value
                    and existing.role == request.role.value
                ):
                    raise ConflictError(
                        f"Participant '{request.actor_id}' is already active with role "
                        f"'{request.role.value}'."
                    )
                existing.status = ParticipantStatus.ACTIVE.value
                existing.role = request.role.value
                existing.removed_at = None
                existing.removed_by_actor_id = None
                existing.added_by_actor_id = clean_caller
                row = existing
                db.flush()

            self._emit_audit_event(
                action="comm_participant_added",
                resource_type="communication_participant",
                resource_id=str(row.id),
                outcome="success",
                tenant_id=scoped_tenant,
                actor_id=clean_caller,
                request_id=req_id,
                metadata={
                    "conversation_id": str(conv.id),
                    "target_actor_id": row.actor_id,
                    "role": row.role,
                },
            )
            db.commit()
            db.refresh(row)
        except Exception:
            db.rollback()
            raise

        return self._to_participant_summary(row)

    def remove_participant(
        self,
        *,
        conversation_id: UUID,
        target_actor_id: str,
        tenant_id: str,
        actor_id: str,
        request_id: str | None = None,
        session: Session | None = None,
    ) -> ParticipantSummary:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_caller = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        clean_target = validate_identifier(target_actor_id, field_name="actor_id", max_length=128)
        req_id = self._resolve_req_id(request_id)
        repo = CommunicationsRepository(db)

        conv, _ = self._require_conversation_and_membership(
            repo=repo,
            tenant_id=scoped_tenant,
            conversation_id=conversation_id,
            actor_id=clean_caller,
            for_update=True,
            require_owner=True,
            allow_archived=False,
        )
        target = repo.get_participant(
            tenant_id=scoped_tenant,
            conversation_id=conv.id,
            actor_id=clean_target,
            for_update=True,
        )
        if target is None or target.status != ParticipantStatus.ACTIVE.value:
            raise NotFoundError(f"Active participant '{clean_target}' was not found.")

        if target.role == ParticipantRole.OWNER.value:
            all_parts = repo.list_participants(
                tenant_id=scoped_tenant, conversation_id=conv.id, limit=200, offset=0
            )
            active_owners = [
                p
                for p in all_parts
                if p.status == ParticipantStatus.ACTIVE.value
                and p.role == ParticipantRole.OWNER.value
            ]
            if len(active_owners) <= 1:
                raise ConflictError("Cannot remove the sole remaining owner of a conversation.")

        now = datetime.now(UTC)
        try:
            target.status = ParticipantStatus.REMOVED.value
            target.removed_at = now
            target.removed_by_actor_id = clean_caller
            self._emit_audit_event(
                action="comm_participant_removed",
                resource_type="communication_participant",
                resource_id=str(target.id),
                outcome="success",
                tenant_id=scoped_tenant,
                actor_id=clean_caller,
                request_id=req_id,
                metadata={"conversation_id": str(conv.id), "target_actor_id": target.actor_id},
            )
            db.commit()
            db.refresh(target)
        except Exception:
            db.rollback()
            raise

        return self._to_participant_summary(target)

    def list_participants(
        self,
        *,
        conversation_id: UUID,
        tenant_id: str,
        actor_id: str,
        limit: int = 100,
        offset: int = 0,
        session: Session | None = None,
    ) -> list[ParticipantSummary]:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        repo = CommunicationsRepository(db)

        conv, _ = self._require_conversation_and_membership(
            repo=repo,
            tenant_id=scoped_tenant,
            conversation_id=conversation_id,
            actor_id=clean_actor,
        )
        rows = repo.list_participants(
            tenant_id=scoped_tenant, conversation_id=conv.id, limit=limit, offset=offset
        )
        return [self._to_participant_summary(r) for r in rows]

    # ------------------------------------------------------------------
    # Cryptographic Sessions, Rekeying & Revocation
    # ------------------------------------------------------------------

    def establish_session(
        self,
        *,
        conversation_id: UUID,
        tenant_id: str,
        actor_id: str,
        request: EstablishSessionRequest,
        session: Session | None = None,
    ) -> CommSessionSummary:
        """Establish an initial cryptographic session (fails closed if policy/PQC unmet)."""
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        req_id = self._resolve_req_id(request.request_id)
        repo = CommunicationsRepository(db)

        if (
            request.request_id is not None
            and repo.get_session_by_request_id(tenant_id=scoped_tenant, request_id=req_id)
            is not None
        ):
            raise ConflictError(f"Session establishment with request_id '{req_id}' already exists.")

        conv, _ = self._require_conversation_and_membership(
            repo=repo,
            tenant_id=scoped_tenant,
            conversation_id=conversation_id,
            actor_id=clean_actor,
            for_update=True,
            require_writer=True,
            allow_archived=False,
        )

        now = datetime.now(UTC)
        current_active = repo.get_active_session(
            tenant_id=scoped_tenant, conversation_id=conv.id, for_update=True
        )
        if current_active is not None:
            if _ensure_utc(current_active.expires_at) > now:
                raise ConflictError(
                    "Conversation already has an active cryptographic session; rotate instead."
                )
            # Expire stale active session atomically before issuing replacement epoch.
            current_active.is_active = False
            current_active.status = CommSessionStatus.EXPIRED.value
            db.flush()
            repo.create_key_event(
                CommunicationKeyEventModel(
                    id=uuid.uuid4(),
                    tenant_id=scoped_tenant,
                    conversation_id=conv.id,
                    session_id=current_active.id,
                    event_type=CommKeyEventType.EXPIRED.value,
                    protection_mode=current_active.protection_mode,
                    key_exchange_algorithm=current_active.key_exchange_algorithm,
                    aead_algorithm=current_active.aead_algorithm,
                    kdf_algorithm=current_active.kdf_algorithm,
                    provider_name=current_active.provider_name,
                    provider_version=current_active.provider_version,
                    actor_id=clean_actor,
                    request_id=derive_bounded_request_id(req_id, suffix="-exp"),
                    evidence_metadata={"key_epoch": current_active.key_epoch},
                )
            )

        policy_req = CommPolicyRequirement(conv.policy_requirement)
        gov = self._require_governance(db=db, tenant_id=scoped_tenant)
        if gov is not None:
            if gov.communications_policy_requirement is not None:
                gov_req = CommPolicyRequirement(gov.communications_policy_requirement)
                if _comm_policy_rank(gov_req) > _comm_policy_rank(policy_req):
                    policy_req = gov_req
            if (
                gov.communications_max_epoch_ttl_seconds is not None
                and request.ttl_seconds > gov.communications_max_epoch_ttl_seconds
            ):
                raise ValidationDomainError(
                    f"ttl_seconds ({request.ttl_seconds}) exceeds enterprise policy maximum "
                    f"({gov.communications_max_epoch_ttl_seconds} seconds)."
                )
        next_epoch = repo.get_latest_session_epoch(tenant_id=scoped_tenant, conversation_id=conv.id)
        next_epoch += 1
        session_id = uuid.uuid4()
        established = self._provider.establish_session_key(
            tenant_id=scoped_tenant,
            conversation_id=conv.id,
            session_id=session_id,
            key_epoch=next_epoch,
            policy_requirement=policy_req,
            requested_mode=request.protection_mode,
            requested_kex=request.key_exchange_algorithm,
        )

        new_sess = CommunicationSessionModel(
            id=session_id,
            tenant_id=scoped_tenant,
            conversation_id=conv.id,
            key_epoch=next_epoch,
            is_active=True,
            status=CommSessionStatus.ACTIVE.value,
            protection_mode=established.protection_mode.value,
            quantum_readiness=established.quantum_readiness.value,
            policy_requirement=policy_req.value,
            key_exchange_algorithm=established.key_exchange_algorithm,
            aead_algorithm=established.aead_algorithm,
            kdf_algorithm=established.kdf_algorithm,
            provider_name=established.provider_name,
            provider_version=established.provider_version,
            initiator_public_key_b64=established.initiator_public_key_b64,
            responder_public_key_b64=established.responder_public_key_b64,
            kem_ciphertext_b64=established.kem_ciphertext_b64,
            public_key_fingerprint_sha256=established.public_key_fingerprint_sha256,
            kdf_salt_b64=established.kdf_salt_b64,
            wrapped_session_key_b64=established.wrapped_session_key_b64,
            nonce_prefix=os.urandom(NONCE_PREFIX_BYTES),
            next_sequence_number=1,
            expires_at=now + timedelta(seconds=request.ttl_seconds),
            request_id=req_id,
            created_by_actor_id=clean_actor,
        )
        try:
            repo.create_session(new_sess)
            repo.create_key_event(
                CommunicationKeyEventModel(
                    id=uuid.uuid4(),
                    tenant_id=scoped_tenant,
                    conversation_id=conv.id,
                    session_id=new_sess.id,
                    event_type=CommKeyEventType.ESTABLISHED.value,
                    protection_mode=new_sess.protection_mode,
                    key_exchange_algorithm=new_sess.key_exchange_algorithm,
                    aead_algorithm=new_sess.aead_algorithm,
                    kdf_algorithm=new_sess.kdf_algorithm,
                    provider_name=new_sess.provider_name,
                    provider_version=new_sess.provider_version,
                    actor_id=clean_actor,
                    request_id=derive_bounded_request_id(req_id, suffix="-est"),
                    evidence_metadata={
                        "key_epoch": new_sess.key_epoch,
                        "quantum_readiness": new_sess.quantum_readiness,
                    },
                )
            )
            self._emit_audit_event(
                action="comm_session_established",
                resource_type="communication_session",
                resource_id=str(new_sess.id),
                outcome="success",
                tenant_id=scoped_tenant,
                actor_id=clean_actor,
                request_id=req_id,
                metadata={
                    "conversation_id": str(conv.id),
                    "key_epoch": new_sess.key_epoch,
                    "protection_mode": new_sess.protection_mode,
                    "quantum_readiness": new_sess.quantum_readiness,
                    "key_exchange_algorithm": new_sess.key_exchange_algorithm,
                },
            )
            db.commit()
            db.refresh(new_sess)
        except Exception:
            db.rollback()
            raise

        return self._to_session_summary(new_sess)

    def rotate_session(
        self,
        *,
        conversation_id: UUID,
        tenant_id: str,
        actor_id: str,
        request: EstablishSessionRequest,
        session: Session | None = None,
    ) -> CommSessionSummary:
        """Rotate the active conversation key epoch without allowing cryptographic downgrade."""
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        req_id = self._resolve_req_id(request.request_id)
        repo = CommunicationsRepository(db)

        if (
            request.request_id is not None
            and repo.get_session_by_request_id(tenant_id=scoped_tenant, request_id=req_id)
            is not None
        ):
            raise ConflictError(f"Session rotation with request_id '{req_id}' already exists.")

        conv, _ = self._require_conversation_and_membership(
            repo=repo,
            tenant_id=scoped_tenant,
            conversation_id=conversation_id,
            actor_id=clean_actor,
            for_update=True,
            require_writer=True,
            allow_archived=False,
        )

        current = repo.get_active_session(
            tenant_id=scoped_tenant, conversation_id=conv.id, for_update=True
        )
        if current is None:
            raise NotFoundError(
                "No active cryptographic session exists to rotate; establish a session first."
            )

        current_mode = CryptographicMode(current.protection_mode)
        if _mode_rank(request.protection_mode) < _mode_rank(current_mode):
            raise ValidationDomainError(
                f"Silent cryptographic downgrade from '{current_mode.value}' to "
                f"'{request.protection_mode.value}' is forbidden during session rotation."
            )

        policy_req = CommPolicyRequirement(conv.policy_requirement)
        gov = self._require_governance(db=db, tenant_id=scoped_tenant)
        if gov is not None:
            if gov.communications_policy_requirement is not None:
                gov_req = CommPolicyRequirement(gov.communications_policy_requirement)
                if _comm_policy_rank(gov_req) > _comm_policy_rank(policy_req):
                    policy_req = gov_req
            if (
                gov.communications_max_epoch_ttl_seconds is not None
                and request.ttl_seconds > gov.communications_max_epoch_ttl_seconds
            ):
                raise ValidationDomainError(
                    f"ttl_seconds ({request.ttl_seconds}) exceeds enterprise policy maximum "
                    f"({gov.communications_max_epoch_ttl_seconds} seconds)."
                )
        next_epoch = repo.get_latest_session_epoch(tenant_id=scoped_tenant, conversation_id=conv.id)
        next_epoch += 1
        new_session_id = uuid.uuid4()
        established = self._provider.establish_session_key(
            tenant_id=scoped_tenant,
            conversation_id=conv.id,
            session_id=new_session_id,
            key_epoch=next_epoch,
            policy_requirement=policy_req,
            requested_mode=request.protection_mode,
            requested_kex=request.key_exchange_algorithm,
        )

        now = datetime.now(UTC)
        new_sess = CommunicationSessionModel(
            id=new_session_id,
            tenant_id=scoped_tenant,
            conversation_id=conv.id,
            key_epoch=next_epoch,
            is_active=True,
            status=CommSessionStatus.ACTIVE.value,
            protection_mode=established.protection_mode.value,
            quantum_readiness=established.quantum_readiness.value,
            policy_requirement=policy_req.value,
            key_exchange_algorithm=established.key_exchange_algorithm,
            aead_algorithm=established.aead_algorithm,
            kdf_algorithm=established.kdf_algorithm,
            provider_name=established.provider_name,
            provider_version=established.provider_version,
            initiator_public_key_b64=established.initiator_public_key_b64,
            responder_public_key_b64=established.responder_public_key_b64,
            kem_ciphertext_b64=established.kem_ciphertext_b64,
            public_key_fingerprint_sha256=established.public_key_fingerprint_sha256,
            kdf_salt_b64=established.kdf_salt_b64,
            wrapped_session_key_b64=established.wrapped_session_key_b64,
            nonce_prefix=os.urandom(NONCE_PREFIX_BYTES),
            next_sequence_number=1,
            expires_at=now + timedelta(seconds=request.ttl_seconds),
            request_id=req_id,
            created_by_actor_id=clean_actor,
        )
        try:
            current.is_active = False
            current.status = (
                CommSessionStatus.EXPIRED.value
                if _ensure_utc(current.expires_at) <= now
                else CommSessionStatus.ROTATED.value
            )
            db.flush()

            repo.create_session(new_sess)
            repo.create_key_event(
                CommunicationKeyEventModel(
                    id=uuid.uuid4(),
                    tenant_id=scoped_tenant,
                    conversation_id=conv.id,
                    session_id=new_sess.id,
                    from_session_id=current.id,
                    event_type=CommKeyEventType.ROTATED.value,
                    protection_mode=new_sess.protection_mode,
                    key_exchange_algorithm=new_sess.key_exchange_algorithm,
                    aead_algorithm=new_sess.aead_algorithm,
                    kdf_algorithm=new_sess.kdf_algorithm,
                    provider_name=new_sess.provider_name,
                    provider_version=new_sess.provider_version,
                    actor_id=clean_actor,
                    request_id=derive_bounded_request_id(req_id, suffix="-rot"),
                    evidence_metadata={
                        "from_epoch": current.key_epoch,
                        "to_epoch": new_sess.key_epoch,
                        "quantum_readiness": new_sess.quantum_readiness,
                    },
                )
            )
            self._emit_audit_event(
                action="comm_session_rotated",
                resource_type="communication_session",
                resource_id=str(new_sess.id),
                outcome="success",
                tenant_id=scoped_tenant,
                actor_id=clean_actor,
                request_id=req_id,
                metadata={
                    "conversation_id": str(conv.id),
                    "from_epoch": current.key_epoch,
                    "to_epoch": new_sess.key_epoch,
                    "protection_mode": new_sess.protection_mode,
                    "key_exchange_algorithm": new_sess.key_exchange_algorithm,
                },
            )
            db.commit()
            db.refresh(new_sess)
        except Exception:
            db.rollback()
            raise

        return self._to_session_summary(new_sess)

    def revoke_session(
        self,
        *,
        conversation_id: UUID,
        session_id: UUID,
        tenant_id: str,
        actor_id: str,
        request: RevokeSessionRequest,
        session: Session | None = None,
    ) -> CommSessionSummary:
        """Revoke a session key, blocking all further encryption and message decryption."""
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        req_id = self._resolve_req_id(request.request_id)
        repo = CommunicationsRepository(db)

        conv, _ = self._require_conversation_and_membership(
            repo=repo,
            tenant_id=scoped_tenant,
            conversation_id=conversation_id,
            actor_id=clean_actor,
            for_update=True,
            require_owner=True,
        )
        sess = repo.get_session_by_id(
            tenant_id=scoped_tenant, session_id=session_id, for_update=True
        )
        if sess is None or sess.conversation_id != conv.id:
            raise NotFoundError(f"Session '{session_id}' was not found in conversation.")
        if sess.status == CommSessionStatus.REVOKED.value:
            raise ConflictError("Session has already been revoked.")

        now = datetime.now(UTC)
        try:
            sess.is_active = False
            sess.status = CommSessionStatus.REVOKED.value
            sess.revoked_at = now
            sess.revocation_reason = request.reason

            repo.create_key_event(
                CommunicationKeyEventModel(
                    id=uuid.uuid4(),
                    tenant_id=scoped_tenant,
                    conversation_id=conv.id,
                    session_id=sess.id,
                    event_type=CommKeyEventType.REVOKED.value,
                    protection_mode=sess.protection_mode,
                    key_exchange_algorithm=sess.key_exchange_algorithm,
                    aead_algorithm=sess.aead_algorithm,
                    kdf_algorithm=sess.kdf_algorithm,
                    provider_name=sess.provider_name,
                    provider_version=sess.provider_version,
                    actor_id=clean_actor,
                    request_id=derive_bounded_request_id(req_id, suffix="-rev"),
                    evidence_metadata={"key_epoch": sess.key_epoch, "reason": request.reason},
                )
            )
            self._emit_audit_event(
                action="comm_session_revoked",
                resource_type="communication_session",
                resource_id=str(sess.id),
                outcome="success",
                tenant_id=scoped_tenant,
                actor_id=clean_actor,
                request_id=req_id,
                metadata={"conversation_id": str(conv.id), "key_epoch": sess.key_epoch},
            )
            db.commit()
            db.refresh(sess)
        except Exception:
            db.rollback()
            raise

        return self._to_session_summary(sess)

    def list_sessions(
        self,
        *,
        conversation_id: UUID,
        tenant_id: str,
        actor_id: str,
        limit: int = 50,
        offset: int = 0,
        session: Session | None = None,
    ) -> tuple[list[CommSessionSummary], int]:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        repo = CommunicationsRepository(db)

        conv, _ = self._require_conversation_and_membership(
            repo=repo,
            tenant_id=scoped_tenant,
            conversation_id=conversation_id,
            actor_id=clean_actor,
        )
        rows = repo.list_sessions(
            tenant_id=scoped_tenant, conversation_id=conv.id, limit=limit, offset=offset
        )
        total = repo.count_sessions(tenant_id=scoped_tenant, conversation_id=conv.id)
        return [self._to_session_summary(r) for r in rows], total

    def list_key_events(
        self,
        *,
        conversation_id: UUID,
        tenant_id: str,
        actor_id: str,
        limit: int = 50,
        offset: int = 0,
        session: Session | None = None,
    ) -> list[CommKeyEventSummary]:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        repo = CommunicationsRepository(db)

        conv, _ = self._require_conversation_and_membership(
            repo=repo,
            tenant_id=scoped_tenant,
            conversation_id=conversation_id,
            actor_id=clean_actor,
        )
        rows = repo.list_key_events(
            tenant_id=scoped_tenant, conversation_id=conv.id, limit=limit, offset=offset
        )
        return [self._to_key_event_summary(r) for r in rows]

    # ------------------------------------------------------------------
    # Encrypted Messaging & Acknowledgements
    # ------------------------------------------------------------------

    def send_message(
        self,
        *,
        conversation_id: UUID,
        tenant_id: str,
        actor_id: str,
        request: SendEncryptedMessageRequest,
        session: Session | None = None,
    ) -> CommMessageSummary:
        """Encrypt message with AES-256-GCM under active non-expired session key."""
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        req_id = self._resolve_req_id(request.request_id)
        repo = CommunicationsRepository(db)

        if (
            request.request_id is not None
            and repo.get_message_by_request_id(tenant_id=scoped_tenant, request_id=req_id)
            is not None
        ):
            raise ConflictError(f"Message submission with request_id '{req_id}' already exists.")

        conv, _ = self._require_conversation_and_membership(
            repo=repo,
            tenant_id=scoped_tenant,
            conversation_id=conversation_id,
            actor_id=clean_actor,
            for_update=True,
            require_writer=True,
            allow_archived=False,
        )

        if (
            request.client_message_id is not None
            and repo.get_message_by_client_id(
                tenant_id=scoped_tenant,
                conversation_id=conv.id,
                client_message_id=request.client_message_id,
            )
            is not None
        ):
            raise ConflictError(
                f"Replay detected: client_message_id '{request.client_message_id}' already exists."
            )

        active_sess = repo.get_active_session(
            tenant_id=scoped_tenant, conversation_id=conv.id, for_update=True
        )
        if active_sess is None:
            raise ConflictError(
                "Conversation has no active cryptographic session; establish a session first."
            )
        if active_sess.status == CommSessionStatus.REVOKED.value:
            raise ConflictError("Cryptographic session is revoked; cannot encrypt message.")

        now = datetime.now(UTC)
        if _ensure_utc(active_sess.expires_at) <= now:
            active_sess.is_active = False
            active_sess.status = CommSessionStatus.EXPIRED.value
            repo.create_key_event(
                CommunicationKeyEventModel(
                    id=uuid.uuid4(),
                    tenant_id=scoped_tenant,
                    conversation_id=conv.id,
                    session_id=active_sess.id,
                    event_type=CommKeyEventType.EXPIRED.value,
                    protection_mode=active_sess.protection_mode,
                    key_exchange_algorithm=active_sess.key_exchange_algorithm,
                    aead_algorithm=active_sess.aead_algorithm,
                    kdf_algorithm=active_sess.kdf_algorithm,
                    provider_name=active_sess.provider_name,
                    provider_version=active_sess.provider_version,
                    actor_id=clean_actor,
                    request_id=derive_bounded_request_id(req_id, suffix="-exp"),
                    evidence_metadata={"key_epoch": active_sess.key_epoch},
                )
            )
            db.commit()
            raise ConflictError(
                "Active cryptographic session has expired; rotate session key before sending."
            )

        # Re-check policy against persisted session mode (no silent downgrade tolerated).
        caps = self.get_capabilities()
        sess_mode = CryptographicMode(active_sess.protection_mode)
        negotiate_and_classify(
            policy_requirement=CommPolicyRequirement(conv.policy_requirement),
            requested_mode=sess_mode,
            requested_kex=active_sess.key_exchange_algorithm,
            capabilities=caps,
            crypto_engine=self._crypto_engine,
        )

        session_key = self._provider.unwrap_session_key(
            tenant_id=scoped_tenant,
            conversation_id=conv.id,
            session_id=active_sess.id,
            key_epoch=active_sess.key_epoch,
            protection_mode=sess_mode,
            key_exchange_algorithm=active_sess.key_exchange_algorithm,
            wrapped_session_key_b64=active_sess.wrapped_session_key_b64,
        )

        seq = active_sess.next_sequence_number
        msg_id = uuid.uuid4()
        aad = build_message_aad(
            tenant_id=scoped_tenant,
            conversation_id=conv.id,
            session_id=active_sess.id,
            key_epoch=active_sess.key_epoch,
            message_id=msg_id,
            sequence_number=seq,
            sender_actor_id=clean_actor,
            content_type=request.content_type,
            protection_mode=sess_mode,
            key_exchange_algorithm=active_sess.key_exchange_algorithm,
        )
        envelope = encrypt_message_payload(
            session_key=session_key,
            nonce_prefix=bytes(active_sess.nonce_prefix),
            sequence_number=seq,
            plaintext_body=request.body,
            aad=aad,
        )

        msg_row = CommunicationMessageModel(
            id=msg_id,
            tenant_id=scoped_tenant,
            conversation_id=conv.id,
            session_id=active_sess.id,
            key_epoch=active_sess.key_epoch,
            sequence_number=seq,
            sender_actor_id=clean_actor,
            content_type=request.content_type,
            ciphertext_b64=envelope.ciphertext_b64,
            nonce=envelope.nonce,
            ciphertext_sha256=envelope.ciphertext_sha256,
            plaintext_sha256=envelope.plaintext_sha256,
            aad_sha256=envelope.aad_sha256,
            protection_mode=active_sess.protection_mode,
            quantum_readiness=active_sess.quantum_readiness,
            key_exchange_algorithm=active_sess.key_exchange_algorithm,
            aead_algorithm=active_sess.aead_algorithm,
            delivery_status=MessageDeliveryStatus.SENT.value,
            acknowledged_acks={},
            client_message_id=request.client_message_id,
            request_id=req_id,
        )
        try:
            active_sess.next_sequence_number = seq + 1
            repo.create_message(msg_row)
            # Never log plaintext body in audit events or structured logs.
            self._emit_audit_event(
                action="comm_message_encrypted_sent",
                resource_type="communication_message",
                resource_id=str(msg_row.id),
                outcome="success",
                tenant_id=scoped_tenant,
                actor_id=clean_actor,
                request_id=req_id,
                metadata={
                    "conversation_id": str(conv.id),
                    "epoch_id": str(active_sess.id),
                    "key_epoch": active_sess.key_epoch,
                    "sequence_number": seq,
                    "protection_mode": active_sess.protection_mode,
                    "ciphertext_sha256": envelope.ciphertext_sha256,
                },
            )
            db.commit()
            db.refresh(msg_row)
        except Exception:
            db.rollback()
            raise

        return self._to_message_summary(
            msg_row,
            body=request.body,
            decryption_status=MessageDecryptionStatus.VERIFIED,
        )

    def _decrypt_message_row(
        self,
        *,
        msg: CommunicationMessageModel,
        sess: CommunicationSessionModel | None,
        key_cache: dict[UUID, bytes],
        fail_on_revoked: bool,
    ) -> tuple[str | None, MessageDecryptionStatus]:
        if sess is None:
            raise ConflictError("Cryptographic session for message is missing.")
        if sess.status == CommSessionStatus.REVOKED.value:
            if fail_on_revoked:
                raise ConflictError(
                    "Cryptographic session has been revoked; message cannot be decrypted."
                )
            return None, MessageDecryptionStatus.REVOKED_SESSION

        session_key = key_cache.get(sess.id)
        if session_key is None:
            session_key = self._provider.unwrap_session_key(
                tenant_id=msg.tenant_id,
                conversation_id=msg.conversation_id,
                session_id=sess.id,
                key_epoch=sess.key_epoch,
                protection_mode=CryptographicMode(sess.protection_mode),
                key_exchange_algorithm=sess.key_exchange_algorithm,
                wrapped_session_key_b64=sess.wrapped_session_key_b64,
            )
            key_cache[sess.id] = session_key

        aad = build_message_aad(
            tenant_id=msg.tenant_id,
            conversation_id=msg.conversation_id,
            session_id=sess.id,
            key_epoch=msg.key_epoch,
            message_id=msg.id,
            sequence_number=msg.sequence_number,
            sender_actor_id=msg.sender_actor_id,
            content_type=msg.content_type,
            protection_mode=CryptographicMode(msg.protection_mode),
            key_exchange_algorithm=msg.key_exchange_algorithm,
        )
        plaintext = decrypt_message_payload(
            session_key=session_key,
            nonce=bytes(msg.nonce),
            ciphertext_b64=msg.ciphertext_b64,
            expected_ciphertext_sha256=msg.ciphertext_sha256,
            expected_plaintext_sha256=msg.plaintext_sha256,
            expected_aad_sha256=msg.aad_sha256,
            aad=aad,
        )
        return plaintext, MessageDecryptionStatus.VERIFIED

    def list_messages(
        self,
        *,
        conversation_id: UUID,
        tenant_id: str,
        actor_id: str,
        limit: int = 50,
        offset: int = 0,
        session: Session | None = None,
    ) -> tuple[list[CommMessageSummary], int]:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        repo = CommunicationsRepository(db)

        conv, _ = self._require_conversation_and_membership(
            repo=repo,
            tenant_id=scoped_tenant,
            conversation_id=conversation_id,
            actor_id=clean_actor,
        )
        rows = repo.list_messages(
            tenant_id=scoped_tenant, conversation_id=conv.id, limit=limit, offset=offset
        )
        total = repo.count_messages(tenant_id=scoped_tenant, conversation_id=conv.id)
        sess_map = repo.get_sessions_map(
            tenant_id=scoped_tenant, session_ids={r.session_id for r in rows}
        )
        key_cache: dict[UUID, bytes] = {}
        out: list[CommMessageSummary] = []
        for msg in rows:
            plaintext, dec_status = self._decrypt_message_row(
                msg=msg,
                sess=sess_map.get(msg.session_id),
                key_cache=key_cache,
                fail_on_revoked=False,
            )
            out.append(self._to_message_summary(msg, body=plaintext, decryption_status=dec_status))
        return out, total

    def get_message(
        self,
        *,
        conversation_id: UUID,
        message_id: UUID,
        tenant_id: str,
        actor_id: str,
        session: Session | None = None,
    ) -> CommMessageSummary:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        repo = CommunicationsRepository(db)

        conv, _ = self._require_conversation_and_membership(
            repo=repo,
            tenant_id=scoped_tenant,
            conversation_id=conversation_id,
            actor_id=clean_actor,
        )
        msg = repo.get_message_by_id(
            tenant_id=scoped_tenant, conversation_id=conv.id, message_id=message_id
        )
        if msg is None:
            raise NotFoundError(f"Message '{message_id}' was not found.")
        sess = repo.get_session_by_id(tenant_id=scoped_tenant, session_id=msg.session_id)
        plaintext, dec_status = self._decrypt_message_row(
            msg=msg,
            sess=sess,
            key_cache={},
            fail_on_revoked=True,
        )
        return self._to_message_summary(msg, body=plaintext, decryption_status=dec_status)

    def acknowledge_message(
        self,
        *,
        conversation_id: UUID,
        message_id: UUID,
        tenant_id: str,
        actor_id: str,
        request: AcknowledgeMessageRequest | None = None,
        session: Session | None = None,
    ) -> CommMessageSummary:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        req_id = self._resolve_req_id(request.request_id if request else None)
        repo = CommunicationsRepository(db)

        conv, _ = self._require_conversation_and_membership(
            repo=repo,
            tenant_id=scoped_tenant,
            conversation_id=conversation_id,
            actor_id=clean_actor,
            for_update=True,
        )
        msg = repo.get_message_by_id(
            tenant_id=scoped_tenant, conversation_id=conv.id, message_id=message_id, for_update=True
        )
        if msg is None:
            raise NotFoundError(f"Message '{message_id}' was not found.")

        sess = repo.get_session_by_id(tenant_id=scoped_tenant, session_id=msg.session_id)
        plaintext, dec_status = self._decrypt_message_row(
            msg=msg,
            sess=sess,
            key_cache={},
            fail_on_revoked=True,
        )

        now = datetime.now(UTC)
        try:
            acks = dict(msg.acknowledged_acks or {})
            acks[clean_actor] = now.isoformat()
            msg.acknowledged_acks = sanitize_evidence_metadata(
                acks, field_label="communications.acknowledged_acks"
            )
            msg.delivery_status = MessageDeliveryStatus.ACKNOWLEDGED.value
            msg.acknowledged_by_actor_id = clean_actor
            msg.acknowledged_at = now

            self._emit_audit_event(
                action="comm_message_acknowledged",
                resource_type="communication_message",
                resource_id=str(msg.id),
                outcome="success",
                tenant_id=scoped_tenant,
                actor_id=clean_actor,
                request_id=req_id,
                metadata={"conversation_id": str(conv.id), "sequence_number": msg.sequence_number},
            )
            db.commit()
            db.refresh(msg)
        except Exception:
            db.rollback()
            raise

        return self._to_message_summary(msg, body=plaintext, decryption_status=dec_status)

    # ------------------------------------------------------------------
    # DTO Converters (Strictly Exclude Private/Wrapped Key Columns)
    # ------------------------------------------------------------------

    @staticmethod
    def _to_participant_summary(row: CommunicationParticipantModel) -> ParticipantSummary:
        return ParticipantSummary(
            participant_id=row.id,
            conversation_id=row.conversation_id,
            tenant_id=row.tenant_id,
            actor_id=row.actor_id,
            role=ParticipantRole(row.role),
            status=ParticipantStatus(row.status),
            added_by_actor_id=row.added_by_actor_id,
            removed_by_actor_id=row.removed_by_actor_id,
            joined_at=row.created_at,
            removed_at=row.removed_at,
        )

    @staticmethod
    def _to_session_summary(row: CommunicationSessionModel) -> CommSessionSummary:
        return CommSessionSummary(
            session_id=row.id,
            conversation_id=row.conversation_id,
            tenant_id=row.tenant_id,
            key_epoch=row.key_epoch,
            is_active=row.is_active,
            status=CommSessionStatus(row.status),
            protection_mode=CryptographicMode(row.protection_mode),
            quantum_readiness=QuantumReadinessStatus(row.quantum_readiness),
            policy_requirement=CommPolicyRequirement(row.policy_requirement),
            key_exchange_algorithm=row.key_exchange_algorithm,
            aead_algorithm=row.aead_algorithm,
            kdf_algorithm=row.kdf_algorithm,
            provider_name=row.provider_name,
            provider_version=row.provider_version,
            public_key_fingerprint_sha256=row.public_key_fingerprint_sha256,
            next_sequence_number=row.next_sequence_number,
            expires_at=row.expires_at,
            revoked_at=row.revoked_at,
            revocation_reason=row.revocation_reason,
            created_by_actor_id=row.created_by_actor_id,
            created_at=row.created_at,
        )

    @staticmethod
    def _to_key_event_summary(row: CommunicationKeyEventModel) -> CommKeyEventSummary:
        return CommKeyEventSummary(
            event_id=row.id,
            tenant_id=row.tenant_id,
            conversation_id=row.conversation_id,
            session_id=row.session_id,
            from_session_id=row.from_session_id,
            event_type=CommKeyEventType(row.event_type),
            protection_mode=CryptographicMode(row.protection_mode),
            key_exchange_algorithm=row.key_exchange_algorithm,
            aead_algorithm=row.aead_algorithm,
            kdf_algorithm=row.kdf_algorithm,
            provider_name=row.provider_name,
            provider_version=row.provider_version,
            actor_id=row.actor_id,
            request_id=row.request_id,
            evidence_metadata=dict(row.evidence_metadata or {}),
            created_at=row.created_at,
        )

    @classmethod
    def _to_conversation_summary(
        cls,
        row: CommunicationConversationModel,
        *,
        participant_count: int,
        active_session: CommunicationSessionModel | None,
    ) -> ConversationSummary:
        return ConversationSummary(
            conversation_id=row.id,
            tenant_id=row.tenant_id,
            title=row.title,
            status=ConversationStatus(row.status),
            policy_requirement=CommPolicyRequirement(row.policy_requirement),
            retention_days=row.retention_days,
            retention_expires_at=row.retention_expires_at,
            archived_at=row.archived_at,
            participant_count=participant_count,
            active_session=(
                cls._to_session_summary(active_session) if active_session is not None else None
            ),
            created_by_actor_id=row.created_by_actor_id,
            created_at=row.created_at,
            updated_at=row.updated_at,
        )

    @staticmethod
    def _to_message_summary(
        row: CommunicationMessageModel,
        *,
        body: str | None,
        decryption_status: MessageDecryptionStatus,
    ) -> CommMessageSummary:
        return CommMessageSummary(
            message_id=row.id,
            conversation_id=row.conversation_id,
            tenant_id=row.tenant_id,
            session_id=row.session_id,
            key_epoch=row.key_epoch,
            sequence_number=row.sequence_number,
            sender_actor_id=row.sender_actor_id,
            content_type=row.content_type,
            body=body,
            decryption_status=decryption_status,
            protection_mode=CryptographicMode(row.protection_mode),
            quantum_readiness=QuantumReadinessStatus(row.quantum_readiness),
            key_exchange_algorithm=row.key_exchange_algorithm,
            aead_algorithm=row.aead_algorithm,
            ciphertext_sha256=row.ciphertext_sha256,
            plaintext_sha256=row.plaintext_sha256,
            delivery_status=MessageDeliveryStatus(row.delivery_status),
            acknowledged_acks={str(k): str(v) for k, v in (row.acknowledged_acks or {}).items()},
            acknowledged_by_actor_id=row.acknowledged_by_actor_id,
            acknowledged_at=row.acknowledged_at,
            client_message_id=row.client_message_id,
            request_id=row.request_id,
            created_at=row.created_at,
        )

    def get_posture_summary(
        self,
        *,
        tenant_id: str,
        session: Session | None = None,
    ) -> CommunicationsPostureSummary:
        """Compute tenant-scoped conversation, epoch protection, and capability posture."""
        db = self._require_session(session)
        return read_communications_posture_summary(
            db, tenant_id=tenant_id, capabilities=self.get_capabilities()
        )


def read_communications_posture_summary(
    db: Session,
    *,
    tenant_id: str,
    capabilities: CommunicationCryptoCapabilities | None = None,
) -> CommunicationsPostureSummary:
    """Public read-only Communications posture helper requiring no master KEK."""
    scoped_tenant = validate_tenant_id(tenant_id)
    agg = CommunicationsRepository(db).get_posture_aggregates(tenant_id=scoped_tenant)
    caps = capabilities if capabilities is not None else probe_communication_capabilities()
    return CommunicationsPostureSummary(
        total_conversations=int(agg["total_conversations"]),
        active_conversations=int(agg["active_conversations"]),
        archived_conversations=int(agg["archived_conversations"]),
        active_sessions=int(agg["active_sessions"]),
        revoked_sessions=int(agg["revoked_sessions"]),
        total_messages=int(agg["total_messages"]),
        sessions_by_mode=dict(agg["sessions_by_mode"]),
        ml_kem_768_supported=caps.ml_kem_768_supported,
        hybrid_x25519_mlkem768_supported=caps.hybrid_x25519_mlkem768_supported,
        security_model=caps.security_model,
    )
