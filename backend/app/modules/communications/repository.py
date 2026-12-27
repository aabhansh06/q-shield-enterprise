"""Tenant-isolated SQLAlchemy repository for Secure Communications Engine."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.errors import ConflictError
from app.core.sanitization import (
    validate_identifier,
    validate_pagination,
    validate_tenant_id,
)
from app.modules.communications.contracts import (
    ConversationStatus,
    ParticipantStatus,
)
from app.modules.communications.models import (
    CommunicationConversationModel,
    CommunicationKeyEventModel,
    CommunicationMessageModel,
    CommunicationParticipantModel,
    CommunicationSessionModel,
)


class CommunicationsRepository:
    """Tenant-scoped persistence gateway for conversations, participants, sessions, and messages."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def _supports_for_update(self) -> bool:
        return self._session.get_bind().dialect.name == "postgresql"

    # --- Conversations ---

    def create_conversation(
        self, row: CommunicationConversationModel
    ) -> CommunicationConversationModel:
        validate_tenant_id(row.tenant_id)
        try:
            self._session.add(row)
            self._session.flush()
            return row
        except IntegrityError as exc:
            self._session.rollback()
            raise ConflictError(
                "Conversation conflicted with an existing request_id for this tenant."
            ) from exc

    def get_conversation_by_id(
        self, *, conversation_id: UUID, tenant_id: str, for_update: bool = False
    ) -> CommunicationConversationModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = select(CommunicationConversationModel).where(
            CommunicationConversationModel.tenant_id == scoped_tenant,
            CommunicationConversationModel.id == conversation_id,
        )
        if for_update:
            stmt = stmt.execution_options(populate_existing=True)
            if self._supports_for_update():
                stmt = stmt.with_for_update()
        return self._session.scalar(stmt)

    def get_conversation_by_request_id(
        self, *, tenant_id: str, request_id: str
    ) -> CommunicationConversationModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_req = validate_identifier(request_id, field_name="request_id", max_length=64)
        return self._session.scalar(
            select(CommunicationConversationModel).where(
                CommunicationConversationModel.tenant_id == scoped_tenant,
                CommunicationConversationModel.request_id == clean_req,
            )
        )

    def list_conversations_for_actor(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        status: ConversationStatus | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[CommunicationConversationModel]:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        validate_pagination(limit=limit, offset=offset)
        stmt = (
            select(CommunicationConversationModel)
            .join(
                CommunicationParticipantModel,
                (
                    CommunicationParticipantModel.tenant_id
                    == CommunicationConversationModel.tenant_id
                )
                & (
                    CommunicationParticipantModel.conversation_id
                    == CommunicationConversationModel.id
                ),
            )
            .where(
                CommunicationConversationModel.tenant_id == scoped_tenant,
                CommunicationParticipantModel.actor_id == clean_actor,
                CommunicationParticipantModel.status == ParticipantStatus.ACTIVE.value,
            )
        )
        if status is not None:
            stmt = stmt.where(CommunicationConversationModel.status == status.value)
        stmt = stmt.order_by(
            CommunicationConversationModel.created_at.desc(),
            CommunicationConversationModel.id.desc(),
        )
        return list(self._session.scalars(stmt.limit(limit).offset(offset)).all())

    def count_conversations_for_actor(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        status: ConversationStatus | None = None,
    ) -> int:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        stmt = (
            select(func.count())
            .select_from(CommunicationConversationModel)
            .join(
                CommunicationParticipantModel,
                (
                    CommunicationParticipantModel.tenant_id
                    == CommunicationConversationModel.tenant_id
                )
                & (
                    CommunicationParticipantModel.conversation_id
                    == CommunicationConversationModel.id
                ),
            )
            .where(
                CommunicationConversationModel.tenant_id == scoped_tenant,
                CommunicationParticipantModel.actor_id == clean_actor,
                CommunicationParticipantModel.status == ParticipantStatus.ACTIVE.value,
            )
        )
        if status is not None:
            stmt = stmt.where(CommunicationConversationModel.status == status.value)
        return int(self._session.scalar(stmt) or 0)

    # --- Participants ---

    def add_participant(self, row: CommunicationParticipantModel) -> CommunicationParticipantModel:
        try:
            self._session.add(row)
            self._session.flush()
            return row
        except IntegrityError as exc:
            self._session.rollback()
            raise ConflictError("Participant already registered in conversation.") from exc

    def get_participant(
        self,
        *,
        tenant_id: str,
        conversation_id: UUID,
        actor_id: str,
        for_update: bool = False,
    ) -> CommunicationParticipantModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        stmt = select(CommunicationParticipantModel).where(
            CommunicationParticipantModel.tenant_id == scoped_tenant,
            CommunicationParticipantModel.conversation_id == conversation_id,
            CommunicationParticipantModel.actor_id == clean_actor,
        )
        if for_update:
            stmt = stmt.execution_options(populate_existing=True)
            if self._supports_for_update():
                stmt = stmt.with_for_update()
        return self._session.scalar(stmt)

    def list_participants(
        self, *, tenant_id: str, conversation_id: UUID, limit: int = 100, offset: int = 0
    ) -> list[CommunicationParticipantModel]:
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        stmt = (
            select(CommunicationParticipantModel)
            .where(
                CommunicationParticipantModel.tenant_id == scoped_tenant,
                CommunicationParticipantModel.conversation_id == conversation_id,
            )
            .order_by(CommunicationParticipantModel.created_at.asc())
            .limit(limit)
            .offset(offset)
        )
        return list(self._session.scalars(stmt).all())

    def count_active_participants_map(
        self, *, tenant_id: str, conversation_ids: list[UUID]
    ) -> dict[UUID, int]:
        if not conversation_ids:
            return {}
        scoped_tenant = validate_tenant_id(tenant_id)
        rows = self._session.execute(
            select(CommunicationParticipantModel.conversation_id, func.count())
            .where(
                CommunicationParticipantModel.tenant_id == scoped_tenant,
                CommunicationParticipantModel.conversation_id.in_(conversation_ids),
                CommunicationParticipantModel.status == ParticipantStatus.ACTIVE.value,
            )
            .group_by(CommunicationParticipantModel.conversation_id)
        ).all()
        return {cid: int(cnt) for cid, cnt in rows}

    # --- Sessions & Key Events ---

    def create_session(self, row: CommunicationSessionModel) -> CommunicationSessionModel:
        try:
            self._session.add(row)
            self._session.flush()
            return row
        except IntegrityError as exc:
            self._session.rollback()
            raise ConflictError(
                "Session creation conflicted with an active session, epoch, or request_id."
            ) from exc

    def get_active_session(
        self, *, tenant_id: str, conversation_id: UUID, for_update: bool = False
    ) -> CommunicationSessionModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = select(CommunicationSessionModel).where(
            CommunicationSessionModel.tenant_id == scoped_tenant,
            CommunicationSessionModel.conversation_id == conversation_id,
            CommunicationSessionModel.is_active.is_(True),
        )
        if for_update:
            stmt = stmt.execution_options(populate_existing=True)
            if self._supports_for_update():
                stmt = stmt.with_for_update()
        return self._session.scalar(stmt)

    def get_active_sessions_map(
        self, *, tenant_id: str, conversation_ids: list[UUID]
    ) -> dict[UUID, CommunicationSessionModel]:
        if not conversation_ids:
            return {}
        scoped_tenant = validate_tenant_id(tenant_id)
        rows = self._session.scalars(
            select(CommunicationSessionModel).where(
                CommunicationSessionModel.tenant_id == scoped_tenant,
                CommunicationSessionModel.conversation_id.in_(conversation_ids),
                CommunicationSessionModel.is_active.is_(True),
            )
        ).all()
        return {s.conversation_id: s for s in rows}

    def get_session_by_id(
        self, *, tenant_id: str, session_id: UUID, for_update: bool = False
    ) -> CommunicationSessionModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = select(CommunicationSessionModel).where(
            CommunicationSessionModel.tenant_id == scoped_tenant,
            CommunicationSessionModel.id == session_id,
        )
        if for_update:
            stmt = stmt.execution_options(populate_existing=True)
            if self._supports_for_update():
                stmt = stmt.with_for_update()
        return self._session.scalar(stmt)

    def get_session_by_request_id(
        self, *, tenant_id: str, request_id: str
    ) -> CommunicationSessionModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_req = validate_identifier(request_id, field_name="request_id", max_length=64)
        return self._session.scalar(
            select(CommunicationSessionModel).where(
                CommunicationSessionModel.tenant_id == scoped_tenant,
                CommunicationSessionModel.request_id == clean_req,
            )
        )

    def get_latest_session_epoch(self, *, tenant_id: str, conversation_id: UUID) -> int:
        scoped_tenant = validate_tenant_id(tenant_id)
        val = self._session.scalar(
            select(func.max(CommunicationSessionModel.key_epoch)).where(
                CommunicationSessionModel.tenant_id == scoped_tenant,
                CommunicationSessionModel.conversation_id == conversation_id,
            )
        )
        return int(val or 0)

    def list_sessions(
        self, *, tenant_id: str, conversation_id: UUID, limit: int = 50, offset: int = 0
    ) -> list[CommunicationSessionModel]:
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        stmt = (
            select(CommunicationSessionModel)
            .where(
                CommunicationSessionModel.tenant_id == scoped_tenant,
                CommunicationSessionModel.conversation_id == conversation_id,
            )
            .order_by(CommunicationSessionModel.key_epoch.desc())
            .limit(limit)
            .offset(offset)
        )
        return list(self._session.scalars(stmt).all())

    def count_sessions(self, *, tenant_id: str, conversation_id: UUID) -> int:
        scoped_tenant = validate_tenant_id(tenant_id)
        return int(
            self._session.scalar(
                select(func.count())
                .select_from(CommunicationSessionModel)
                .where(
                    CommunicationSessionModel.tenant_id == scoped_tenant,
                    CommunicationSessionModel.conversation_id == conversation_id,
                )
            )
            or 0
        )

    def get_sessions_map(
        self, *, tenant_id: str, session_ids: set[UUID]
    ) -> dict[UUID, CommunicationSessionModel]:
        if not session_ids:
            return {}
        scoped_tenant = validate_tenant_id(tenant_id)
        rows = self._session.scalars(
            select(CommunicationSessionModel).where(
                CommunicationSessionModel.tenant_id == scoped_tenant,
                CommunicationSessionModel.id.in_(session_ids),
            )
        ).all()
        return {r.id: r for r in rows}

    def create_key_event(self, row: CommunicationKeyEventModel) -> CommunicationKeyEventModel:
        try:
            self._session.add(row)
            self._session.flush()
            return row
        except IntegrityError as exc:
            self._session.rollback()
            raise ConflictError(
                "Communication key event conflicted with existing request_id."
            ) from exc

    def list_key_events(
        self, *, tenant_id: str, conversation_id: UUID, limit: int = 50, offset: int = 0
    ) -> list[CommunicationKeyEventModel]:
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        stmt = (
            select(CommunicationKeyEventModel)
            .where(
                CommunicationKeyEventModel.tenant_id == scoped_tenant,
                CommunicationKeyEventModel.conversation_id == conversation_id,
            )
            .order_by(CommunicationKeyEventModel.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
        return list(self._session.scalars(stmt).all())

    # --- Messages ---

    def create_message(self, row: CommunicationMessageModel) -> CommunicationMessageModel:
        try:
            self._session.add(row)
            self._session.flush()
            return row
        except IntegrityError as exc:
            self._session.rollback()
            raise ConflictError(
                "Message submission conflicted with existing request_id, client_message_id, "
                "or sequence counter."
            ) from exc

    def get_message_by_id(
        self, *, tenant_id: str, conversation_id: UUID, message_id: UUID, for_update: bool = False
    ) -> CommunicationMessageModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = select(CommunicationMessageModel).where(
            CommunicationMessageModel.tenant_id == scoped_tenant,
            CommunicationMessageModel.conversation_id == conversation_id,
            CommunicationMessageModel.id == message_id,
        )
        if for_update:
            stmt = stmt.execution_options(populate_existing=True)
            if self._supports_for_update():
                stmt = stmt.with_for_update()
        return self._session.scalar(stmt)

    def get_message_by_request_id(
        self, *, tenant_id: str, request_id: str
    ) -> CommunicationMessageModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_req = validate_identifier(request_id, field_name="request_id", max_length=64)
        return self._session.scalar(
            select(CommunicationMessageModel).where(
                CommunicationMessageModel.tenant_id == scoped_tenant,
                CommunicationMessageModel.request_id == clean_req,
            )
        )

    def get_message_by_client_id(
        self, *, tenant_id: str, conversation_id: UUID, client_message_id: str
    ) -> CommunicationMessageModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_cid = validate_identifier(
            client_message_id, field_name="client_message_id", max_length=64
        )
        return self._session.scalar(
            select(CommunicationMessageModel).where(
                CommunicationMessageModel.tenant_id == scoped_tenant,
                CommunicationMessageModel.conversation_id == conversation_id,
                CommunicationMessageModel.client_message_id == clean_cid,
            )
        )

    def list_messages(
        self, *, tenant_id: str, conversation_id: UUID, limit: int = 50, offset: int = 0
    ) -> list[CommunicationMessageModel]:
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        stmt = (
            select(CommunicationMessageModel)
            .where(
                CommunicationMessageModel.tenant_id == scoped_tenant,
                CommunicationMessageModel.conversation_id == conversation_id,
            )
            .order_by(
                CommunicationMessageModel.key_epoch.asc(),
                CommunicationMessageModel.sequence_number.asc(),
            )
            .limit(limit)
            .offset(offset)
        )
        return list(self._session.scalars(stmt).all())

    def count_messages(self, *, tenant_id: str, conversation_id: UUID) -> int:
        scoped_tenant = validate_tenant_id(tenant_id)
        return int(
            self._session.scalar(
                select(func.count())
                .select_from(CommunicationMessageModel)
                .where(
                    CommunicationMessageModel.tenant_id == scoped_tenant,
                    CommunicationMessageModel.conversation_id == conversation_id,
                )
            )
            or 0
        )

    def count_active_conversations_for_tenant(self, *, tenant_id: str) -> int:
        scoped_tenant = validate_tenant_id(tenant_id)
        return int(
            self._session.scalar(
                select(func.count())
                .select_from(CommunicationConversationModel)
                .where(
                    CommunicationConversationModel.tenant_id == scoped_tenant,
                    CommunicationConversationModel.status == ConversationStatus.ACTIVE.value,
                )
            )
            or 0
        )

    def get_posture_aggregates(self, *, tenant_id: str) -> dict[str, Any]:
        scoped_tenant = validate_tenant_id(tenant_id)
        conv_rows = self._session.execute(
            select(
                CommunicationConversationModel.status,
                func.count(CommunicationConversationModel.id),
            )
            .where(CommunicationConversationModel.tenant_id == scoped_tenant)
            .group_by(CommunicationConversationModel.status)
        ).all()
        active_convs = 0
        archived_convs = 0
        for status_val, cnt in conv_rows:
            cnt_i = int(cnt or 0)
            if status_val == ConversationStatus.ACTIVE.value:
                active_convs += cnt_i
            elif status_val == ConversationStatus.ARCHIVED.value:
                archived_convs += cnt_i

        sess_rows = self._session.execute(
            select(
                CommunicationSessionModel.status,
                CommunicationSessionModel.protection_mode,
                func.count(CommunicationSessionModel.id),
            )
            .where(CommunicationSessionModel.tenant_id == scoped_tenant)
            .group_by(CommunicationSessionModel.status, CommunicationSessionModel.protection_mode)
        ).all()
        active_sessions = 0
        revoked_sessions = 0
        sessions_by_mode: dict[str, int] = {}
        for s_status, mode_val, cnt in sess_rows:
            cnt_i = int(cnt or 0)
            if s_status == "active":
                active_sessions += cnt_i
                sessions_by_mode[str(mode_val)] = sessions_by_mode.get(str(mode_val), 0) + cnt_i
            elif s_status == "revoked":
                revoked_sessions += cnt_i

        total_messages = int(
            self._session.scalar(
                select(func.count())
                .select_from(CommunicationMessageModel)
                .where(CommunicationMessageModel.tenant_id == scoped_tenant)
            )
            or 0
        )
        return {
            "total_conversations": active_convs + archived_convs,
            "active_conversations": active_convs,
            "archived_conversations": archived_convs,
            "active_sessions": active_sessions,
            "revoked_sessions": revoked_sessions,
            "total_messages": total_messages,
            "sessions_by_mode": sessions_by_mode,
        }
