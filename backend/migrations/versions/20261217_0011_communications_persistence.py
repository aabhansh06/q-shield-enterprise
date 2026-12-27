"""Create Enterprise Secure Communications Engine persistence tables.

Revision ID: 20261217_0011
Revises: 20261217_0010
Create Date: 2026-12-17 09:00:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "20261217_0011"
down_revision: str | Sequence[str] | None = "20261217_0010"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_JSONB = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade() -> None:
    op.create_table(
        "communication_conversations",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("title", sa.String(length=180), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("policy_requirement", sa.String(length=32), nullable=False),
        sa.Column("retention_days", sa.Integer(), nullable=True),
        sa.Column("retention_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("archived_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("request_id", sa.String(length=64), nullable=False),
        sa.Column("created_by_actor_id", sa.String(length=128), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name="pk_communication_conversations"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_comm_conv_tenant_id"),
        sa.UniqueConstraint("tenant_id", "request_id", name="uq_comm_conv_tenant_req"),
        sa.CheckConstraint("char_length(btrim(tenant_id)) > 0", name="tenant_id_non_empty"),
        sa.CheckConstraint("char_length(btrim(title)) > 0", name="title_non_empty"),
        sa.CheckConstraint("status IN ('active', 'archived')", name="status_allowed"),
        sa.CheckConstraint(
            "policy_requirement IN ('classical_allowed', 'hybrid_required', 'pqc_required')",
            name="policy_req_allowed",
        ),
    )
    op.create_index(
        "ix_communication_conversations_tenant_id", "communication_conversations", ["tenant_id"]
    )
    op.create_index(
        "ix_comm_conv_tenant_status", "communication_conversations", ["tenant_id", "status"]
    )
    op.create_index(
        "ix_comm_conv_tenant_created", "communication_conversations", ["tenant_id", "created_at"]
    )

    op.create_table(
        "communication_participants",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("conversation_id", sa.Uuid(), nullable=False),
        sa.Column("actor_id", sa.String(length=128), nullable=False),
        sa.Column("role", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("added_by_actor_id", sa.String(length=128), nullable=True),
        sa.Column("removed_by_actor_id", sa.String(length=128), nullable=True),
        sa.Column("removed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name="pk_communication_participants"),
        sa.UniqueConstraint("tenant_id", "conversation_id", "actor_id", name="uq_comm_part_actor"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "conversation_id"],
            ["communication_conversations.tenant_id", "communication_conversations.id"],
            ondelete="RESTRICT",
            name="fk_comm_part_tenant_conv",
        ),
        sa.CheckConstraint("char_length(btrim(actor_id)) > 0", name="actor_id_non_empty"),
        sa.CheckConstraint("role IN ('owner', 'member', 'viewer')", name="role_allowed"),
        sa.CheckConstraint("status IN ('active', 'removed')", name="status_allowed"),
    )
    op.create_index(
        "ix_communication_participants_tenant_id", "communication_participants", ["tenant_id"]
    )
    op.create_index(
        "ix_comm_part_tenant_actor",
        "communication_participants",
        ["tenant_id", "actor_id", "status"],
    )

    op.create_table(
        "communication_sessions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("conversation_id", sa.Uuid(), nullable=False),
        sa.Column("key_epoch", sa.Integer(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("protection_mode", sa.String(length=32), nullable=False),
        sa.Column("quantum_readiness", sa.String(length=32), nullable=False),
        sa.Column("policy_requirement", sa.String(length=32), nullable=False),
        sa.Column("key_exchange_algorithm", sa.String(length=64), nullable=False),
        sa.Column("aead_algorithm", sa.String(length=64), nullable=False),
        sa.Column("kdf_algorithm", sa.String(length=64), nullable=False),
        sa.Column("provider_name", sa.String(length=128), nullable=False),
        sa.Column("provider_version", sa.String(length=64), nullable=False),
        sa.Column("initiator_public_key_b64", sa.Text(), nullable=False),
        sa.Column("responder_public_key_b64", sa.Text(), nullable=False),
        sa.Column("kem_ciphertext_b64", sa.Text(), nullable=True),
        sa.Column("public_key_fingerprint_sha256", sa.String(length=64), nullable=False),
        sa.Column("kdf_salt_b64", sa.String(length=128), nullable=False),
        sa.Column("wrapped_session_key_b64", sa.Text(), nullable=False),
        sa.Column("nonce_prefix", sa.LargeBinary(length=8), nullable=False),
        sa.Column("next_sequence_number", sa.Integer(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revocation_reason", sa.String(length=180), nullable=True),
        sa.Column("request_id", sa.String(length=64), nullable=False),
        sa.Column("created_by_actor_id", sa.String(length=128), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name="pk_communication_sessions"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_comm_sess_tenant_id"),
        sa.UniqueConstraint("tenant_id", "request_id", name="uq_comm_sess_tenant_req"),
        sa.UniqueConstraint(
            "tenant_id", "conversation_id", "key_epoch", name="uq_comm_sess_conv_epoch"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "conversation_id"],
            ["communication_conversations.tenant_id", "communication_conversations.id"],
            ondelete="RESTRICT",
            name="fk_comm_sess_tenant_conv",
        ),
        sa.CheckConstraint("key_epoch >= 1", name="key_epoch_pos"),
        sa.CheckConstraint("next_sequence_number >= 1", name="next_seq_pos"),
        sa.CheckConstraint(
            "status IN ('active', 'rotated', 'expired', 'revoked')",
            name="status_allowed",
        ),
        sa.CheckConstraint(
            "(is_active IS FALSE) OR (status = 'active')", name="active_matches_status"
        ),
        sa.CheckConstraint(
            "protection_mode IN ('classical', 'hybrid', 'post_quantum')",
            name="protection_mode_allowed",
        ),
        sa.CheckConstraint(
            "quantum_readiness IN ('quantum_safe', 'hybrid', 'quantum_vulnerable', 'unknown')",
            name="readiness_allowed",
        ),
    )
    op.create_index("ix_communication_sessions_tenant_id", "communication_sessions", ["tenant_id"])
    op.create_index(
        "ix_comm_sess_tenant_conv",
        "communication_sessions",
        ["tenant_id", "conversation_id", "key_epoch"],
    )
    op.create_index(
        "uq_comm_sessions_active_conv",
        "communication_sessions",
        ["tenant_id", "conversation_id"],
        unique=True,
        postgresql_where=sa.text("is_active IS TRUE"),
    )

    op.create_table(
        "communication_messages",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("conversation_id", sa.Uuid(), nullable=False),
        sa.Column("session_id", sa.Uuid(), nullable=False),
        sa.Column("key_epoch", sa.Integer(), nullable=False),
        sa.Column("sequence_number", sa.Integer(), nullable=False),
        sa.Column("sender_actor_id", sa.String(length=128), nullable=False),
        sa.Column("content_type", sa.String(length=64), nullable=False),
        sa.Column("ciphertext_b64", sa.Text(), nullable=False),
        sa.Column("nonce", sa.LargeBinary(length=12), nullable=False),
        sa.Column("ciphertext_sha256", sa.String(length=64), nullable=False),
        sa.Column("plaintext_sha256", sa.String(length=64), nullable=False),
        sa.Column("aad_sha256", sa.String(length=64), nullable=False),
        sa.Column("protection_mode", sa.String(length=32), nullable=False),
        sa.Column("quantum_readiness", sa.String(length=32), nullable=False),
        sa.Column("key_exchange_algorithm", sa.String(length=64), nullable=False),
        sa.Column("aead_algorithm", sa.String(length=64), nullable=False),
        sa.Column("delivery_status", sa.String(length=32), nullable=False),
        sa.Column("acknowledged_acks", _JSONB, nullable=False),
        sa.Column("acknowledged_by_actor_id", sa.String(length=128), nullable=True),
        sa.Column("acknowledged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("client_message_id", sa.String(length=64), nullable=True),
        sa.Column("request_id", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name="pk_communication_messages"),
        sa.UniqueConstraint("tenant_id", "request_id", name="uq_comm_msg_tenant_req"),
        sa.UniqueConstraint(
            "tenant_id", "session_id", "sequence_number", name="uq_comm_msg_sess_seq"
        ),
        sa.UniqueConstraint(
            "tenant_id", "conversation_id", "client_message_id", name="uq_comm_msg_client_id"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "conversation_id"],
            ["communication_conversations.tenant_id", "communication_conversations.id"],
            ondelete="RESTRICT",
            name="fk_comm_msg_tenant_conv",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "session_id"],
            ["communication_sessions.tenant_id", "communication_sessions.id"],
            ondelete="RESTRICT",
            name="fk_comm_msg_tenant_sess",
        ),
        sa.CheckConstraint("sequence_number >= 1", name="seq_pos"),
        sa.CheckConstraint("key_epoch >= 1", name="epoch_pos"),
        sa.CheckConstraint("char_length(ciphertext_sha256) = 64", name="ct_sha_len"),
        sa.CheckConstraint("char_length(plaintext_sha256) = 64", name="pt_sha_len"),
        sa.CheckConstraint("char_length(aad_sha256) = 64", name="aad_sha_len"),
        sa.CheckConstraint(
            "delivery_status IN ('sent', 'delivered', 'acknowledged')",
            name="delivery_status_allowed",
        ),
        sa.CheckConstraint(
            "protection_mode IN ('classical', 'hybrid', 'post_quantum')",
            name="protection_mode_allowed",
        ),
        sa.CheckConstraint(
            "quantum_readiness IN ('quantum_safe', 'hybrid', 'quantum_vulnerable', 'unknown')",
            name="readiness_allowed",
        ),
    )
    op.create_index("ix_communication_messages_tenant_id", "communication_messages", ["tenant_id"])
    op.create_index(
        "ix_comm_msg_tenant_conv_created",
        "communication_messages",
        ["tenant_id", "conversation_id", "created_at"],
    )

    op.create_table(
        "communication_key_events",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("conversation_id", sa.Uuid(), nullable=False),
        sa.Column("session_id", sa.Uuid(), nullable=False),
        sa.Column("from_session_id", sa.Uuid(), nullable=True),
        sa.Column("event_type", sa.String(length=32), nullable=False),
        sa.Column("protection_mode", sa.String(length=32), nullable=False),
        sa.Column("key_exchange_algorithm", sa.String(length=64), nullable=False),
        sa.Column("aead_algorithm", sa.String(length=64), nullable=False),
        sa.Column("kdf_algorithm", sa.String(length=64), nullable=False),
        sa.Column("provider_name", sa.String(length=128), nullable=False),
        sa.Column("provider_version", sa.String(length=64), nullable=False),
        sa.Column("actor_id", sa.String(length=128), nullable=True),
        sa.Column("request_id", sa.String(length=64), nullable=False),
        sa.Column("evidence_metadata", _JSONB, nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name="pk_communication_key_events"),
        sa.UniqueConstraint("tenant_id", "request_id", name="uq_comm_kev_tenant_req"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "conversation_id"],
            ["communication_conversations.tenant_id", "communication_conversations.id"],
            ondelete="RESTRICT",
            name="fk_comm_kev_tenant_conv",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "session_id"],
            ["communication_sessions.tenant_id", "communication_sessions.id"],
            ondelete="RESTRICT",
            name="fk_comm_kev_tenant_sess",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "from_session_id"],
            ["communication_sessions.tenant_id", "communication_sessions.id"],
            ondelete="RESTRICT",
            name="fk_comm_kev_from_sess",
        ),
        sa.CheckConstraint(
            "event_type IN ('established', 'rotated', 'revoked', 'expired')",
            name="event_type_allowed",
        ),
    )
    op.create_index(
        "ix_communication_key_events_tenant_id", "communication_key_events", ["tenant_id"]
    )
    op.create_index(
        "ix_comm_kev_tenant_conv",
        "communication_key_events",
        ["tenant_id", "conversation_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_comm_kev_tenant_conv", table_name="communication_key_events")
    op.drop_index("ix_communication_key_events_tenant_id", table_name="communication_key_events")
    op.drop_table("communication_key_events")

    op.drop_index("ix_comm_msg_tenant_conv_created", table_name="communication_messages")
    op.drop_index("ix_communication_messages_tenant_id", table_name="communication_messages")
    op.drop_table("communication_messages")

    op.drop_index("uq_comm_sessions_active_conv", table_name="communication_sessions")
    op.drop_index("ix_comm_sess_tenant_conv", table_name="communication_sessions")
    op.drop_index("ix_communication_sessions_tenant_id", table_name="communication_sessions")
    op.drop_table("communication_sessions")

    op.drop_index("ix_comm_part_tenant_actor", table_name="communication_participants")
    op.drop_index(
        "ix_communication_participants_tenant_id", table_name="communication_participants"
    )
    op.drop_table("communication_participants")

    op.drop_index("ix_comm_conv_tenant_created", table_name="communication_conversations")
    op.drop_index("ix_comm_conv_tenant_status", table_name="communication_conversations")
    op.drop_index(
        "ix_communication_conversations_tenant_id", table_name="communication_conversations"
    )
    op.drop_table("communication_conversations")
