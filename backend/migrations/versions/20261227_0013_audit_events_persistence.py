"""Create centralized hash-chained audit_events persistence table.

Revision ID: 20261227_0013
Revises: 20261217_0012
Create Date: 2026-12-27 12:00:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "20261227_0013"
down_revision: str | Sequence[str] | None = "20261217_0012"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_JSONB = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade() -> None:
    op.create_table(
        "audit_events",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("sequence_number", sa.Integer(), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_module", sa.String(length=64), nullable=False),
        sa.Column("action", sa.String(length=128), nullable=False),
        sa.Column("resource_type", sa.String(length=64), nullable=False),
        sa.Column("resource_id", sa.String(length=128), nullable=False),
        sa.Column("outcome", sa.String(length=32), nullable=False),
        sa.Column("actor_id", sa.String(length=128), nullable=True),
        sa.Column("request_id", sa.String(length=64), nullable=False),
        sa.Column("event_metadata", _JSONB, nullable=False),
        sa.Column("previous_event_hash_sha256", sa.String(length=64), nullable=False),
        sa.Column("integrity_hash_sha256", sa.String(length=64), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_audit_events"),
        sa.UniqueConstraint("tenant_id", "sequence_number", name="uq_audit_events_tenant_seq"),
        sa.CheckConstraint("sequence_number >= 1", name="seq_positive"),
        sa.CheckConstraint("char_length(btrim(tenant_id)) > 0", name="tenant_id_non_empty"),
        sa.CheckConstraint("char_length(btrim(source_module)) > 0", name="source_module_non_empty"),
        sa.CheckConstraint("char_length(btrim(action)) > 0", name="action_non_empty"),
        sa.CheckConstraint("char_length(btrim(resource_type)) > 0", name="resource_type_non_empty"),
        sa.CheckConstraint("char_length(btrim(resource_id)) > 0", name="resource_id_non_empty"),
        sa.CheckConstraint("char_length(btrim(outcome)) > 0", name="outcome_non_empty"),
        sa.CheckConstraint("char_length(btrim(request_id)) > 0", name="request_id_non_empty"),
    )
    op.create_index("ix_audit_events_tenant_id", "audit_events", ["tenant_id"])
    op.create_index("ix_audit_events_tenant_recorded", "audit_events", ["tenant_id", "recorded_at"])
    op.create_index("ix_audit_events_tenant_module", "audit_events", ["tenant_id", "source_module"])
    op.create_index("ix_audit_events_tenant_outcome", "audit_events", ["tenant_id", "outcome"])


def downgrade() -> None:
    op.drop_index("ix_audit_events_tenant_outcome", table_name="audit_events")
    op.drop_index("ix_audit_events_tenant_module", table_name="audit_events")
    op.drop_index("ix_audit_events_tenant_recorded", table_name="audit_events")
    op.drop_index("ix_audit_events_tenant_id", table_name="audit_events")
    op.drop_table("audit_events")
