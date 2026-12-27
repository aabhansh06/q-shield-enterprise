"""Create executive_reports persistence table for Phase 6 reporting.

Revision ID: 20261217_0009
Revises: 20261217_0008
Create Date: 2026-12-17 01:28:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "20261217_0009"
down_revision: str | Sequence[str] | None = "20261217_0008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_JSONB = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade() -> None:
    op.create_table(
        "executive_reports",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("report_type", sa.String(length=64), nullable=False),
        sa.Column("report_format", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("reporting_period_start", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reporting_period_end", sa.DateTime(timezone=True), nullable=True),
        sa.Column("primary_snapshot_id", sa.Uuid(), nullable=True),
        sa.Column("primary_assessment_id", sa.Uuid(), nullable=True),
        sa.Column("primary_plan_id", sa.Uuid(), nullable=True),
        sa.Column("source_snapshot_ids", _JSONB, nullable=False),
        sa.Column("source_assessment_ids", _JSONB, nullable=False),
        sa.Column("source_plan_ids", _JSONB, nullable=False),
        sa.Column("summary_metrics", _JSONB, nullable=False),
        sa.Column("content_sha256", sa.String(length=64), nullable=False),
        sa.Column("content_size_bytes", sa.Integer(), nullable=False),
        sa.Column("rendered_content", sa.LargeBinary(), nullable=False),
        sa.Column("retention_expires_at", sa.DateTime(timezone=True), nullable=True),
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
        sa.PrimaryKeyConstraint("id", name="pk_executive_reports"),
        sa.UniqueConstraint("tenant_id", "request_id", name="uq_executive_reports_tenant_req_id"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "primary_snapshot_id"],
            ["cbom_snapshots.tenant_id", "cbom_snapshots.id"],
            ondelete="RESTRICT",
            name="fk_executive_reports_tenant_snapshot",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "primary_assessment_id"],
            ["hndl_risk_assessments.tenant_id", "hndl_risk_assessments.id"],
            ondelete="RESTRICT",
            name="fk_executive_reports_tenant_assessment",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "primary_plan_id"],
            ["migration_plans.tenant_id", "migration_plans.id"],
            ondelete="RESTRICT",
            name="fk_executive_reports_tenant_plan",
        ),
        sa.CheckConstraint("char_length(btrim(tenant_id)) > 0", name="tenant_id_non_empty"),
        sa.CheckConstraint("char_length(btrim(title)) > 0", name="title_non_empty"),
        sa.CheckConstraint("char_length(btrim(request_id)) > 0", name="request_id_non_empty"),
        sa.CheckConstraint(
            "report_type IN ('executive_posture', 'hndl_risk_brief', 'pqc_migration_status')",
            name="report_type_allowed",
        ),
        sa.CheckConstraint("report_format IN ('html', 'pdf')", name="report_format_allowed"),
        sa.CheckConstraint("status IN ('completed', 'failed', 'expired')", name="status_allowed"),
        sa.CheckConstraint("char_length(content_sha256) = 64", name="content_sha256_len"),
        sa.CheckConstraint("content_size_bytes >= 0", name="content_size_non_neg"),
        sa.CheckConstraint(
            "reporting_period_start IS NULL OR reporting_period_end IS NULL "
            "OR reporting_period_end >= reporting_period_start",
            name="reporting_period_valid",
        ),
    )
    op.create_index("ix_executive_reports_tenant_id", "executive_reports", ["tenant_id"])
    op.create_index(
        "ix_executive_reports_tenant_created",
        "executive_reports",
        ["tenant_id", "created_at"],
    )
    op.create_index(
        "ix_executive_reports_tenant_type_fmt",
        "executive_reports",
        ["tenant_id", "report_type", "report_format"],
    )
    op.create_index(
        "ix_executive_reports_tenant_expires",
        "executive_reports",
        ["tenant_id", "retention_expires_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_executive_reports_tenant_expires", table_name="executive_reports")
    op.drop_index("ix_executive_reports_tenant_type_fmt", table_name="executive_reports")
    op.drop_index("ix_executive_reports_tenant_created", table_name="executive_reports")
    op.drop_index("ix_executive_reports_tenant_id", table_name="executive_reports")
    op.drop_table("executive_reports")
