"""Harden discovery job idempotency, active-job uniqueness, and snapshot version monotonicity.

Revision ID: 20261216_0004
Revises: 20261215_0003
Create Date: 2026-12-16 13:00:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import context, op

revision: str = "20261216_0004"
down_revision: str | Sequence[str] | None = "20261215_0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _verify_migration_preconditions() -> None:
    """Fail safely without mutating existing rows if duplicate invariants already exist."""
    if context.is_offline_mode():
        return

    bind = op.get_bind()
    dup_versions = bind.execute(
        sa.text(
            "SELECT tenant_id, target_id, snapshot_version "
            "FROM cbom_snapshots "
            "GROUP BY tenant_id, target_id, snapshot_version "
            "HAVING COUNT(*) > 1 "
            "LIMIT 1"
        )
    ).fetchall()
    if dup_versions:
        raise RuntimeError(
            "Migration precondition failed: duplicate (tenant_id, target_id, snapshot_version) "
            "records exist in cbom_snapshots. Deduplicate or re-version conflicting snapshots "
            "before applying revision 20261216_0004."
        )

    dup_requests = bind.execute(
        sa.text(
            "SELECT tenant_id, target_id, request_id "
            "FROM discovery_jobs "
            "GROUP BY tenant_id, target_id, request_id "
            "HAVING COUNT(*) > 1 "
            "LIMIT 1"
        )
    ).fetchall()
    if dup_requests:
        raise RuntimeError(
            "Migration precondition failed: duplicate (tenant_id, target_id, request_id) "
            "records exist in discovery_jobs. Resolve duplicate job request_ids "
            "before applying revision 20261216_0004."
        )

    dup_active = bind.execute(
        sa.text(
            "SELECT tenant_id, target_id "
            "FROM discovery_jobs "
            "WHERE status IN ('pending', 'running') "
            "GROUP BY tenant_id, target_id "
            "HAVING COUNT(*) > 1 "
            "LIMIT 1"
        )
    ).fetchall()
    if dup_active:
        raise RuntimeError(
            "Migration precondition failed: multiple active (pending/running) jobs exist for the "
            "same (tenant_id, target_id) in discovery_jobs. Resolve stale active jobs "
            "before applying revision 20261216_0004."
        )


def upgrade() -> None:
    _verify_migration_preconditions()

    op.create_unique_constraint(
        "uq_discovery_jobs_tenant_target_request_id",
        "discovery_jobs",
        ["tenant_id", "target_id", "request_id"],
    )
    op.create_index(
        "uq_discovery_jobs_active_tenant_target",
        "discovery_jobs",
        ["tenant_id", "target_id"],
        unique=True,
        postgresql_where=sa.text("status IN ('pending', 'running')"),
    )
    op.create_unique_constraint(
        "uq_cbom_snapshots_tenant_target_version",
        "cbom_snapshots",
        ["tenant_id", "target_id", "snapshot_version"],
    )


def downgrade() -> None:
    op.drop_constraint(
        "uq_cbom_snapshots_tenant_target_version",
        "cbom_snapshots",
        type_="unique",
    )
    op.drop_index(
        "uq_discovery_jobs_active_tenant_target",
        table_name="discovery_jobs",
        postgresql_where=sa.text("status IN ('pending', 'running')"),
    )
    op.drop_constraint(
        "uq_discovery_jobs_tenant_target_request_id",
        "discovery_jobs",
        type_="unique",
    )
